"""加密快照库：文件切块加密，内容相同的块只存一份；没有密钥也能核对有没有坏。

    python -m sunlatch.snapshots list|restore|verify --repo 目录 [--key-file 文件] [--to 空目录]

格式不能改，改了旧备份就打不开：PA1 格式头、pa-backup-v1 派生标记、按 4 MB 切块。
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import threading
import zlib
from collections.abc import Callable, Iterable
from datetime import datetime
from pathlib import Path

CHUNK = 4 * 1024 * 1024
KEEP = {"daily": 14, "weekly": 8, "monthly": 12}
MIN_BLOB = 3 + 12 + 16  # 格式头 + 随机数 + 校验：比这还小的密文一定是写坏的（断电留下的空文件）


def b64(key: bytes) -> str:
    return base64.urlsafe_b64encode(key).decode().rstrip("=")


def parse_key(text: str) -> bytes:
    text = text.strip()
    key = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if len(key) != 32:
        raise ValueError("备份密钥应是 32 字节的 base64")
    return key


class Repo:
    """快照库。目录结构：
      objects/xx/<id>     加密块，id = HMAC(明文) 的前 32 位十六进制（同样内容只存一份）
      snapshots/<名>.snap 加密清单
      objects.idx         明文索引：每行 “相对路径 大小 密文sha256”，给没有密钥的异地节点核对用
      frozen.json         冷备快照名单（不随保留策略删除）
      bad/                核对时发现损坏的密文挪到这里：原位置空出来，原件还在的话下次快照会重新写一份好的
    """

    def __init__(self, root: Path, key: bytes | None):
        self.root = root
        self.key = key
        self.lock = threading.RLock()  # 快照、清理、演练互斥：清理不能删掉快照刚写、还没登进清单的块
        if key is not None:
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.kdf.hkdf import HKDF
            km = HKDF(algorithm=hashes.SHA256(), length=64, salt=b"pa-backup-v1", info=b"enc+mac").derive(key)
            self._enc, self._mac = km[:32], km[32:]
        (root / "objects").mkdir(parents=True, exist_ok=True)
        (root / "snapshots").mkdir(parents=True, exist_ok=True)

    # ---------- 加解密 ----------
    def _seal(self, data: bytes, aad: bytes) -> bytes:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        nonce = os.urandom(12)
        return b"PA1" + nonce + AESGCM(self._enc).encrypt(nonce, zlib.compress(data, 6), aad)

    def _open(self, blob: bytes, aad: bytes) -> bytes:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        if blob[:3] != b"PA1":
            raise ValueError("不是本程序的备份格式")
        return zlib.decompress(AESGCM(self._enc).decrypt(blob[3:15], blob[15:], aad))

    def chunk_id(self, data: bytes) -> str:
        return hmac.new(self._mac, data, hashlib.sha256).hexdigest()[:32]

    def _obj(self, cid: str) -> Path:
        return self.root / "objects" / cid[:2] / cid

    # ---------- 写 ----------
    def _write_atomic(self, path: Path, blob: bytes) -> str:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._replace(path, blob)
        sha = hashlib.sha256(blob).hexdigest()
        with open(self.root / "objects.idx", "a", encoding="utf-8") as f:
            f.write(f"{path.relative_to(self.root).as_posix()} {len(blob)} {sha}\n")
        return sha

    @staticmethod
    def _replace(path: Path, blob: bytes) -> None:
        tmp = path.with_name(path.name + ".part")
        with open(tmp, "wb") as f:
            f.write(blob)
            f.flush()
            os.fsync(f.fileno())  # 先落盘再改名：断电也不会留下名字对、内容空的文件
        os.replace(tmp, path)

    def put_chunk(self, data: bytes) -> tuple[str, bool]:
        cid = self.chunk_id(data)
        p = self._obj(cid)
        if p.exists() and p.stat().st_size >= MIN_BLOB:
            return cid, False
        self._write_atomic(p, self._seal(data, cid.encode()))
        return cid, True

    def put_file(self, src: Path) -> dict:
        sha, chunks, size, new = hashlib.sha256(), [], 0, 0
        with open(src, "rb") as f:
            while True:
                buf = f.read(CHUNK)
                if not buf:
                    break
                sha.update(buf)
                size += len(buf)
                cid, fresh = self.put_chunk(buf)
                chunks.append(cid)
                new += len(buf) if fresh else 0
        return {"size": size, "sha256": sha.hexdigest(), "chunks": chunks, "new": new}

    def save_snapshot(self, name: str, manifest: dict) -> Path:
        p = self.root / "snapshots" / f"{name}.snap"
        self._write_atomic(p, self._seal(json.dumps(manifest, ensure_ascii=False).encode(), name.encode()))
        return p

    def take(self, name: str, files: Iterable[tuple[str, Path]], *, required: Iterable[str] = (), **info) -> dict:
        """做一份快照。files 是（快照里的路径，本机文件）；中途消失的跳过，但 required 里的不能少。

        info 原样写进清单，比如每张表的条数，恢复演练时拿来核对。返回清单，另加 new_bytes（新写入多少）。
        """
        with self.lock:
            kept, new, need = [], 0, set(required)
            for rel, path in files:
                try:
                    st = path.stat()
                    got = self.put_file(path)
                except FileNotFoundError:
                    if rel in need:
                        raise RuntimeError(f"快照做到一半，{rel} 不见了，这次不算") from None
                    continue
                new += got.pop("new")
                kept.append({"path": rel, "size": got["size"], "sha256": got["sha256"], "mtime": st.st_mtime,
                             "mode": st.st_mode & 0o777, "chunks": got["chunks"]})
            if missing := need - {f["path"] for f in kept}:
                raise RuntimeError(f"快照里缺 {'、'.join(sorted(missing))}，这次不算")
            manifest = {"name": name, "files": kept, "version": 1, **info}
            self.save_snapshot(name, manifest)
            return {**manifest, "new_bytes": new}

    # ---------- 读 ----------
    def snapshots(self) -> list[str]:
        return sorted(p.stem for p in (self.root / "snapshots").glob("*.snap"))

    def load_snapshot(self, name: str) -> dict:
        return json.loads(self._open((self.root / "snapshots" / f"{name}.snap").read_bytes(), name.encode()))

    def read_chunk(self, cid: str) -> bytes:
        data = self._open(self._obj(cid).read_bytes(), cid.encode())
        if self.chunk_id(data) != cid:
            raise ValueError(f"块 {cid} 内容和名字对不上")
        return data

    def restore(self, name: str, dest: Path, only: set[str] | None = None) -> dict:
        """把快照还原到 dest，逐个核对 sha256，修改时间和权限一起还原。返回 {files, bytes, bad:[...]}。"""
        m = self.load_snapshot(name)
        bad, n, total = [], 0, 0
        for f in m["files"]:
            if only is not None and f["path"] not in only:
                continue
            out = (dest / f["path"]).resolve()
            if not out.is_relative_to(dest.resolve()):
                bad.append(f"{f['path']}：路径越界")
                continue
            out.parent.mkdir(parents=True, exist_ok=True)
            sha = hashlib.sha256()
            try:
                with open(out, "wb") as fh:
                    for cid in f["chunks"]:
                        data = self.read_chunk(cid)
                        sha.update(data)
                        fh.write(data)
                os.chmod(out, f.get("mode", 0o600))  # 老快照没记权限：里面有登录凭据，按只有自己能读
                if f.get("mtime"):
                    os.utime(out, (f["mtime"], f["mtime"]))
            except FileNotFoundError as e:
                bad.append(f"{f['path']}：缺备份块 {Path(e.filename or '').name}")
                continue
            except Exception as e:
                bad.append(f"{f['path']}：{type(e).__name__}: {e}")
                continue
            if sha.hexdigest() != f["sha256"]:
                bad.append(f"{f['path']}：sha256 不一致")
            n += 1
            total += f["size"]
        return {"files": n, "bytes": total, "bad": bad, "manifest": m}

    # ---------- 不需要密钥的核对（异地节点也用同一个逻辑）----------
    def _index_all(self) -> dict[str, tuple[int, str]]:
        out: dict[str, tuple[int, str]] = {}
        p = self.root / "objects.idx"
        if p.exists():
            for line in p.read_text(encoding="utf-8").splitlines():
                parts = line.split()
                if len(parts) == 3:
                    out[parts[0]] = (int(parts[1]), parts[2])
        return out

    def index(self) -> dict[str, tuple[int, str]]:
        return {k: v for k, v in self._index_all().items() if (self.root / k).exists()}

    def verify_cipher(self, quarantine: bool = False) -> dict:
        """逐个核对密文。登记过却不见了的也算坏。quarantine：把损坏的块挪进 bad/，让下次快照重写。"""
        bad, missing, n = [], [], 0
        with self.lock:
            for rel, (size, sha) in self._index_all().items():
                n += 1
                p = self.root / rel
                if not p.exists():
                    missing.append(rel)
                    continue
                blob = p.read_bytes()
                if len(blob) != size or hashlib.sha256(blob).hexdigest() != sha:
                    bad.append(rel)
                    if quarantine and rel.startswith("objects/"):
                        (self.root / "bad").mkdir(exist_ok=True)
                        os.replace(p, self.root / "bad" / p.name)
        return {"objects": n, "bad": bad + missing}

    def broken_snapshots(self) -> dict[str, str]:
        """清单读不出来、或者用到的块已经不在的快照：{名字: 原因}。"""
        out = {}
        with self.lock:
            have = {p.name for p in (self.root / "objects").glob("*/*")}
            for n in self.snapshots():
                try:
                    need = {c for f in self.load_snapshot(n)["files"] for c in f["chunks"]}
                except Exception as e:  # noqa: BLE001
                    out[n] = f"清单读不出来（{type(e).__name__}）"
                    continue
                if need - have:
                    out[n] = f"缺 {len(need - have)} 个备份块"
        return out

    # ---------- 保留策略 ----------
    def frozen(self) -> set[str]:
        p = self.root / "frozen.json"
        return set(json.loads(p.read_text())) if p.exists() else set()

    def freeze(self, name: str) -> None:
        self.set_frozen(self.frozen() | {name})

    def set_frozen(self, names: set[str]) -> None:
        self._replace(self.root / "frozen.json", json.dumps(sorted(names)).encode())

    def prune(self, keep: dict = KEEP, now: datetime | None = None) -> dict:
        """按日/周/月各留最近 N 份，冷备不删；然后删掉没人引用的块，重写索引。正在做快照或演练时这次就不清。"""
        if not self.lock.acquire(blocking=False):  # 磁盘清理在网页主循环里调，不能干等
            return {"removed": 0, "chunks": 0}
        try:
            return self._prune(keep)
        finally:
            self.lock.release()

    def _prune(self, keep: dict) -> dict:
        names = self.snapshots()
        if not names:
            return {"removed": 0, "chunks": 0}
        keepset = set(self.frozen()) | {names[-1]}
        buckets = {"daily": "%Y-%m-%d", "weekly": "%G-W%V", "monthly": "%Y-%m"}
        for kind, fmt in buckets.items():
            seen: list[str] = []
            for n in reversed(names):
                try:
                    b = datetime.strptime(n[:15], "%Y%m%d-%H%M%S").strftime(fmt)
                except ValueError:
                    keepset.add(n)
                    continue
                if b not in seen:
                    seen.append(b)
                    if len(seen) <= keep[kind]:
                        keepset.add(n)
        removed = [n for n in names if n not in keepset]
        for n in removed:
            (self.root / "snapshots" / f"{n}.snap").unlink(missing_ok=True)
        live: set[str] | None = set()
        for n in self.snapshots():
            try:
                for f in self.load_snapshot(n)["files"]:
                    live.update(f["chunks"])
            except Exception:  # noqa: BLE001  有一份清单读不出来：不知道它用到哪些块，这次一个块都不删
                live = None
                break
        # 先重写索引（只留还要的），再删块：中途断电最多剩几个没登记的文件，不会让核对误报缺块
        gone = {f"snapshots/{n}.snap" for n in removed}
        idx = {k: v for k, v in self._index_all().items() if k not in gone and
               (live is None or not k.startswith("objects/") or k.rsplit("/", 1)[-1] in live)}
        self._replace(self.root / "objects.idx", "".join(f"{k} {v[0]} {v[1]}\n" for k, v in idx.items()).encode())
        dropped = 0
        for p in (self.root / "objects").glob("*/*"):
            if p.suffix == ".part" or (live is not None and p.name not in live):
                p.unlink(missing_ok=True)
                dropped += 1
        return {"removed": len(removed), "chunks": dropped}

    def size(self) -> int:
        return sum(p.stat().st_size for p in self.root.rglob("*") if p.is_file())


# ---------------- 离线命令行 ----------------
def main(argv: list[str] | None = None, *, env_key: str = "", about: str = "加密快照：离线查看、还原、核对",
         describe: Callable[[dict], str] = lambda m: "", after: str = "") -> None:
    """env_key：没给密钥文件时从哪个环境变量读；describe：列表里每份快照后面补一句；after：还原后要提醒的话。"""
    ap = argparse.ArgumentParser(description=about)
    ap.add_argument("cmd", choices=["list", "restore", "verify"])
    ap.add_argument("--repo", required=True, help="快照库目录，或它的副本")
    ap.add_argument("--key-file", help="密钥文件（内容是 base64 密钥）" + (f"；也可以用环境变量 {env_key}" if env_key else ""))
    ap.add_argument("--snapshot", default="latest")
    ap.add_argument("--to", help="还原到哪个目录（必须是空目录或不存在）")
    a = ap.parse_args(argv)
    root = Path(a.repo)
    if a.cmd == "verify":
        r = Repo(root, None).verify_cipher()
        print(f"核对 {r['objects']} 个密文对象，损坏 {len(r['bad'])} 个")
        for b in r["bad"][:20]:
            print("  缺失：" if not (root / b).exists() else "  损坏：", b)
        raise SystemExit(1 if r["bad"] else 0)
    try:
        key = parse_key(Path(a.key_file).read_text() if a.key_file else os.environ.get(env_key, "") if env_key else "")
    except (OSError, ValueError) as e:
        raise SystemExit(f"密钥读不出来：{e}")
    repo = Repo(root, key)
    names = repo.snapshots()
    if a.cmd == "list":
        cold = repo.frozen()
        for n in names:
            try:
                m = repo.load_snapshot(n)
            except Exception as e:  # noqa: BLE001
                print(f"{n}  读不出来（{type(e).__name__}）：清单损坏，或者密钥不是当时那一把")
                continue
            print(f"{n}{' [冷备]' if n in cold else ''}  {len(m['files'])} 个文件  "
                  f"{sum(f['size'] for f in m['files']) / 1024 ** 2:.1f} MB  {describe(m)}".rstrip())
        return
    if not a.to:
        raise SystemExit("--to 必填")
    if not names:
        raise SystemExit("这个目录里没有快照")
    name = names[-1] if a.snapshot == "latest" else a.snapshot
    dest = Path(a.to)
    if dest.exists() and any(dest.iterdir()):
        raise SystemExit(f"{dest} 不是空目录，为了不覆盖东西，请换一个")
    try:
        repo.load_snapshot(name)
    except FileNotFoundError:
        raise SystemExit(f"没有这份快照：{name}（用 list 看有哪些）")
    except Exception as e:  # noqa: BLE001
        raise SystemExit(f"快照 {name} 打不开（{type(e).__name__}）：密钥不是当时那一把，或者清单损坏，可以用 --snapshot 换一份")
    dest.mkdir(parents=True, exist_ok=True)
    os.chmod(dest, 0o700)  # 里面是全部个人资料的明文
    r = repo.restore(name, dest)
    print(f"还原 {name}：{r['files']} 个文件，{r['bytes'] / 1024 ** 2:.1f} MB，出错 {len(r['bad'])} 个 → {dest}")
    for b in r["bad"][:20]:
        print("  出错：", b)
    if after:
        print(after)
    raise SystemExit(1 if r["bad"] else 0)


if __name__ == "__main__":
    main()
