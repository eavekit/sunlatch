import json
import os
import shutil
import sqlite3
import subprocess
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag

from guardkit.snapshots import CHUNK, Repo, b64, parse_key

DATA = Path(__file__).parent / "data"


@pytest.fixture
def repo(tmp_path):
    return Repo(tmp_path / "repo", b"k" * 32)


def write(folder, name, data):
    path = folder / name
    path.write_bytes(data)
    return name, path


def test_old_backup_restores(tmp_path):
    """样本是合并前的 PA 代码做的备份。这条不过就不能发版。"""
    root = shutil.copytree(DATA / "pa-repo", tmp_path / "repo")
    repo = Repo(root, parse_key((DATA / "pa-repo.key").read_text()))
    assert repo.verify_cipher()["bad"] == [] and repo.broken_snapshots() == {}
    [name] = repo.snapshots()
    got = repo.restore(name, tmp_path / "out")
    assert not got["bad"] and got["manifest"]["db_counts"] == {"todos": 2, "messages": 0}
    assert (tmp_path / "out/data/notes/日记.md").read_text(encoding="utf-8") == "旧备份里的笔记\n"
    db = sqlite3.connect(tmp_path / "out/data/agent.db")
    assert db.execute("SELECT title FROM todos").fetchall() == [("交房租",), ("买菜",)]
    db.close()
    # 接着往旧库里写，没变的内容不再存一份
    again = repo.take("20251224-000000", [("data/notes/日记.md", tmp_path / "out/data/notes/日记.md")])
    assert again["new_bytes"] == 0


def test_round_trip_and_dedup(repo, tmp_path):
    big = write(tmp_path, "big", os.urandom(CHUNK) + b"tail")
    big[1].chmod(0o640)
    first = repo.take("20260101-000000", [big, write(tmp_path, "small", b"PLAINTEXT")], counts={"t": 3})
    assert first["new_bytes"] == CHUNK + 4 + 9
    assert repo.take("20260102-000000", [big])["new_bytes"] == 0
    assert all(b"PLAINTEXT" not in p.read_bytes() for p in repo.root.rglob("*") if p.is_file())
    got = repo.restore("20260101-000000", tmp_path / "out")
    assert (got["files"], got["bad"], got["manifest"]["counts"]) == (2, [], {"t": 3})
    assert (tmp_path / "out/big").read_bytes() == big[1].read_bytes() and (tmp_path / "out/big").stat().st_mode & 0o777 == 0o640
    with pytest.raises(InvalidTag):
        Repo(repo.root, b"x" * 32).load_snapshot("20260101-000000")


def test_vanished_files(repo, tmp_path):
    here, gone = write(tmp_path, "here", b"1"), ("gone", tmp_path / "gone")
    assert [f["path"] for f in repo.take("20260101-000000", [here, gone])["files"]] == ["here"]
    for files in ([here, gone], [here]):
        with pytest.raises(RuntimeError, match="gone"):
            repo.take("20260102-000000", files, required=["gone"])
    assert repo.snapshots() == ["20260101-000000"]


@pytest.mark.parametrize("damage", ["flip", "empty", "missing"])
def test_damage_is_found_and_healed(repo, tmp_path, damage):
    file = write(tmp_path, "f", os.urandom(1000))
    repo.take("20260101-000000", [file])
    [obj] = (repo.root / "objects").glob("*/*")
    raw = obj.read_bytes()
    if damage == "missing":
        obj.unlink()
    else:
        obj.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]) if damage == "flip" else b"")
    assert len(Repo(repo.root, None).verify_cipher()["bad"]) == 1  # 没有密钥也看得出来
    assert repo.restore("20260101-000000", tmp_path / "out")["bad"]
    repo.verify_cipher(quarantine=True)
    repo.take("20260102-000000", [file])
    assert repo.verify_cipher()["bad"] == [] and not repo.restore("20260102-000000", tmp_path / "out2")["bad"]


def test_restore_stays_inside(repo, tmp_path):
    repo.take("20260101-000000", [("../evil", write(tmp_path, "f", b"1")[1])])
    assert repo.restore("20260101-000000", tmp_path / "out")["bad"] and not (tmp_path / "evil").exists()


def test_prune(repo, tmp_path):
    start = datetime(2026, 1, 1, 4)
    for i in range(60):
        repo.take(f"{start + timedelta(days=i):%Y%m%d-%H%M%S}", [write(tmp_path, "f", str(i).encode())])
    repo.freeze("20260105-040000")
    repo.prune({"daily": 3, "weekly": 2, "monthly": 2})
    assert repo.snapshots() == ["20260105-040000", "20260222-040000", "20260227-040000", "20260228-040000", "20260301-040000"]
    assert len(list((repo.root / "objects").glob("*/*"))) == 5 and repo.verify_cipher()["bad"] == []


def test_command_line(repo, tmp_path):
    repo.take("20260101-000000", [write(tmp_path, "f", b"hello")])
    (tmp_path / "key").write_text(b64(b"k" * 32))

    def run(*args):
        return subprocess.run([sys.executable, "-m", "guardkit.snapshots", *args, "--repo", str(repo.root)], capture_output=True, text=True)

    key = ("--key-file", str(tmp_path / "key"))
    assert run("verify").returncode == 0
    assert "20260101-000000" in run("list", *key).stdout
    assert run("restore", *key, "--to", str(tmp_path / "out")).returncode == 0 and (tmp_path / "out/f").read_bytes() == b"hello"
    assert "不是空目录" in run("restore", *key, "--to", str(tmp_path / "out")).stderr
    assert "密钥读不出来" in run("list").stderr
    next((repo.root / "objects").glob("*/*")).unlink()
    assert run("verify").returncode == 1


def test_manifest_is_json(repo, tmp_path):
    repo.take("20260101-000000", [write(tmp_path, "f", b"1")], created=1.5)
    assert json.dumps(repo.load_snapshot("20260101-000000")) and repo.load_snapshot("20260101-000000")["version"] == 1
