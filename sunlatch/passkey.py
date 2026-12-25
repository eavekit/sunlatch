"""通行密钥（WebAuthn）的登记和验证。密钥存在哪里由调用方决定，这里只收发数据。

每次分两步：先发一道只能用一次的题，再核对签名。bind 是“这道题发给谁”，两步必须一样，
比如当前登录状态的编号，免得一个浏览器拿到的题在另一个浏览器里用。
想自己存题、只要核对那一步的，直接用 proof。
"""
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any, Protocol

from . import proof
from .once import Once
from .proof import NewKey

__all__ = ["Keep", "NewKey", "Passed", "Passkeys", "Refused", "Site", "Stored"]


class Refused(Exception):
    """没通过，原因可以直接给人看。"""


@dataclass(frozen=True)
class Site:
    """rp_id 和 user_id 定下来就不能改，改了已登记的密钥就用不了。"""
    rp_id: str
    origin: str | list[str]  # 认可的来源。子域名、手机应用的签名来源也要认时，一起写成列表
    name: str
    user_id: bytes
    user_name: str
    user_label: str = ""

    @property
    def origins(self) -> list[str]:
        return [self.origin] if isinstance(self.origin, str) else list(self.origin)


@dataclass(frozen=True)
class Stored:
    public_key: bytes
    count: int


@dataclass(frozen=True)
class Passed:
    id: str
    count: int  # 新的使用次数，要由调用方存回去
    unlocked: bool  # 这一次有没有验指纹、面容、锁屏密码或安全钥匙的 PIN


class Keep(Protocol):
    """存题的地方，默认放内存。要重启不丢或跑多个进程时，自己写一个存数据库的。

    take 必须只能成功一次，过期的返回 None。存的是 (用途, 发给谁, 随机数)，前两样是文字，后一样是字节。"""

    def put(self, value: tuple[str, str, bytes]) -> str: ...
    def take(self, key: str) -> Any | None: ...


class Passkeys:
    def __init__(self, seconds: float = 300, *, timeout_ms: int = 120_000, keep: Keep | None = None, unlock: bool = True):
        """unlock=False 时，没设 PIN 的安全钥匙也能登记和使用。它只证明东西在手上，
        不证明是本人，所以要用 check()，看到 unlocked 是假就再验一样别的。
        给了 keep，seconds 就不起作用，过期由它自己管。"""
        self.asked, self.timeout, self.unlock = keep if keep is not None else Once(seconds), timeout_ms, unlock

    def _ask(self, purpose: str, bind: str, made: tuple[dict, bytes]) -> dict:
        options, challenge = made
        return {"id": self.asked.put((purpose, bind, challenge)), "options": options}

    def _take(self, purpose: str, bind: str, key: str) -> bytes:
        kept = self.asked.take(key)
        if not kept or tuple(kept[:2]) != (purpose, bind):
            raise Refused("验证已过期，请重试")
        return kept[2]

    # ---------- 登记 ----------
    def start_add(self, site: Site, known: Iterable[str], bind: str = "") -> dict:
        """known：已经登记过的编号，同一台设备不会重复登记。"""
        # 没设 PIN 的安全钥匙可能存不下可发现的密钥，强求就登记不了
        return self._ask("add", bind, proof.add_options(site.rp_id, site.name, site.user_id, site.user_name, site.user_label, known=known,
                                                        must_unlock=self.unlock, must_stay=self.unlock, timeout_ms=self.timeout))

    def finish_add(self, site: Site, key: str, credential: dict, bind: str = "") -> NewKey:
        challenge = self._take("add", bind, key)
        try:
            return proof.check_add(credential, challenge=challenge, rp_id=site.rp_id, origins=site.origins, must_unlock=self.unlock)
        except proof.Bad as e:
            raise Refused("这个通行密钥没有通过检查") from e

    # ---------- 登录、重新验证 ----------
    def start_check(self, site: Site, purpose: str, bind: str = "", known: Iterable[str] = ()) -> dict:
        """known 只在对方已经登录时给。没登录的人不该看到登记了哪些密钥。"""
        return self._ask(f"check {purpose}", bind, proof.check_options(site.rp_id, known=known, must_unlock=self.unlock, timeout_ms=self.timeout))

    def finish_check(self, site: Site, purpose: str, key: str, credential: dict, find: Callable[[str], Stored | None], bind: str = "") -> tuple[str, int]:
        """通过就返回（密钥编号，新的使用次数），次数要由调用方存回去。find 按编号找存着的密钥。"""
        if not self.unlock:
            raise TypeError("unlock=False 时用 check()，要看 unlocked")
        got = self.check(site, purpose, key, credential, find, bind)
        return got.id, got.count

    def check(self, site: Site, purpose: str, key: str, credential: dict, find: Callable[[str], Stored | None], bind: str = "") -> Passed:
        """和 finish_check 一样，另外告诉调用方这一次有没有解锁。"""
        challenge = self._take(f"check {purpose}", bind, key)
        kid = str(credential.get("id", ""))[:1500]
        row = find(kid)
        if not row:
            raise Refused("这个通行密钥没有登记过")
        try:
            got = proof.check_use(credential, challenge=challenge, rp_id=site.rp_id, origins=site.origins, public_key=row.public_key, count=row.count, must_unlock=self.unlock)
        except proof.Bad as e:
            raise Refused("通行密钥没有通过检查") from e
        return Passed(kid, got.count, got.unlocked)
