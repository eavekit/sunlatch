"""通行密钥（WebAuthn）的登记和验证。密钥存在哪里由调用方决定，这里只收发数据。

每次分两步：先发一道只能用一次的题，再核对签名。bind 是“这道题发给谁”，两步必须一样，
比如当前登录状态的编号，免得一个浏览器拿到的题在另一个浏览器里用。
"""
import json
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any, Protocol

import webauthn
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from .once import Once

BAD = (WebAuthnException, KeyError, TypeError, ValueError, AttributeError)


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


@dataclass(frozen=True)
class NewKey:
    id: str
    public_key: bytes
    count: int
    transports: list[str]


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


def _known(ids: Iterable[str]) -> list[PublicKeyCredentialDescriptor]:
    return [PublicKeyCredentialDescriptor(id=base64url_to_bytes(i)) for i in ids]


class Passkeys:
    def __init__(self, seconds: float = 300, *, timeout_ms: int = 120_000, keep: Keep | None = None, unlock: bool = True):
        """unlock=False 时，没设 PIN 的安全钥匙也能登记和使用。它只证明东西在手上，
        不证明是本人，所以要用 check()，看到 unlocked 是假就再验一样别的。
        给了 keep，seconds 就不起作用，过期由它自己管。"""
        self.asked, self.timeout, self.unlock = keep if keep is not None else Once(seconds), timeout_ms, unlock
        self.verify = UserVerificationRequirement.REQUIRED if unlock else UserVerificationRequirement.PREFERRED
        # 没设 PIN 的安全钥匙可能存不下可发现的密钥，强求就登记不了
        self.resident = ResidentKeyRequirement.REQUIRED if unlock else ResidentKeyRequirement.PREFERRED

    def _ask(self, purpose: str, bind: str, options) -> dict:
        return {"id": self.asked.put((purpose, bind, options.challenge)), "options": json.loads(webauthn.options_to_json(options))}

    def _take(self, purpose: str, bind: str, key: str) -> bytes:
        kept = self.asked.take(key)
        if not kept or tuple(kept[:2]) != (purpose, bind):
            raise Refused("验证已过期，请重试")
        return kept[2]

    # ---------- 登记 ----------
    def start_add(self, site: Site, known: Iterable[str], bind: str = "") -> dict:
        """known：已经登记过的编号，同一台设备不会重复登记。"""
        return self._ask("add", bind, webauthn.generate_registration_options(
            rp_id=site.rp_id, rp_name=site.name, user_id=site.user_id, user_name=site.user_name, user_display_name=site.user_label or site.user_name,
            timeout=self.timeout, exclude_credentials=_known(known),
            authenticator_selection=AuthenticatorSelectionCriteria(resident_key=self.resident, user_verification=self.verify)))

    def finish_add(self, site: Site, key: str, credential: dict, bind: str = "") -> NewKey:
        challenge = self._take("add", bind, key)
        try:
            got = webauthn.verify_registration_response(
                credential=credential, expected_challenge=challenge, expected_rp_id=site.rp_id, expected_origin=site.origin, require_user_verification=self.unlock)
            transports = [str(t)[:20] for t in credential["response"].get("transports") or []][:10]
        except BAD as e:
            raise Refused("这个通行密钥没有通过检查") from e
        return NewKey(bytes_to_base64url(got.credential_id), got.credential_public_key, got.sign_count, transports)

    # ---------- 登录、重新验证 ----------
    def start_check(self, site: Site, purpose: str, bind: str = "", known: Iterable[str] = ()) -> dict:
        """known 只在对方已经登录时给。没登录的人不该看到登记了哪些密钥。"""
        return self._ask(f"check {purpose}", bind, webauthn.generate_authentication_options(
            rp_id=site.rp_id, timeout=self.timeout, allow_credentials=_known(known), user_verification=self.verify))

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
            got = webauthn.verify_authentication_response(
                credential=credential, expected_challenge=challenge, expected_rp_id=site.rp_id, expected_origin=site.origin,
                credential_public_key=row.public_key, credential_current_sign_count=row.count, require_user_verification=self.unlock)
        except BAD as e:
            raise Refused("通行密钥没有通过检查") from e
        return Passed(kid, got.new_sign_count, got.user_verified)
