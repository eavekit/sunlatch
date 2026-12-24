"""通行密钥（WebAuthn）的登记和验证。密钥存在哪里由调用方决定，这里只收发数据。

每次分两步：先发一道只能用一次的题，再核对签名。bind 是“这道题发给谁”，两步必须一样，
比如当前登录状态的编号，免得一个浏览器拿到的题在另一个浏览器里用。
"""
import json
from collections.abc import Callable, Iterable
from dataclasses import dataclass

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
    origin: str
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


def _known(ids: Iterable[str]) -> list[PublicKeyCredentialDescriptor]:
    return [PublicKeyCredentialDescriptor(id=base64url_to_bytes(i)) for i in ids]


class Passkeys:
    def __init__(self, seconds: float = 300, *, timeout_ms: int = 120_000):
        self.asked, self.timeout = Once(seconds), timeout_ms

    def _ask(self, purpose: str, bind: str, options) -> dict:
        return {"id": self.asked.put((purpose, bind, options.challenge)), "options": json.loads(webauthn.options_to_json(options))}

    def _take(self, purpose: str, bind: str, key: str) -> bytes:
        kept = self.asked.take(key)
        if not kept or kept[:2] != (purpose, bind):
            raise Refused("验证已过期，请重试")
        return kept[2]

    # ---------- 登记 ----------
    def start_add(self, site: Site, known: Iterable[str], bind: str = "") -> dict:
        """known：已经登记过的编号，同一台设备不会重复登记。"""
        return self._ask("add", bind, webauthn.generate_registration_options(
            rp_id=site.rp_id, rp_name=site.name, user_id=site.user_id, user_name=site.user_name, user_display_name=site.user_label or site.user_name,
            timeout=self.timeout, exclude_credentials=_known(known),
            authenticator_selection=AuthenticatorSelectionCriteria(resident_key=ResidentKeyRequirement.REQUIRED, user_verification=UserVerificationRequirement.REQUIRED)))

    def finish_add(self, site: Site, key: str, credential: dict, bind: str = "") -> NewKey:
        challenge = self._take("add", bind, key)
        try:
            got = webauthn.verify_registration_response(
                credential=credential, expected_challenge=challenge, expected_rp_id=site.rp_id, expected_origin=site.origin, require_user_verification=True)
            transports = [str(t)[:20] for t in credential["response"].get("transports") or []][:10]
        except BAD as e:
            raise Refused("这个通行密钥没有通过检查") from e
        return NewKey(bytes_to_base64url(got.credential_id), got.credential_public_key, got.sign_count, transports)

    # ---------- 登录、重新验证 ----------
    def start_check(self, site: Site, purpose: str, bind: str = "", known: Iterable[str] = ()) -> dict:
        """known 只在对方已经登录时给。没登录的人不该看到登记了哪些密钥。"""
        return self._ask(f"check {purpose}", bind, webauthn.generate_authentication_options(
            rp_id=site.rp_id, timeout=self.timeout, allow_credentials=_known(known), user_verification=UserVerificationRequirement.REQUIRED))

    def finish_check(self, site: Site, purpose: str, key: str, credential: dict, find: Callable[[str], Stored | None], bind: str = "") -> tuple[str, int]:
        """通过就返回（密钥编号，新的使用次数），次数要由调用方存回去。find 按编号找存着的密钥。"""
        challenge = self._take(f"check {purpose}", bind, key)
        kid = str(credential.get("id", ""))[:1500]
        row = find(kid)
        if not row:
            raise Refused("这个通行密钥没有登记过")
        try:
            got = webauthn.verify_authentication_response(
                credential=credential, expected_challenge=challenge, expected_rp_id=site.rp_id, expected_origin=site.origin,
                credential_public_key=row.public_key, credential_current_sign_count=row.count, require_user_verification=True)
        except BAD as e:
            raise Refused("通行密钥没有通过检查") from e
        return kid, got.new_sign_count
