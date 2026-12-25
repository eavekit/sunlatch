"""通行密钥的纯计算：给输入，回结果。不存题、不碰数据库、不读请求。核对的两个函数，同样的输入总是同样的结果。

已经有自己登录系统的站点直接用这几个函数；没有的用 passkey.Passkeys，它在这上面多管一样：题存在哪。
核对由 webauthn 库做，这里不自己写签名算法。库说不通过之后，才去看是哪一种不通过，看错了也不会把坏的放进来。
"""
import hashlib
import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Literal

import webauthn
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url, decode_credential_public_key, parse_attestation_object, parse_authenticator_data
from webauthn.helpers.structs import AuthenticatorSelectionCriteria, PublicKeyCredentialDescriptor, ResidentKeyRequirement, UserVerificationRequirement

Kind = Literal["format", "challenge", "origin", "rp_id", "unlock", "count", "algorithm", "signature"]
ALGORITHMS = (-35, -8, -7, -257)  # ES384、EdDSA、ES256、RS256，登记时按这个先后让设备挑。只能加不能减


class Bad(Exception):
    """没通过。kind 是哪一种，里面不带题、公钥、签名，可以放心记日志。"""

    def __init__(self, kind: Kind):
        super().__init__(kind)
        self.kind = kind


@dataclass(frozen=True)
class NewKey:
    id: str
    public_key: bytes  # COSE 原始字节
    count: int
    transports: list[str]
    unlocked: bool = True


@dataclass(frozen=True)
class Checked:
    count: int  # 新的使用次数，要存回去
    unlocked: bool  # 这一次有没有验指纹、面容、锁屏密码或安全钥匙的 PIN
    user_handle: bytes | None  # 设备带回来的用户编号，没有就是 None。只带出来，不核对


def _known(ids: Iterable[str]) -> list[PublicKeyCredentialDescriptor]:
    return [PublicKeyCredentialDescriptor(id=base64url_to_bytes(i)) for i in ids]


def _want(must_unlock: bool) -> UserVerificationRequirement:
    return UserVerificationRequirement.REQUIRED if must_unlock else UserVerificationRequirement.PREFERRED


def add_options(rp_id: str, site_name: str, user_id: bytes, user_name: str, user_label: str = "", *, known: Iterable[str] = (),
                must_unlock: bool = True, must_stay: bool = True, timeout_ms: int = 120_000) -> tuple[dict, bytes]:
    """登记用的选项，返回（交给浏览器的内容，题）。user_id 原样用。must_stay：密钥必须存在设备里，登录时才不用先说是谁。"""
    got = webauthn.generate_registration_options(
        rp_id=rp_id, rp_name=site_name, user_id=user_id, user_name=user_name, user_display_name=user_label or user_name, timeout=timeout_ms,
        exclude_credentials=_known(known), supported_pub_key_algs=list(ALGORITHMS),
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED if must_stay else ResidentKeyRequirement.PREFERRED, user_verification=_want(must_unlock)))
    return json.loads(webauthn.options_to_json(got)), got.challenge


def check_options(rp_id: str, *, known: Iterable[str] = (), must_unlock: bool = True, timeout_ms: int = 120_000) -> tuple[dict, bytes]:
    """登录或重新验证用的选项。known 不给时由设备自己找。没登录的人不该看到登记了哪些密钥。"""
    got = webauthn.generate_authentication_options(rp_id=rp_id, timeout=timeout_ms, allow_credentials=_known(known), user_verification=_want(must_unlock))
    return json.loads(webauthn.options_to_json(got)), got.challenge


def check_add(credential: dict, *, challenge: bytes, rp_id: str, origins: Sequence[str], must_unlock: bool = True) -> NewKey:
    """核对登记。origins 逐个完全相等才算，网址和安卓应用的签名来源可以混着放。"""
    allowed = _listed(origins)
    _long_enough(challenge)
    try:
        got = webauthn.verify_registration_response(
            credential=credential, expected_challenge=challenge, expected_rp_id=rp_id, expected_origin=allowed,
            require_user_verification=must_unlock, supported_pub_key_algs=list(ALGORITHMS))
        transports = [str(t)[:20] for t in credential["response"].get("transports") or []][:10]
        return NewKey(bytes_to_base64url(got.credential_id), got.credential_public_key, got.sign_count, transports, got.user_verified)
    except Exception as e:  # 库里各种出错都算没通过，不让别的异常漏出去
        raise Bad(_why(credential, "webauthn.create", challenge, rp_id, allowed, must_unlock)) from e


def check_use(credential: dict, *, challenge: bytes, rp_id: str, origins: Sequence[str], public_key: bytes, count: int, must_unlock: bool = True) -> Checked:
    """核对登录或重新验证。旧次数和新次数有一个不是 0 时，新的必须更大；两个都是 0 放行，同步型的密钥一直是 0。"""
    allowed = _listed(origins)
    _long_enough(challenge)
    try:
        got = webauthn.verify_authentication_response(
            credential=credential, expected_challenge=challenge, expected_rp_id=rp_id, expected_origin=allowed,
            credential_public_key=public_key, credential_current_sign_count=count, require_user_verification=must_unlock)
        handle = credential["response"].get("userHandle")
        return Checked(got.new_sign_count, got.user_verified, base64url_to_bytes(handle) if handle else None)
    except Exception as e:
        raise Bad(_why(credential, "webauthn.get", challenge, rp_id, allowed, must_unlock, public_key, count)) from e


def _listed(origins: Sequence[str]) -> list[str]:
    if isinstance(origins, str):  # 写成一个字符串会变成逐个字比，直接拒绝
        raise TypeError("origins 要写成列表")
    return list(origins)


def _long_enough(challenge: bytes) -> None:
    """题空着或太短，等于没有题，谁都能事先签好。这是站点写错了，不算“没通过”，所以抛别的错，让它藏不住。"""
    if len(challenge) < 16:
        raise ValueError("题至少要 16 字节，用 add_options 或 check_options 给的那个")


def _why(credential: dict, kind: str, challenge: bytes, rp_id: str, origins: Sequence[str], must_unlock: bool, public_key: bytes = b"", count: int = 0) -> Kind:
    """库已经说不通过了，看看是哪一种。只用来分类，不影响结论。"""
    try:
        parts = credential["response"]
        said = json.loads(base64url_to_bytes(parts["clientDataJSON"]))
        if said["type"] != kind:
            return "format"
        if base64url_to_bytes(said["challenge"]) != challenge:
            return "challenge"
        if said["origin"] not in origins:
            return "origin"
        if kind == "webauthn.create":
            data = parse_attestation_object(base64url_to_bytes(parts["attestationObject"])).auth_data
            public_key = data.attested_credential_data.credential_public_key
        else:
            data = parse_authenticator_data(base64url_to_bytes(parts["authenticatorData"]))
        if data.rp_id_hash != hashlib.sha256(rp_id.encode()).digest():
            return "rp_id"
        if must_unlock and not data.flags.uv:
            return "unlock"
        if kind == "webauthn.get" and (data.sign_count or count) and data.sign_count <= count:
            return "count"
        if decode_credential_public_key(public_key).alg not in ALGORITHMS:
            return "algorithm"
        return "signature" if kind == "webauthn.get" else "format"
    except Exception:
        return "format"
