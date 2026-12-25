"""动态验证码（RFC 6238）：每 30 秒换一个 6 位数，常见的验证器应用都认。"""
import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

STEP = 30


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode()


def code_at(secret: str, step: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    if len(key) < 10:  # 老的验证器密钥有 10 字节的，再短就不正常。空密钥的码谁都能算，常见的来路是密文解不开、拿到一个空串
        raise ValueError("验证器密钥是空的或太短，至少要 10 字节")
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    at = mac[-1] & 15
    return f"{(struct.unpack('>I', mac[at:at + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def match(secret: str, code: str, last_step: int = 0, now: float | None = None, *, window: int = 1) -> int | None:
    """对了返回这个码属于哪一格，前后各容 window 格，默认手机快慢半分钟都算对。用过的格子（last_step 及以前）不再认。"""
    step, found = int(time.time() if now is None else now) // STEP, None
    for s in range(step - window, step + window + 1):
        if hmac.compare_digest(code_at(secret, s).encode(), code.encode("utf-8", "surrogatepass")) and s > last_step:
            found = s
    return found


def link(secret: str, issuer: str, account: str = "") -> str:
    label = f"{quote(issuer)}:{quote(account)}" if account else quote(issuer)
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}"
