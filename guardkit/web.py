"""网页防护的中间件和小工具，纯 ASGI，不依赖具体框架，不影响流式输出。"""
import base64
import hashlib
import ipaddress
import json
import re
from collections.abc import Callable
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import unquote

INLINE_SCRIPT = re.compile(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", re.S | re.I)
PERMISSIONS = "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), bluetooth=(), hid=(), midi=()"
HSTS = "max-age=31536000; includeSubDomains"


async def _refuse(send, status: int, why: str) -> None:
    body = json.dumps({"detail": why}, ensure_ascii=False).encode()
    await send({"type": "http.response.start", "status": status, "headers": [
        (b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()), (b"connection", b"close")]})
    await send({"type": "http.response.body", "body": body})


# ---------- 响应头 ----------
def inline_hashes(html_files) -> list[str]:
    """页面里内联 <script> 的 sha256（CSP 用）。"""
    out = []
    for f in html_files:
        try:
            text = Path(f).read_text("utf-8")
        except OSError:
            continue
        for body in INLINE_SCRIPT.findall(text):
            h = "'sha256-" + base64.b64encode(hashlib.sha256(body.encode()).digest()).decode() + "'"
            if h not in out:
                out.append(h)
    return out


def _headers(scope) -> dict[str, str]:
    return {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers") or []}


def is_https(scope) -> bool:
    if scope.get("scheme") == "https":
        return True
    return _headers(scope).get("x-forwarded-proto", "").split(",")[0].strip().lower() == "https"


def cookies_of(scope) -> dict[str, str]:
    raw = _headers(scope).get("cookie", "")
    c = SimpleCookie()
    try:
        c.load(raw)
    except Exception:  # noqa: BLE001 — 坏 Cookie 当没有
        return {}
    return {k: m.value for k, m in c.items()}


class SecurityHeaders:
    """给每个响应加安全头，应用自己设过的不覆盖。给了 version 时，只对 is_owner 认得的请求带上版本号头。"""

    def __init__(self, app, *, csp_value: str, permissions: str = PERMISSIONS, version: str = "",
                 version_header: str = "X-App-Version", is_owner: Callable[[dict], bool] | None = None):
        self.app = app
        self.base = [
            (b"content-security-policy", csp_value.encode()),
            (b"x-frame-options", b"DENY"),
            (b"x-content-type-options", b"nosniff"),
            (b"referrer-policy", b"strict-origin-when-cross-origin"),
            (b"permissions-policy", permissions.encode()),
            (b"cross-origin-opener-policy", b"same-origin"),
        ]
        self.version = (version_header.lower().encode(), version.encode())
        self.is_owner = is_owner or (lambda cookies: False)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        extra = list(self.base)
        if is_https(scope):
            extra.append((b"strict-transport-security", HSTS.encode()))
        try:
            if self.version[1] and self.is_owner(cookies_of(scope)):
                extra.append(self.version)
        except Exception:  # noqa: BLE001
            pass

        async def send_with_headers(msg):
            if msg["type"] == "http.response.start":
                headers = list(msg.get("headers") or [])
                have = {k.lower() for k, _ in headers}
                msg["headers"] = headers + [(k, v) for k, v in extra if k not in have]
            await send(msg)
        await self.app(scope, receive, send_with_headers)


# ---------- 真实地址 ----------
LOOPBACK = ("127.0.0.1", "::1", "localhost")


def parse_cidrs(text: str) -> list:
    """逗号/空白分隔的网段（WAF、CDN 的回源地址）。写错的跳过。"""
    out = []
    for part in re.split(r"[\s,;]+", text or ""):
        if part:
            try:
                out.append(ipaddress.ip_network(part, strict=False))
            except ValueError:
                pass
    return out


def _trusted(ip: str, nets: list) -> bool:
    if ip in LOOPBACK:
        return True
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_loopback or any(a in n for n in nets)


def real_client_ip(peer: str, xff: str, x_real_ip: str, trusted: list) -> str:
    """连接来自受信代理时，按 X-Forwarded-For 从右往左找第一个不受信的地址。

    uvicorn 的 --proxy-headers 可能已经把 peer 改成了 XFF 里的某一跳，所以 peer 本身是受信网段时也继续往左找。
    """
    if not _trusted(peer, trusted):
        return peer or "?"
    hops = [h.strip() for h in (xff or "").split(",") if h.strip()]
    for h in reversed(hops):
        if not _trusted(h, trusted):
            return h
    if x_real_ip.strip() and not _trusted(x_real_ip.strip(), trusted):
        return x_real_ip.strip()
    return (hops[0] if hops else "") or peer or "?"


# ---------- 攻击探测 ----------
# 只看地址（路径加查询串，最多解码两层）和 User-Agent，不看请求体，正文里写什么都不受影响。
PROBE_RULES = [
    ("traversal", re.compile(r"(\.\.[/\\])|([/\\]\.\.(?:$|[?#]))|(/etc/(passwd|shadow))|(win\.ini)|(boot\.ini)", re.I)),
    ("sqli", re.compile(r"('\s*\w*\s*'\s*=\s*')|(\bunion\b[\s/*+]+(all[\s/*+]+)?select\b)|(\bsleep\s*\(\s*\d)|"
                        r"(\bbenchmark\s*\()|(\binformation_schema\b)|(;\s*(drop|truncate|delete|insert|update)\s)|"
                        r"('\s*(or|and|0r|\|\||&&)\s+[\w']+\s*=)|(\bwaitfor\s+delay\b)|(\bextractvalue\s*\()|(\bupdatexml\s*\()", re.I)),
    ("xss", re.compile(r"(<\s*/?\s*script\b)|(javascript\s*:)|(<\s*(svg|img|iframe|body|object|embed)\b[^>]*\bon\w+\s*=)|"
                       r"(\bon(error|load|mouseover|focus)\s*=)|(<\s*iframe\b)|(\bdocument\.cookie\b)", re.I)),
]
SCANNER_UA = re.compile(r"sqlmap|nikto|nmap|masscan|zgrab|acunetix|nessus|openvas|dirbuster|gobuster|dirsearch|"
                        r"wpscan|nuclei|havij|w3af|fimap|arachni|appscan|webinspect|netsparker|awvs|xray|"
                        r"commix|jaeles|feroxbuster|ffuf|whatweb", re.I)


def probe_reason(path: str, query: str, ua: str) -> str:
    """命中的规则名；空串表示放行。"""
    if ua and SCANNER_UA.search(ua):
        return "scanner"
    raw = path + ("?" + query if query else "")
    seen = {raw}
    s = raw
    for _ in range(2):
        s = unquote(s.replace("+", " "))
        seen.add(s)
    for text in seen:
        for name, rx in PROBE_RULES:
            if rx.search(text):
                return name
    return ""


class ProbeFilter:
    """挡掉 SQL 注入、XSS、路径穿越探测和扫描器 UA，回 403。on_block(原因, 地址) 用来计数或记日志。"""

    def __init__(self, app, on_block: Callable[[str, str], None] | None = None):
        self.app, self.on_block = app, on_block

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        raw_path = scope.get("raw_path")
        path = raw_path.decode("latin-1") if raw_path else scope.get("path", "")
        query = (scope.get("query_string") or b"").decode("latin-1")
        why = probe_reason(path, query, _headers(scope).get("user-agent", ""))
        if not why:
            return await self.app(scope, receive, send)
        if self.on_block:
            try:
                self.on_block(why, path)
            except Exception:  # noqa: BLE001
                pass
        await _refuse(send, 403, "请求被拦截")


# ---------- 请求大小 ----------
class BodyLimit:
    """边收边数，超过上限立刻回 413，不等整个请求收完。

    limit_for(路径) 返回这个路径的上限字节数，None 表示不管。管到的请求会先整个收进内存，上限别设太大。
    """

    def __init__(self, app, limit_for: Callable[[str], int | None]):
        self.app, self.limit_for = app, limit_for

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("method") in ("GET", "HEAD", "OPTIONS"):
            return await self.app(scope, receive, send)
        limit = self.limit_for(scope.get("path", ""))
        if limit is None:
            return await self.app(scope, receive, send)
        try:
            declared = int(_headers(scope).get("content-length") or 0)
        except ValueError:
            declared = 0
        if declared > limit:
            return await _refuse(send, 413, "请求太大")
        body, more = bytearray(), True
        while more:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body += message.get("body", b"")
            more = message.get("more_body", False)
            if len(body) > limit:
                return await _refuse(send, 413, "请求太大")
        sent = False

        async def replay():
            nonlocal sent
            if sent:
                return await receive()
            sent = True
            return {"type": "http.request", "body": bytes(body), "more_body": False}

        await self.app(scope, replay, send)
