import asyncio

import pytest

from guardkit.web import BodyLimit, ProbeFilter, SecurityHeaders, inline_hashes, parse_cidrs, probe_reason, real_client_ip


async def echo(scope, receive, send):
    size = len((await receive()).get("body", b"")) if scope["method"] == "POST" else 0
    await send({"type": "http.response.start", "status": 200, "headers": [(b"x-frame-options", b"SAMEORIGIN")]})
    await send({"type": "http.response.body", "body": str(size).encode()})


def call(app, path="/", *, parts=(b"",), headers=(), query=b"", method="POST"):
    sent, inbox = [], [{"type": "http.request", "body": p, "more_body": i < len(parts) - 1} for i, p in enumerate(parts)]

    async def receive():
        return inbox.pop(0)

    async def send(message):
        sent.append(message)

    asyncio.run(app({"type": "http", "method": method, "path": path, "query_string": query, "headers": list(headers), "scheme": "http"}, receive, send))
    return sent[0]["status"], dict(sent[0]["headers"]), sent[1]["body"], len(inbox)


def test_body_limit():
    app = BodyLimit(echo, lambda path: 10 if path == "/small" else None)
    assert call(app, "/small", parts=(b"12345", b"67890"))[::2] == (200, b"10")
    status, _, _, unread = call(app, "/small", parts=(b"12345",) * 9)  # 不带长度、分块发来的
    assert (status, unread) == (413, 6)
    assert call(app, "/small", headers=[(b"content-length", b"11")])[0] == 413
    assert call(app, "/big", parts=(b"1" * 100,))[::2] == (200, b"100")
    assert call(app, "/small", method="GET")[0] == 200


def test_headers():
    app = SecurityHeaders(echo, csp_value="default-src 'self'", version="7", is_owner=lambda c: c.get("me") == "1")
    _, plain, _, _ = call(app)
    assert plain[b"content-security-policy"] == b"default-src 'self'" and plain[b"x-frame-options"] == b"SAMEORIGIN"
    assert b"strict-transport-security" not in plain and b"x-app-version" not in plain
    _, mine, _, _ = call(app, headers=[(b"cookie", b"me=1"), (b"x-forwarded-proto", b"https")])
    assert mine[b"x-app-version"] == b"7" and b"strict-transport-security" in mine


def test_inline_hashes(tmp_path):
    (tmp_path / "a.html").write_text("<script>hi</script><script src='x.js'></script><script>hi</script>")
    assert inline_hashes([tmp_path / "a.html", tmp_path / "none.html"]) == ["'sha256-j0NDRmSPa5bfid2pAcUXaxCm2Dlh3TwayItZstwyeqQ='"]


def test_probe():
    seen = []
    app = ProbeFilter(echo, lambda why, path: seen.append(why))
    assert call(app, query=b"q=%3Cscript%3E")[0] == 403 and seen == ["xss"]
    assert call(app, query="q=明天 9 点".encode())[0] == 200


@pytest.mark.parametrize(("path", "query", "agent", "why"), [
    ("/x", "f=..%252Fetc%252Fpasswd", "", "traversal"), ("/a/../b", "", "", "traversal"), ("/", "id=1'0R'1'='1", "", "sqli"), ("/", "id=1 union select 1", "", "sqli"),
    ("/", "", "sqlmap/1.8", "scanner"), ("/file", "name=report..final.pdf", "", ""), ("/todo", "q=小明's 笔记", "Mozilla/5.0", "")])
def test_probe_reason(path, query, agent, why):
    assert probe_reason(path, query, agent) == why


def test_real_client_ip():
    waf = parse_cidrs("39.96.0.0/16, 2408:4000::/32, bad")
    assert len(waf) == 2
    assert real_client_ip("8.8.8.8", "1.1.1.1", "1.1.1.1", waf) == "8.8.8.8"  # 外面直接连，头随便写都不信
    assert real_client_ip("127.0.0.1", "6.6.6.6, 203.0.113.9, 39.96.1.2", "", waf) == "203.0.113.9"  # 最左边是伪造的
    assert real_client_ip("39.96.1.2", "203.0.113.9, 39.96.1.2", "", waf) == "203.0.113.9"
    assert real_client_ip("127.0.0.1", "203.0.113.9, 39.96.1.2", "", []) == "39.96.1.2"
