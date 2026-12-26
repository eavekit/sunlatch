"""限频、锁定、封禁时长、一次性随机数、动态验证码、日志打码。"""
import logging
import time

from sunlatch import totp
from sunlatch.limits import DAY, HOUR, Lockout, RateLimiter, ban_seconds, source_key
from sunlatch.once import Once
from sunlatch.redact import RedactFilter, redact

SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


def test_window():
    r = RateLimiter(3, 60)
    assert [r.hit("a", 100) for _ in range(4)] == [True, True, True, False]
    assert r.hit("b", 100) and r.hit("a", 160)


def test_memory_is_bounded():
    r, lock = RateLimiter(3, 60, max_keys=50), Lockout(1, 60, 60, max_keys=50)
    for i in range(500):
        r.hit(str(i), 1)
        lock.fail(str(i), 1)
    assert len(r) == 50 and len(lock.locked) == 50 and lock.blocked("499", 1) == 60


def test_lockout():
    lock = Lockout(3, 60, 600)
    for _ in range(2):
        lock.fail("a", 100)
    lock.ok("a")
    for t in (100, 120, 161):  # 第一次已经过了窗口
        lock.fail("a", t)
    assert lock.blocked("a", 161) == 0
    lock.fail("a", 162)
    assert lock.blocked("a", 162) == 600 and lock.blocked("a", 763) == 0 and lock.blocked("b", 162) == 0


def test_ban_doubles():
    assert [ban_seconds(n) // HOUR for n in range(4)] == [1, 2, 4, 8] and ban_seconds(99) == 30 * DAY
    assert ban_seconds(9, longest=7 * DAY) == 7 * DAY


def test_source_key():
    assert source_key("2001:db8::1") == source_key("2001:db8::ffff") != source_key("2001:db8:0:1::1")
    assert source_key("::ffff:1.2.3.4") == source_key("1.2.3.4") == "1.2.3.4" and source_key("?") == "?"


def test_once():
    now = [0]
    once = Once(10, limit=2, clock=lambda: now[0])
    a = once.put("a")
    assert once.take(a) == "a" and once.take(a) is None
    b, c, d = once.put("b"), once.put("c"), once.put("d")
    assert once.take(b) is None and once.take(c) == "c"
    now[0] = 10
    assert once.take(d) is None


def test_codes():
    # RFC 6238 附录 B，取后 6 位
    assert [totp.code_at(SECRET, t // 30) for t in (59, 1111111109, 20000000000)] == ["287082", "081804", "353130"]
    code = totp.code_at(SECRET, 100)
    assert totp.match(SECRET, code, now=3000) == totp.match(SECRET, code, now=3030) == 100
    assert totp.match(SECRET, code, 100, now=3000) is None and totp.match(SECRET, code, now=3060) is None
    assert totp.match(SECRET, "１２３", now=3000) is None
    assert totp.code_at("jbswy3dpehpk3pxp", 1) == totp.code_at("JBSWY3DPEHPK3PXP", 1)
    assert totp.link("S", "个人 Agent", "a b") == "otpauth://totp/%E4%B8%AA%E4%BA%BA%20Agent:a%20b?secret=S&issuer=%E4%B8%AA%E4%BA%BA%20Agent"


def test_redact():
    text = redact("a.b@example.com 1.2.3.4 2001:db8::1 12:30:45 token=abc Authorization: Bearer xyz")
    assert text == "***@*** 1.2.*.* [ipv6] 12:30:45 token=*** Authorization: ***"
    record = logging.LogRecord("x", 20, "", 0, "key=%s", ("abc",), None)
    assert RedactFilter().filter(record) and record.getMessage() == "key=***"


def test_redact_long_text():
    """别人给的长文字也可能进日志，花的时间只能跟着长度走。"""
    began = time.perf_counter()
    for text in ("a" * 50_000, "a@" + "a." * 25_000, "a@" * 25_000, ":" * 50_000 + "g", "a:" * 25_000 + "g", "f" * 50_000 + "g"):
        redact(text)
    assert time.perf_counter() - began < 2
    assert redact("a@b.cc+d@e.ff") == "***@******@***" and redact("a" * 100 + "@b.cc") == "***@***"
    assert redact("a@b 12:30 fe80::1") == "a@b 12:30 [ipv6]"
