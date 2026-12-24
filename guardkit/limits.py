"""限频、连错锁定、封多久。前两样只放内存，重启后清零。"""
import ipaddress
import threading
import time
from collections import OrderedDict, deque

HOUR = 3600
DAY = 24 * HOUR


def source_key(ip: str) -> str:
    """限频和封禁按这个算来源：IPv6 一户人家有整段 /64，换着地址来也算同一个。"""
    try:
        found = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    found = getattr(found, "ipv4_mapped", None) or found
    return str(ipaddress.ip_network(f"{found}/64", strict=False)) if found.version == 6 else str(found)


def ban_seconds(previous: int, first: int = HOUR, longest: int = 30 * DAY) -> int:
    """首次 first 秒，再犯翻倍，最长 longest 秒。"""
    return min(first * 2 ** min(previous, 30), longest)


class RateLimiter:
    """滑动窗口：seconds 秒内最多 limit 次。"""

    def __init__(self, limit: int, seconds: float, *, max_keys: int = 10_000, clock=time.monotonic):
        self.limit, self.seconds, self.max_keys, self.clock = limit, seconds, max_keys, clock
        self._hits: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()

    def __len__(self) -> int:
        return len(self._hits)

    def hit(self, key: str, now: float | None = None) -> bool:
        """记一次，没超限返回 True。超限的请求不计数，窗口过去就恢复。"""
        with self._lock:
            now = self.clock() if now is None else now
            hits = self._hits.setdefault(key, deque())
            self._hits.move_to_end(key)
            while hits and hits[0] <= now - self.seconds:
                hits.popleft()
            # 地址多到放不下时丢掉最久没出现的，内存不会一直涨
            while len(self._hits) > self.max_keys:
                self._hits.popitem(last=False)
            if len(hits) >= self.limit:
                return False
            hits.append(now)
            return True


class Lockout:
    """window 秒内错 limit 次，就锁 lock 秒。试对了清零。"""

    def __init__(self, limit: int = 5, window: float = 600, lock: float = 600, *, max_keys: int = 10_000, clock=time.time):
        self.limit, self.window, self.lock, self.max_keys, self.clock = limit, window, lock, max_keys, clock
        self.fails: OrderedDict[str, list[float]] = OrderedDict()
        self.locked: OrderedDict[str, float] = OrderedDict()
        self._guard = threading.Lock()

    def blocked(self, key: str, now: float | None = None) -> float:
        """还要锁多少秒，0 表示没锁。"""
        return max(0.0, self.locked.get(key, 0) - (self.clock() if now is None else now))

    def fail(self, key: str, now: float | None = None) -> None:
        now = self.clock() if now is None else now
        with self._guard:
            recent = [t for t in self.fails.pop(key, []) if t > now - self.window] + [now]
            if len(recent) >= self.limit:
                self.locked.pop(key, None)
                self.locked[key] = now + self.lock
            else:
                self.fails[key] = recent
            while len(self.fails) > self.max_keys:
                self.fails.popitem(last=False)
            # 先清到期的；还放不下才丢最早锁的
            if len(self.locked) > self.max_keys:
                for k in [k for k, until in self.locked.items() if until <= now]:
                    del self.locked[k]
                while len(self.locked) > self.max_keys:
                    self.locked.popitem(last=False)

    def ok(self, key: str) -> None:
        with self._guard:
            self.fails.pop(key, None)
