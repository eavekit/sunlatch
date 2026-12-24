"""短时间有效、只能取一次的东西，比如登录时的随机数。只放内存，重启就作废。"""
import secrets
import threading
import time
from collections import OrderedDict
from typing import Any


class Once:
    def __init__(self, seconds: float, *, limit: int = 1000, clock=time.monotonic):
        self.seconds, self.limit, self.clock = seconds, limit, clock
        self._kept: OrderedDict[str, tuple[float, Any]] = OrderedDict()
        self._lock = threading.Lock()

    def put(self, value: Any) -> str:
        key = secrets.token_urlsafe(24)
        with self._lock:
            now = self.clock()
            while self._kept and (len(self._kept) >= self.limit or next(iter(self._kept.values()))[0] <= now):
                self._kept.popitem(last=False)
            self._kept[key] = (now + self.seconds, value)
        return key

    def take(self, key: str) -> Any | None:
        with self._lock:
            until, value = self._kept.pop(key, (0, None))
            return value if until > self.clock() else None
