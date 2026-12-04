"""A small in-memory counter of events per key inside a sliding time window.

Used for per-user upload caps and for pausing logins after repeated wrong passwords. State
lives in this process only (one instance, like the request limiter) and the number of tracked
keys is bounded, so a flood of distinct keys cannot grow it without limit.
"""

import math
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable

MAX_TRACKED_KEYS = 10_000


class WindowLimiter:
    def __init__(
        self,
        limit: int,
        window_seconds: float,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.limit = limit
        self.window = window_seconds
        self._clock = clock
        self._events: OrderedDict[object, deque[float]] = OrderedDict()
        self._lock = threading.Lock()

    def _recent(self, key: object, now: float) -> deque[float]:
        events = self._events.get(key)
        if events is None:
            return deque()
        while events and now - events[0] >= self.window:
            events.popleft()
        return events

    def blocked_for(self, key: object) -> int | None:
        """Whole seconds until another event is allowed, or None if one is allowed now."""
        with self._lock:
            now = self._clock()
            events = self._recent(key, now)
            if len(events) < self.limit:
                return None
            return max(1, math.ceil(self.window - (now - events[0])))

    def record(self, key: object) -> None:
        with self._lock:
            now = self._clock()
            events = self._recent(key, now)
            events.append(now)
            self._events[key] = events
            self._events.move_to_end(key)
            while len(self._events) > MAX_TRACKED_KEYS:
                self._events.popitem(last=False)

    def clear(self, key: object) -> None:
        with self._lock:
            self._events.pop(key, None)
