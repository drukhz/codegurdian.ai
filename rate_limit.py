"""
rate_limit.py - A small, thread-safe sliding-window rate limiter.

Used by the app to protect the Gemini API quota and the server's CPU when the app is public:
  * per session : at most N analyses per minute for one browser session
  * server-wide : at most M analyses per minute for everyone together

Plain Python with no Streamlit imports, so it can be unit-tested with a fake clock.
"""

import threading
import time
from collections import deque
from collections.abc import Callable


class RateLimitExceeded(Exception):
    """Raised when a limit is hit. `retry_after` = whole seconds until the next request is allowed."""

    def __init__(self, retry_after: int, scope: str = "session"):
        self.retry_after = retry_after
        self.scope = scope
        who = "this session" if scope == "session" else "the server (all users together)"
        super().__init__(f"Rate limit reached for {who}. Please wait {retry_after} second(s) and try again.")


class RateLimiter:
    """Allows at most `max_calls` within any `window_seconds` period."""

    def __init__(self, max_calls: int, window_seconds: float = 60.0, clock: Callable[[], float] = time.monotonic):
        if max_calls < 1:
            raise ValueError("max_calls must be at least 1")
        self.max_calls = max_calls
        self.window = window_seconds
        self._clock = clock
        self._calls: deque[float] = deque()
        self._lock = threading.Lock()

    def _drop_old(self, now: float) -> None:
        while self._calls and now - self._calls[0] >= self.window:
            self._calls.popleft()

    def retry_after(self) -> int:
        """0 if a call is allowed right now, otherwise the whole seconds to wait (at least 1)."""
        with self._lock:
            now = self._clock()
            self._drop_old(now)
            if len(self._calls) < self.max_calls:
                return 0
            return max(1, int(self._calls[0] + self.window - now + 0.999))

    def record(self) -> None:
        """Counts one call (use after retry_after() returned 0)."""
        with self._lock:
            self._calls.append(self._clock())

    def try_acquire(self) -> int:
        """Atomically checks AND counts. Returns 0 if allowed (and counted), else the seconds to wait."""
        with self._lock:
            now = self._clock()
            self._drop_old(now)
            if len(self._calls) < self.max_calls:
                self._calls.append(now)
                return 0
            return max(1, int(self._calls[0] + self.window - now + 0.999))


def acquire_both(session: RateLimiter, server: RateLimiter | None) -> None:
    """Checks the per-session limit first, then the server-wide one. Counts the call in both only
    if both allow it. Raises RateLimitExceeded otherwise (nothing is counted)."""
    wait = session.retry_after()
    if wait:
        raise RateLimitExceeded(wait, "session")
    if server is not None:
        wait = server.try_acquire()
        if wait:
            raise RateLimitExceeded(wait, "server")
    session.record()
