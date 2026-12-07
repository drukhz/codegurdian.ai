"""Sliding-window rate limiter (fake clock, no sleeping)."""

import threading

import pytest

from rate_limit import RateLimiter, RateLimitExceeded, acquire_both


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


def test_per_session_limit_and_window_reset():
    clock = FakeClock()
    session = RateLimiter(5, 60, clock=clock)
    for _ in range(5):
        acquire_both(session, None)
    with pytest.raises(RateLimitExceeded) as exc:
        acquire_both(session, None)
    assert exc.value.scope == "session" and exc.value.retry_after == 60
    clock.now = 59.5
    with pytest.raises(RateLimitExceeded) as exc:
        acquire_both(session, None)
    assert exc.value.retry_after == 1
    clock.now = 60.0                     # the first call has left the window
    acquire_both(session, None)


def test_global_limit_across_sessions():
    clock = FakeClock()
    server = RateLimiter(3, 60, clock=clock)
    sessions = [RateLimiter(5, 60, clock=clock) for _ in range(4)]
    for s in sessions[:3]:
        acquire_both(s, server)
    with pytest.raises(RateLimitExceeded) as exc:
        acquire_both(sessions[3], server)
    assert exc.value.scope == "server"
    assert sessions[3].retry_after() == 0   # a blocked request is not counted against the session
    clock.now = 61
    acquire_both(sessions[3], server)


def test_session_block_does_not_use_server_quota():
    clock = FakeClock()
    server = RateLimiter(10, 60, clock=clock)
    session = RateLimiter(1, 60, clock=clock)
    acquire_both(session, server)
    with pytest.raises(RateLimitExceeded):
        acquire_both(session, server)
    assert len(server._calls) == 1


def test_thread_safety():
    limiter = RateLimiter(50, 60)
    allowed = []
    lock = threading.Lock()

    def worker():
        for _ in range(20):
            if limiter.try_acquire() == 0:
                with lock:
                    allowed.append(1)

    threads = [threading.Thread(target=worker) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(allowed) == 50


def test_invalid_limit():
    with pytest.raises(ValueError):
        RateLimiter(0)
