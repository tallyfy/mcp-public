"""Limit callers whose bearer tokens keep failing (tallyfy/mcp#1894).

Every limit here, and the exemption for a valid token, holds only on the MCP
transport (``MCP_TRANSPORT_PATHS``). Off it the middleware takes any bearer
off the request first, so it is never checked or counted, and the request
spends from the per-address bucket like one with no token. That bucket can
refuse a valid token's request from a busy shared address, which is the trade
middleware/rate_limit.py records.

A request that presents a bearer token the verifier refuses is one failed
authentication. Each one is counted twice, in fixed windows of
``AUTH_FAILURE_WINDOW_SECONDS``: against the caller's address, and against the
whole server. The second count is what holds when a caller changes address on
every request, because no single address ever reaches its own limit.

Who is named for refusal once a count is reached, until the window ends:

* An address at ``AUTH_FAILURE_MAX_PER_IP``.
* Once the whole server is at ``AUTH_FAILURE_MAX_GLOBAL``, every address that
  has not authenticated successfully in the last ``PROVEN_SECONDS``.

The middleware then checks that caller's token (middleware/rate_limit.py). A
token Tallyfy's key signed that has not expired goes through, so nothing sent
from a caller's own address, or from every other address, locks out a caller
who holds a valid token. A signed token that has expired goes no further
either, but the middleware answers it with the 401 and challenge that tell
its client to renew it. So a flood cannot stop a client renewing, at an
address the server knows or at a new one, and a replay of an expired token
costs what any refused token costs, whatever address sends it. Any other
token gets 429.

A third limit is on requests in flight. Each bearer request on the transport
is held from the moment it passes the check until it is answered, and an
address with ``AUTH_IN_FLIGHT_MAX_PER_IP`` held is refused in the same way, so
it cannot send a burst in parallel that all passes before the first failure is
counted. A request in flight is not a failure: it adds to neither count
above, so load from callers with valid tokens turns no failure limit on.

An address that has authenticated successfully in that time is "proven".
All of its limits are ``PROVEN_FACTOR`` times higher. Many people share one
address behind an office network or an AI client's servers, and somebody else
flooding the server must not shut them out. The whole-server limit still
holds for proven addresses, only higher, because anybody can prove an address
with one free account's token. Over it, only a valid token reaches the
verifier from a proven address, as from any other.

The counts and the proven marks live in ``utils.shared_store`` (Redis, with
process memory as the fallback). This class also keeps its own copy of what it
last read, and ``may_refuse`` answers from that copy alone. So a request that
is nowhere near a limit costs a dictionary read, and Redis is asked only when a
failure is recorded, an address is first seen to succeed, or a limit is reached.
"""

from __future__ import annotations

import threading
import time
from typing import Callable, Dict, Optional

from constants import (
    AUTH_FAILURE_MAX_GLOBAL,
    AUTH_FAILURE_MAX_PER_IP,
    AUTH_FAILURE_WINDOW_SECONDS,
    AUTH_IN_FLIGHT_MAX_PER_IP,
    AUTH_PROVEN_FACTOR,
    AUTH_PROVEN_REFRESH_SECONDS,
    AUTH_PROVEN_SECONDS,
    AUTH_REFUSAL_ROWS_PER_WINDOW,
)
from utils.shared_store import MemoryStore, SharedStore, get_store

# Set in constants.py with the other limits.
PROVEN_SECONDS = AUTH_PROVEN_SECONDS
PROVEN_REFRESH_SECONDS = AUTH_PROVEN_REFRESH_SECONDS
PROVEN_FACTOR = AUTH_PROVEN_FACTOR
REFUSAL_ROWS_PER_WINDOW = AUTH_REFUSAL_ROWS_PER_WINDOW

LIMIT_PER_IP = "auth_failures_ip"
LIMIT_GLOBAL = "auth_failures_global"
LIMIT_IN_FLIGHT = "auth_in_flight_ip"


class AuthFailureLimit:
    """Counts failed authentications and requests in flight, and says who is over a limit."""

    def __init__(self, store: Optional[SharedStore] = None, *, clock: Callable[[], float] = time.time,
                 window: int = AUTH_FAILURE_WINDOW_SECONDS, per_ip: int = AUTH_FAILURE_MAX_PER_IP,
                 whole_server: int = AUTH_FAILURE_MAX_GLOBAL,
                 in_flight: int = AUTH_IN_FLIGHT_MAX_PER_IP) -> None:
        self._store = store or get_store()
        self._clock = clock
        self._seen = MemoryStore(clock)
        # Requests in flight by address: passed the check, not answered yet.
        self._held_lock = threading.Lock()
        self._held: Dict[str, int] = {}
        self.window = window
        self.per_ip = per_ip
        self.whole_server = whole_server
        self.in_flight = in_flight

    def _key(self, kind: str, ip: str = "") -> str:
        """A key for this window. It names the window, so a new window starts at zero."""
        return f"auth:{kind}:{int(self._clock() // self.window)}:{ip[:64]}"

    def _count(self, key: str) -> int:
        return int(self._seen.get(key) or 0)

    def _failed_everywhere(self) -> int:
        """Failed authentications from every address in this window, as this process last read them."""
        return self._count(self._key("failed-all"))

    def _in_flight(self, ip: str) -> int:
        return self._held.get(ip[:64], 0)

    def retry_after(self) -> int:
        """Seconds until the current window ends."""
        return max(1, int(self.window - self._clock() % self.window))

    # -- answered from this process's own copy ----------------------------

    def failures(self, ip: str) -> int:
        """Failed authentications from this address in this window, as this process last read them."""
        return self._count(self._key("failed", ip))

    def hold(self, ip: str) -> None:
        """Count a request as in flight from its address until ``release``."""
        with self._held_lock:
            self._held[ip[:64]] = self._held.get(ip[:64], 0) + 1

    def release(self, ip: str) -> None:
        """Stop counting a request ``hold`` counted, once it is answered."""
        with self._held_lock:
            left = self._held.get(ip[:64], 0) - 1
            if left > 0:
                self._held[ip[:64]] = left
            else:
                self._held.pop(ip[:64], None)

    def may_refuse(self, ip: str) -> bool:
        """Whether a count has reached its limit, so ``refusal`` must be asked."""
        return (self.failures(ip) >= self.per_ip or self._failed_everywhere() >= self.whole_server
                or self._in_flight(ip) >= self.in_flight)

    def proven_here(self, ip: str) -> bool:
        """Whether this process has seen the address succeed in the last hour."""
        return self._seen.get(f"auth:proven:{ip[:64]}") is not None

    def first_refusal(self, ip: str) -> bool:
        """True for an address's first refusal in a window, ``REFUSAL_ROWS_PER_WINDOW`` times at most.

        A flood must not fill the durable record or its queue, so the caller
        files a row only when this says so.
        """
        if self._seen.get(self._key("refused", ip)) or self._count(self._key("refused-all")) >= REFUSAL_ROWS_PER_WINDOW:
            return False
        self._seen.put(self._key("refused", ip), "1", self.window)
        self._seen.increment(self._key("refused-all"), self.window)
        return True

    # -- these may wait on Redis, so async code calls them in a worker thread --

    def refusal(self, ip: str) -> Optional[str]:
        """Which limit refuses this address now, or None.

        It asks the store only for an address this process has not seen prove
        itself, so for one it has, it costs no wait.
        """
        if not self.may_refuse(ip):
            return None
        factor = PROVEN_FACTOR if self._is_proven(ip) else 1
        if self.failures(ip) >= self.per_ip * factor:
            return LIMIT_PER_IP
        if self._failed_everywhere() >= self.whole_server * factor:
            return LIMIT_GLOBAL
        if self._in_flight(ip) >= self.in_flight * factor:
            return LIMIT_IN_FLIGHT
        return None

    def record_failure(self, ip: str) -> None:
        """Count one failed authentication against the address and the whole server.

        The copy keeps the higher of what it had plus this failure and what the
        store answers, so a store that has just fallen back to memory, and counts
        from 0 again, cannot lower a count in the middle of a window.
        """
        for key in (self._key("failed", ip), self._key("failed-all")):
            count = max(self._count(key) + 1, self._store.increment(key, self.window))
            self._seen.put(key, str(count), self.window)

    def record_success(self, ip: str) -> None:
        """Mark the address proven. Callers skip this while ``proven_here`` is true."""
        self._store.put(f"auth:proven:{ip[:64]}", "1", PROVEN_SECONDS)
        self._seen.put(f"auth:proven:{ip[:64]}", "1", PROVEN_REFRESH_SECONDS)

    def _is_proven(self, ip: str) -> bool:
        if self.proven_here(ip):
            return True
        if self._store.get(f"auth:proven:{ip[:64]}") is None:
            return False
        self._seen.put(f"auth:proven:{ip[:64]}", "1", PROVEN_REFRESH_SECONDS)
        return True
