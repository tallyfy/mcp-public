"""Counters and short-lived keys that outlive a restart (tallyfy/mcp#1894).

The failed-authentication limiter and the ``send_to_support`` limits both keep
state a restart must not clear, and that a second process would have to share.
``SharedStore`` keeps it in Redis when ``REDIS_URL`` is set, and in process
memory otherwise.

Memory is also the fallback while Redis cannot be reached, so a Redis outage
never fails a request. The limits then hold per process until Redis answers
again, and anything written to memory in that time stays there.

Every Redis key is written under ``KEY_PREFIX``, because the chat host keeps
its own counters in the same Redis.

The calls block for at most ``SOCKET_TIMEOUT_SECONDS``, so async code runs them
in a worker thread.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from constants import (
    SHARED_STORE_MEMORY_MAX_KEYS,
    SHARED_STORE_RETRY_SECONDS,
    SHARED_STORE_SOCKET_TIMEOUT_SECONDS,
)

try:  # A build with no Redis client installed runs on memory alone.
    import redis
except ImportError:  # pragma: no cover - the pinned requirements install it
    redis = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

ENV_URL = "REDIS_URL"
KEY_PREFIX = "mcp-server:"
# Set in constants.py with the other limits: how long a Redis call may wait, how
# long to use memory after a Redis error, and the most keys memory holds (past
# it, the oldest writes go first).
SOCKET_TIMEOUT_SECONDS = SHARED_STORE_SOCKET_TIMEOUT_SECONDS
RETRY_SECONDS = SHARED_STORE_RETRY_SECONDS
MEMORY_MAX_KEYS = SHARED_STORE_MEMORY_MAX_KEYS


class MemoryStore:
    """The store's operations in process memory, with expiry and a size cap."""

    def __init__(self, clock: Callable[[], float] = time.time, max_keys: int = MEMORY_MAX_KEYS) -> None:
        self._clock = clock
        self._max_keys = max_keys
        self._lock = threading.Lock()
        self._data: Dict[str, Tuple[float, Any]] = {}

    def _read(self, key: str) -> Any:
        entry = self._data.get(key)
        if entry is None:
            return None
        if entry[0] <= self._clock():
            del self._data[key]
            return None
        return entry[1]

    def _write(self, key: str, value: Any, ttl: float) -> None:
        # Removed first so the key moves to the end, which keeps the dict in write order.
        self._data.pop(key, None)
        self._data[key] = (self._clock() + ttl, value)
        if len(self._data) > self._max_keys:
            now = self._clock()
            for stale in [name for name, (expires, _) in self._data.items() if expires <= now]:
                del self._data[stale]
            while len(self._data) > self._max_keys:
                del self._data[next(iter(self._data))]

    def increment(self, key: str, ttl: float, by: int = 1) -> int:
        with self._lock:
            count = int(self._read(key) or 0) + by
            self._write(key, count, ttl)
            return count

    def get(self, key: str) -> Optional[str]:
        with self._lock:
            value = self._read(key)
            return None if value is None else str(value)

    def put(self, key: str, value: str, ttl: float) -> None:
        with self._lock:
            self._write(key, value, ttl)

    def take(self, key: str) -> Optional[str]:
        with self._lock:
            value = self._read(key)
            self._data.pop(key, None)
            return None if value is None else str(value)

    def append(self, key: str, value: str, ttl: float, keep: int) -> None:
        with self._lock:
            items = [*(self._read(key) or []), value]
            self._write(key, items[-keep:], ttl)

    def items(self, key: str) -> List[str]:
        with self._lock:
            return list(self._read(key) or [])


class _RedisStore:
    """The same operations on a Redis client that decodes its answers to text."""

    def __init__(self, client: Any) -> None:
        self._client = client

    def increment(self, key: str, ttl: float, by: int = 1) -> int:
        pipe = self._client.pipeline()
        pipe.incrby(KEY_PREFIX + key, by)
        pipe.expire(KEY_PREFIX + key, int(ttl))
        return int(pipe.execute()[0])

    def get(self, key: str) -> Optional[str]:
        return self._client.get(KEY_PREFIX + key)

    def put(self, key: str, value: str, ttl: float) -> None:
        self._client.set(KEY_PREFIX + key, value, ex=int(ttl))

    def take(self, key: str) -> Optional[str]:
        return self._client.getdel(KEY_PREFIX + key)

    def append(self, key: str, value: str, ttl: float, keep: int) -> None:
        pipe = self._client.pipeline()
        pipe.rpush(KEY_PREFIX + key, value)
        pipe.ltrim(KEY_PREFIX + key, -keep, -1)
        pipe.expire(KEY_PREFIX + key, int(ttl))
        pipe.execute()

    def items(self, key: str) -> List[str]:
        return list(self._client.lrange(KEY_PREFIX + key, 0, -1))


class SharedStore:
    """Redis when it is set up and answering, process memory otherwise.

    * ``increment(key, ttl, by=1)``: add ``by`` to a counter in one step and
      return the new count. ``by=-1`` takes back an earlier one.
    * ``put(key, value, ttl)``, ``get(key)`` and ``take(key)``: one text value;
      ``take`` reads it and deletes it in one step.
    * ``append(key, value, ttl, keep)`` and ``items(key)``: a short list that
      keeps its last ``keep`` values.

    Every write sets the key to expire ``ttl`` seconds later.
    """

    def __init__(self, url: Optional[str] = None, *, client: Any = None,
                 clock: Callable[[], float] = time.time) -> None:
        self._clock = clock
        self._memory = MemoryStore(clock)
        self._redis: Optional[_RedisStore] = None
        self._retry_at = 0.0
        if client is None and url and redis is not None:
            client = _client_from_url(url)
        if client is not None:
            self._redis = _RedisStore(client)

    def degraded(self) -> bool:
        """True while Redis is set up but this store is using memory after a Redis error.

        A caller whose limits must not start again from empty memory, such as
        ``send_to_support``, refuses while this is true. A store with no Redis
        set up is never degraded: memory is all it has.
        """
        return self._redis is not None and self._clock() < self._retry_at

    def _run(self, operation: str, *args: Any) -> Any:
        if self._redis is not None and self._clock() >= self._retry_at:
            try:
                return getattr(self._redis, operation)(*args)
            except Exception as exc:  # A store that is down must never fail the request.
                self._retry_at = self._clock() + RETRY_SECONDS
                logger.warning("shared store: Redis failed on %s (%s), using process memory for %d seconds",
                               operation, type(exc).__name__, int(RETRY_SECONDS))
        return getattr(self._memory, operation)(*args)

    def increment(self, key: str, ttl: float, by: int = 1) -> int:
        return self._run("increment", key, ttl, by)

    def get(self, key: str) -> Optional[str]:
        return self._run("get", key)

    def put(self, key: str, value: str, ttl: float) -> None:
        self._run("put", key, value, ttl)

    def take(self, key: str) -> Optional[str]:
        return self._run("take", key)

    def append(self, key: str, value: str, ttl: float, keep: int) -> None:
        self._run("append", key, value, ttl, keep)

    def items(self, key: str) -> List[str]:
        return self._run("items", key)


def _client_from_url(url: str) -> Any:
    """A Redis client for ``url``, or None when the URL cannot name one.

    from_url opens no connection, the first command does. It raises at once for
    a URL with no ``redis://``, ``rediss://`` or ``unix://`` scheme, such as
    ``mcp-redis:6379``. That must not stop the server starting, so the store
    runs on memory and says why once.
    """
    try:
        return redis.Redis.from_url(
            url, decode_responses=True,
            socket_timeout=SOCKET_TIMEOUT_SECONDS, socket_connect_timeout=SOCKET_TIMEOUT_SECONDS,
        )
    except Exception as exc:  # A bad setting must never stop the server starting.
        logger.error("shared store: %s cannot be used (%s), so counts are kept in process memory",
                     ENV_URL, type(exc).__name__)
        return None


_store: Optional[SharedStore] = None


def get_store() -> SharedStore:
    """The process-wide store, built from ``REDIS_URL`` on first use."""
    global _store
    if _store is None:
        _store = SharedStore(os.getenv(ENV_URL, "").strip() or None)
    return _store
