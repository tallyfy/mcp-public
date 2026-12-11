"""
Rate limiting, bucketed per originating client IP.

Two limits, and every request meets one of them:

* A request with no bearer token spends from a per-IP token bucket held in
  process memory, which stops scanner bursts (e.g. 40+ PHP probe requests in
  seconds) from consuming server resources. So does every request off the
  MCP transport: no route there reads a bearer token, so any bearer it
  carries is taken off first, and it never reaches the verifier.
* A request with a bearer token on the MCP transport is limited by failed
  authentications (tallyfy/mcp#1894). A bearer header used to skip this file outright, so a
  caller with a made-up token was never limited. Now each token the verifier
  refuses is counted against the caller's address and against the whole
  server. Once either count is at its limit, this file checks the token. One
  Tallyfy's key signed that has not expired goes through, so nothing sent
  from the caller's address or from any other can lock out a caller who holds
  a valid token. A signed one that has expired is answered here with the 401
  and challenge that tell its client to renew it. Any other gets 429. Neither
  reaches the verifier. An address with too many bearer requests in flight
  is checked the same way.
  The rules and the reasons are in utils/auth_failure_limit.py.

On the MCP transport a request with a valid token is still not rate-limited
here (it has its own per-user limits elsewhere). The token limits and that
exemption hold only on MCP_TRANSPORT_PATHS. Off the transport a valid bearer is
taken off like any other, so its request spends from the per-address bucket,
and a busy address that many clients share can get 429 on discovery or a token
refresh. That trade is accepted: no route there reads the token, and telling a
valid one apart would mean checking it, which a refused address must never
reach (lead's review of #1899, round 8).

A WebSocket upgrade never gets here. No route serves one, so server.py closes
every one before any layer reads it.
"""

import logging
import time
from collections import defaultdict
from typing import Awaitable, Callable, Optional

import anyio
from anyio.lowlevel import RunVar
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request as StarletteRequest
from starlette.responses import JSONResponse

import metrics
from constants import (
    AUTH_STORE_THREADS,
    RATE_LIMIT_MAX_REQUESTS,
    RATE_LIMIT_WINDOW_SECONDS,
)
from durable_event_log import EVENT_RATE_LIMITED, get_event_log
from middleware.auth_error import (
    MCP_TRANSPORT_PATHS,
    VERIFIER_REJECTED_TOKEN_DESCRIPTION,
    challenge_response,
)
from middleware.request_logging import mark_bearer_dropped, request_authenticated
from utils.auth_failure_limit import AuthFailureLimit
from utils.client_ip import caller_details, is_internal_caller, resolve_client_ip
from utils.tallyfy_auth_provider import SIGNED_EXPIRED, SIGNED_VALID

logger = logging.getLogger(__name__)

LIMIT_REQUESTS = "requests"
# Worker threads for the store calls, set in constants.py with the other limits.
STORE_THREADS = AUTH_STORE_THREADS
_store_threads: RunVar[anyio.CapacityLimiter] = RunVar("mcp_store_threads")


async def _in_store_thread(function: Callable, *args) -> object:
    """Run a call that may wait on the store, in a thread of the store's own pool."""
    try:
        limiter = _store_threads.get()
    except LookupError:
        limiter = anyio.CapacityLimiter(STORE_THREADS)
        _store_threads.set(limiter)
    return await anyio.to_thread.run_sync(function, *args, limiter=limiter)


class _TokenBucket:
    """Simple per-IP token bucket for rate limiting."""

    __slots__ = ("_buckets",)

    def __init__(self):
        # ip -> (tokens_remaining, last_refill_timestamp)
        self._buckets: dict[str, tuple[float, float]] = defaultdict(
            lambda: (float(RATE_LIMIT_MAX_REQUESTS), time.monotonic())
        )

    def allow(self, ip: str) -> bool:
        """Return True if the request is allowed, False if rate-limited."""
        now = time.monotonic()
        tokens, last_refill = self._buckets[ip]

        # Refill tokens based on elapsed time
        elapsed = now - last_refill
        tokens = min(RATE_LIMIT_MAX_REQUESTS, tokens + elapsed * (RATE_LIMIT_MAX_REQUESTS / RATE_LIMIT_WINDOW_SECONDS))

        if tokens >= 1.0:
            self._buckets[ip] = (tokens - 1.0, now)
            return True

        self._buckets[ip] = (tokens, now)
        return False

    def cleanup(self, max_age: float = 300.0):
        """Remove stale entries older than max_age seconds."""
        now = time.monotonic()
        stale = [ip for ip, (_, ts) in self._buckets.items() if now - ts > max_age]
        for ip in stale:
            del self._buckets[ip]


_bucket = _TokenBucket()
_last_cleanup = time.monotonic()
_auth_failures: Optional[AuthFailureLimit] = None


def auth_failure_limit() -> AuthFailureLimit:
    """The process-wide failed-authentication limit, built on first use."""
    global _auth_failures
    if _auth_failures is None:
        _auth_failures = AuthFailureLimit()
    return _auth_failures


def _drop_bearer(request: StarletteRequest) -> None:
    """Take every bearer Authorization header off the request, for every layer after this one.

    The app this middleware passes the request to reads the same scope, so the
    verifier sees no token and checks nothing. Basic credentials stay: /metrics
    and the OAuth token route read them. The scope is marked with the scheme
    word, never the token, so the request log still files the request as one
    that presented a bearer.
    """
    headers = request.scope["headers"]
    bearers = [header for header in headers
               if header[0] == b"authorization" and header[1].lower().startswith(b"bearer ")]
    if bearers:
        request.scope["headers"] = [header for header in headers if header not in bearers]
        mark_bearer_dropped(request.scope, bearers[0][1][:len(b"bearer")].decode("ascii"))


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Rate-limit requests, bucketed per originating client IP.

    The IP is resolved via utils.client_ip.resolve_client_ip rather than read
    off the socket, because behind the tunnel the socket is always loopback
    (issue #864).

    ``signed_state`` is the verifier's check of a token's signature and
    expiry (``TallyfyAuthProvider.signed_state``), which records no metric. It
    is asked only once a failed-authentication limit is reached, before a
    request is refused.
    """

    def __init__(self, app, signed_state: Optional[Callable[[str], Awaitable[Optional[str]]]] = None):
        super().__init__(app)
        self._signed_state = signed_state

    async def dispatch(self, request: StarletteRequest, call_next):
        # Extract client IP.
        #
        # issue #864: this used to read request.client.host directly. Behind
        # Tallyfy's Cloudflare tunnel that terminates on the same host, so it
        # is LOOPBACK for every request -- every caller in the world collapsed
        # onto one bucket and RATE_LIMIT_MAX_REQUESTS became the whole server's
        # budget rather than each caller's. One scanner burst rate-limited
        # every real customer. Same defect as #219, same file family.
        #
        # resolve_client_ip honours CF-Connecting-IP only when the immediate
        # peer is loopback/RFC1918, so a caller reaching us directly from the
        # public internet cannot pick its own bucket by asserting a header.
        ip = resolve_client_ip(request) or "unknown"

        # The path the router matches on, not url.path, which Starlette rebuilds
        # and splits again: /mcp%3Fx reaches the catch-all, though its url.path is /mcp.
        if request.scope["path"] not in MCP_TRANSPORT_PATHS:
            # Off the MCP transport no route reads a bearer token: the OAuth
            # routes, discovery and health read none, and /metrics and the
            # token route read Basic credentials. A client may still send its
            # old bearer there on the way to renewing it. So any bearer is
            # taken off, whatever it is, and the request is limited like one
            # with no token. It never reaches the verifier and is never counted
            # as a failed authentication (lead's reviews of #1899, rounds 6 and 7).
            _drop_bearer(request)
        elif request.headers.get("authorization", "").lower().startswith("bearer "):
            return await self._limit_failed_authentications(request, call_next, ip)
        return await self._limit_requests(request, call_next, ip)

    async def _limit_requests(self, request: StarletteRequest, call_next, ip: str):
        """The per-address bucket, for a request with no bearer token."""
        # Periodic cleanup of stale buckets (every 5 minutes)
        global _last_cleanup
        now = time.monotonic()
        if now - _last_cleanup > 300:
            _bucket.cleanup()
            _last_cleanup = now

        if not _bucket.allow(ip):
            return self._refuse(request, ip, LIMIT_REQUESTS, RATE_LIMIT_WINDOW_SECONDS)

        return await call_next(request)

    async def _limit_failed_authentications(self, request: StarletteRequest, call_next, ip: str):
        # The chat host sends every person's requests from one address inside
        # our network, so it is neither counted nor refused here.
        if is_internal_caller(request):
            return await call_next(request)

        limit = auth_failure_limit()
        if limit.may_refuse(ip):
            # An address this process has seen prove itself is answered from
            # this process's own copy, with no wait for a thread or the store.
            if limit.proven_here(ip):
                refused_by = limit.refusal(ip)
            else:
                refused_by = await _in_store_thread(limit.refusal, ip)
            # A valid token Tallyfy's key signed is never refused. Callers can
            # share an address (an office, an AI client's servers, a front end
            # this server does not know as a proxy), and one of them must not
            # lock out the rest.
            state = await self._state_of(request) if refused_by else None
            if refused_by and state != SIGNED_VALID:
                # Counted where HighAuthFailureRate reads it. A refused token
                # never reaches the verifier, and before the limit the verifier
                # counts one with a past expiry as expired, which the alert
                # leaves out. Without this status such a flood would never
                # reach the alert.
                metrics.record_jwt_validation("rate_limited")
                # A signed token that has expired gets a 401 from here, so its
                # client renews it. Any other gets 429.
                return self._refuse(request, ip, refused_by, limit.retry_after(), file=True,
                                    expired=state == SIGNED_EXPIRED)

        # In flight until it is answered. An address with too many in flight is
        # refused by that limit above, so it cannot send a burst in parallel
        # that all passes before the first failure is counted. In flight is not
        # failed: only record_failure below adds to the failure counts.
        limit.hold(ip)
        try:
            try:
                response = await call_next(request)
            except Exception:
                # A token that makes the app raise is still a failed authentication.
                if not request_authenticated(request):
                    await _in_store_thread(limit.record_failure, ip)
                raise
            if not request_authenticated(request):
                await _in_store_thread(limit.record_failure, ip)
            elif not limit.proven_here(ip):
                await _in_store_thread(limit.record_success, ip)
        finally:
            limit.release(ip)
        return response

    async def _state_of(self, request: StarletteRequest) -> Optional[str]:
        """``signed_state`` of the request's bearer token. Never raises."""
        if self._signed_state is None:
            return None
        token = request.headers.get("authorization", "")[len("bearer "):].strip()
        try:
            return await self._signed_state(token)
        except Exception:  # A check that fails is no proof, and must not turn a 429 into a 500.
            return None

    @staticmethod
    def _refuse(request: StarletteRequest, ip: str, refused_by: str, retry_after: int,
                *, file: bool = False, expired: bool = False) -> JSONResponse:
        """Answer 429, or with ``expired`` 401, and with ``file`` file the refusal.

        With ``expired`` the answer is the 401 and challenge a rejected token
        gets from the verifier, in its own words. Only a request on the MCP
        transport gets here with a token. The token is
        one Tallyfy's key signed that has expired, and its client must still
        learn to renew it while a limit holds. Sent from here it costs what a
        429 costs, so a replay of one from any number of addresses gains nothing.

        Only failed-token refusals are filed. A request with no token refused by
        the per-address bucket is not, so scanners cannot fill the record. Of
        those, only an address's first refusal in a window is filed, and only so
        many a window (``AuthFailureLimit.first_refusal``). This middleware sits
        outside RequestLoggingMiddleware, so nothing else would log the refusal.
        """
        logger.debug(f"Rate limited | ip={ip} | path={request.url.path} | limit={refused_by}")
        if file and auth_failure_limit().first_refusal(ip):
            get_event_log().emit(
                EVENT_RATE_LIMITED, org_id=None, status_code=401 if expired else 429, outcome=refused_by,
                caller=caller_details(request),
            )
        if expired:
            return challenge_response(401, "invalid_token", VERIFIER_REJECTED_TOKEN_DESCRIPTION)
        return JSONResponse(
            {"error": "too_many_requests", "retry_after": retry_after},
            status_code=429,
            headers={"Retry-After": str(retry_after)},
        )
