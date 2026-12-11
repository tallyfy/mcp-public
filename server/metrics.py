"""
Prometheus metrics for MCP Server

This module defines and manages Prometheus metrics for the MCP server,
including request counters, latency histograms, and error tracking.
"""

import inspect
import logging
import time
from functools import wraps
from typing import Any, Callable, Iterable

from prometheus_client import Counter, Gauge, Histogram, Info

from constants import (
    API_DURATION_BUCKETS,
    FASTMCP_VERSION,
    PYTHON_VERSION,
    REQUEST_DURATION_BUCKETS,
    SENSITIVE_KEYS,
    SERVER_VERSION,
    TOOL_ERROR_CLASS_ATTR,
    TOOL_ERROR_CLASSES,
    LogColors,
)

logger = logging.getLogger(__name__)


def _read_stamped_error_class(error: BaseException):
    """Read the class `@handle_tallyfy_errors` stamped on its way past, or None.

    Validated against the closed vocabulary rather than trusted, so an unrelated
    attribute that happens to share the name can never widen the label set that
    reaches Prometheus.

    The guard is not defensive habit. This runs INSIDE the except block of the
    decorator that records tool metrics, and the exception it inspects came from
    arbitrary tool code -- a class defining a `__getattr__` that raises is
    unlikely but entirely legal, and here it would take out the metric AND mask
    the original error the caller needs to see. Returning None on any failure
    falls back to the class-name test below, which is exactly the behaviour that
    was in place before this function existed.
    """
    try:
        value = getattr(error, TOOL_ERROR_CLASS_ATTR, None)
    except Exception:
        return None
    return value if value in TOOL_ERROR_CLASSES else None


def _upstream_status(error: BaseException):
    """The HTTP status the Tallyfy API answered with, or None (#1566).

    A tool without `@handle_tallyfy_errors` lets the SDK's `TallyfyError` through,
    and that carries `status_code`. A tool with it raises a `ToolError` while
    handling the `TallyfyError`, so Python keeps the `TallyfyError` as the
    `ToolError`'s `__context__`, and the status is read there.

    The error's text is never read. The decorator's text carries no status code
    on purpose, so `'401' in text` matched an id or a name holding those digits
    and never a real 401. Guarded like `_read_stamped_error_class`, for the same
    reason.
    """
    try:
        for candidate in (error, error.__cause__, error.__context__):
            status = getattr(candidate, "status_code", None)
            if isinstance(status, int) and not isinstance(status, bool):
                return status
    except Exception:
        return None
    return None


# ============================================================================
# MCP Server Metrics
# ============================================================================

# Request metrics
mcp_requests_total = Counter(
    'mcp_server_requests_total',
    'Total number of MCP server requests',
    ['tool_name', 'status']
)

mcp_request_duration_seconds = Histogram(
    'mcp_server_request_duration_seconds',
    'MCP server request duration in seconds',
    ['tool_name'],
    buckets=REQUEST_DURATION_BUCKETS
)

# Tool execution errors
mcp_tool_errors_total = Counter(
    'mcp_server_tool_errors_total',
    'Total number of tool execution errors',
    ['tool_name', 'error_type']
)

# Requests in flight (#1161).
#
# RENAMED from mcp_server_active_connections, which was never a connection
# count. Its only two emitters are per-HTTP-request, so it measures requests
# being served at the scrape instant. On a fast, low-volume server that reads
# 1 or 2 forever no matter how many clients are connected, and the Grafana
# panel titled "Active Server Connections" led an operator to conclude almost
# nobody was talking to the server while it served 14,349 tool calls from 35
# organizations in 14 days.
#
# The rename costs 15 days of history (the Prometheus retention window) and no
# alert coverage: alerts.yml and recording_rules.yml both reference it zero
# times. It was preferred over redefining the gauge under its old name, which
# would have made old and new samples indistinguishable inside that window.
mcp_requests_in_flight = Gauge(
    'mcp_server_requests_in_flight',
    'HTTP requests being served at this instant (NOT connected clients)'
)

# Active MCP sessions (#1161).
#
# This is the question the old panel put in the operator's head and could not
# answer: how many clients are actually talking to us. It is read from
# _mcp_sessions in the request middleware, which already maintains last_activity
# with a stale sweep.
#
# ⚠️ HONEST ONLY BECAUSE THERE IS ONE PROCESS PER SCRAPE TARGET. An in-process
# dict is a per-process truth. Verified before adding this: server/Dockerfile
# runs `uvicorn server:app` with no --workers, docker-compose declares a single
# container with no replicas, and prometheus.yml scrapes exactly mcp-server:9000
# and staging-mcp-server:9000. If the server is ever run multi-worker or scaled
# out, THIS GAUGE BECOMES WRONG IN THE SAME WAY THE OLD NAME WAS, and it must
# move to a shared store rather than be left to drift.
#
# Two limits the panel description must repeat, because a caveat only a
# maintainer reads is how #1161 happened in the first place:
#   - it saturates at MAX_SESSIONS (1000)
#   - it means "seen within MCP_SESSION_TIMEOUT", not "connected right now".
#     Over HTTP plus SSE there is no connected state to report.
mcp_active_sessions = Gauge(
    'mcp_server_active_sessions',
    'MCP sessions seen within the session timeout (saturates at MAX_SESSIONS)'
)

# Durable-record shipping outcome (#890).
#
# status="fail" means a failure happened and NOTHING recorded it anywhere that
# survives a deploy, so this counter going non-zero is itself an incident. Each
# fail is also logged at WARNING, which reaches Sentry via LoggingIntegration -
# the counter is the trend, the log line is the page. Deliberately not modelled
# on log_bridge_events_sent_total, whose counter has no alert behind it and which
# is how tallyfy/mcp#697 dropped every batched flush unnoticed for three months.
# status="dropped" means the in-memory queue overflowed, i.e. ingest has been
# unreachable long enough that events are now being discarded.
event_log_total = Counter(
    'mcp_server_event_log_total',
    'MCP server durable failure-record shipping outcomes',
    ['status']
)

# Tallyfy API metrics
tallyfy_api_calls_total = Counter(
    'tallyfy_api_calls_total',
    'Total number of Tallyfy API calls',
    ['operation', 'status']
)

tallyfy_api_duration_seconds = Histogram(
    'tallyfy_api_duration_seconds',
    'Tallyfy API call duration in seconds',
    ['operation'],
    buckets=API_DURATION_BUCKETS
)

# System info
mcp_server_info = Info(
    'mcp_server',
    'MCP server information'
)

# Initialize server info
mcp_server_info.info({
    'version': SERVER_VERSION,
    'fastmcp_version': FASTMCP_VERSION,
    'python_version': PYTHON_VERSION
})

# ============================================================================
# Authentication Metrics (JWT validation)
# ============================================================================

jwt_validation_total = Counter(
    'mcp_server_jwt_validation_total',
    'Total number of JWT validation attempts',
    ['status']  # status: one of JWT_VALIDATION_STATUSES
)

# Every status utils/tallyfy_auth_provider.py records. `expired` is recorded
# before signature checking, `failed` when the signature or key does not check
# out (and for every token when no verification key is configured), and
# `invalid_token` when the audience check refuses a verified token.
#
# `rate_limited` is recorded by middleware/rate_limit.py instead, for a request
# it refused because of earlier failed authentications (tallyfy/mcp#1894). A
# refused request never reaches the verifier, so it is counted only here, once.
# It is counted so HighAuthFailureRate sees every flood the limiter is
# refusing, including one of tokens with a past expiry, which that alert
# otherwise leaves out.
JWT_VALIDATION_STATUSES = ('success', 'expired', 'failed', 'invalid_token', 'rate_limited')

# Published at 0 from import (tallyfy/mcp#1596). HighAuthFailureRate in
# monitoring/prometheus/alerts.yml reads increase() over `failed`,
# `invalid_token` and `rate_limited`. A labelled counter has no series until its first .labels()
# call, so without this the first failure after a restart made the series
# appear already at 1, which increase() reads as no increase, and
# `invalid_token` had no series at all on 2026-10-14. Same reasoning as
# initialize_auth_challenge_series below and the audit counter in
# host/metrics.py.
for _status in JWT_VALIDATION_STATUSES:
    jwt_validation_total.labels(status=_status)
del _status

# Shadow census of WHO is presenting tokens here (tallyfy/mcp#743 AC1).
#
# Counted on every signature-verified token REGARDLESS of ENFORCE_JWT_AUDIENCE,
# which is the entire point: that flag defaults to "false", so wherever it is
# left unset the accept/reject block it guards never runs and
# `jwt_validation_total` therefore reports nothing but `status="success"`. A
# quiet metric is equally consistent with a healthy population and with a
# control that is switched off, so this counter answers the question the other
# one cannot.
#
# The label vocabulary is CLOSED - the six values in AUDIENCE_CLASSES and
# nothing else. `claims` is decoded from an attacker-supplied JWT, so a label
# derived from a claim VALUE would let any caller mint unbounded time series
# and exhaust Prometheus memory. classify_audience() maps to a fixed set
# instead, capping cardinality at 6 per environment.
jwt_audience_class_total = Counter(
    'mcp_server_jwt_audience_class_total',
    'Verified JWTs by audience class, counted regardless of ENFORCE_JWT_AUDIENCE',
    ['audience_class']  # see utils.tallyfy_auth_provider.AUDIENCE_CLASSES
)

# Downstream token exchange census (#894), the sibling of the counter above and
# built the same way for the same reason.
#
# utils/downstream_token.py has a `shadow` mode whose ENTIRE JOB is to produce a
# census you watch before deciding on `enforce`. Until this counter existed there
# was nothing to watch: the module emitted two log lines and registered no metric,
# so the census lived only in container stdout and every deploy discarded it. A
# gate whose evidence cannot be read is a gate that cannot fail.
#
# COUNTED IN EVERY MODE, `off` INCLUDED, and that is the point rather than an
# oversight. `off` short-circuits before any exchange, so counting it is the only
# thing that distinguishes "shadow is running and nothing failed" from "nobody
# called the server this week". It makes the series self-denominating: summed
# across outcomes it IS the authenticated-credential-resolution count for the
# window, so the usage denominator the audience census needs a second query for
# is already here.
#
# THE LABEL VOCABULARY IS CLOSED, both labels, and neither is derived from
# anything a caller controls.
#   mode    - exactly the three in downstream_token._VALID_MODES. _mode()
#             normalises an unrecognised env value to "off" BEFORE it reaches
#             this label, so a typo in the deploy config cannot mint a series.
#   outcome - the seven in downstream_token._OUTCOMES.
# Cap is 3 x 7 = 21 series per environment.
#
# ⚠️ NOTHING HERE MAY CARRY A TOKEN, A SUBJECT, AN ORG, A `jti` OR AN api-v2
# ERROR BODY. The cache key is (sub, org_id, jti) and every one of those is
# per-user unbounded; a label built from any of them is both a Prometheus memory
# exhaustion and a credential leak into a scrape endpoint. The failure REASON is
# recorded, the failure MESSAGE is not.
#
# ⚠️ A closed vocabulary is worth nothing if the code only ever emits one member.
# That is live in this repo right now: mcp_server_tool_errors_total{error_type}
# has exactly one value ever, the literal "unknown", against 79 distinct
# tool_name values (#603). Guarded here by
# tests/unit/server/utils/test_downstream_token.py, which walks the module AST
# and fails if any `raise DownstreamTokenError` omits an explicit reason, so a
# raise site added tomorrow cannot silently default to "unknown".
downstream_token_exchange_total = Counter(
    'mcp_server_downstream_token_exchange_total',
    'Downstream token exchange outcomes by mode, counted in every mode including off',
    ['mode', 'outcome']  # see utils.downstream_token._VALID_MODES and _OUTCOMES
)

# Which SOURCE the forwarded credential came from, per resolution (#652).
#
# The bug this measures: an MCP session's auth ContextVar is a snapshot taken at
# the `initialize` handshake and inherited by every later tool call, so after a
# token refresh the server kept forwarding the credential the client had stopped
# using. `utils/auth_context.py` now reads the current request instead. This
# counter is how a recurrence becomes loud instead of silent.
#
#   fresh          - the current request's token and the SDK ContextVar agree,
#                    or the ContextVar is empty. The ordinary case.
#   stale_avoided  - THEY DIFFER. This is the bug, counted, in production. The
#                    old code would have forwarded the ContextVar's dead token.
#   no_request     - no HTTP request in scope (stdio, an in-process FastMCP
#                    client, a Docket worker). The ContextVar is all there is.
#
# ⚠️ `stale_avoided` READS NON-ZERO FOREVER AFTER THE FIX, AND THAT IS CORRECT.
# The SDK ContextVar goes on being stale; we simply stopped reading it. The
# series measures how often the old code WOULD have forwarded a dead credential,
# not how often we do. Do not "fix" it to zero.
#
# Label vocabulary is closed and none of it is caller-controlled: three values,
# enumerated in utils.auth_context._FRESHNESS_STATES. Nothing here carries a
# token, a fingerprint, a subject or an org.
forwarded_token_freshness_total = Counter(
    'mcp_server_forwarded_token_freshness_total',
    'Source of the credential forwarded upstream, per authenticated resolution',
    ['state']  # see utils.auth_context._FRESHNESS_STATES
)

# Whether an auth challenge was issued for a downstream 401, and if not, why not
# (#652). The suppression states are the ones worth watching: they are the
# difference between a client that re-authenticates once and a client that loops.
#
#   issued_known_credential    - a 401 whose body matches a known credential
#                                failure. Re-authenticating should fix it.
#   issued_unclassified        - a 401 matching neither list. Challenged anyway,
#                                because unknown-means-challenge is what keeps
#                                #652 fixed. THIS IS THE REVIEW QUEUE: a non-zero
#                                reading means api-v2 has a 401 body we have not
#                                classified, and it should be read and sorted.
#   suppressed_not_credential  - a 401 about the OBJECT, not the credential (a
#                                guest thread, an explicit-access middleware, a
#                                SAML refusal). Re-authenticating cannot fix one.
#   suppressed_circuit_open    - this session has been challenged N times running
#                                with no successful upstream call in between, so
#                                the challenge is a loop and we stopped.
#   no_request                 - no HTTP request to challenge on.
auth_challenge_total = Counter(
    'mcp_server_auth_challenge_total',
    'Downstream 401 challenge decisions, by whether a challenge was issued',
    ['decision']  # see middleware.downstream_auth_challenge.CHALLENGE_DECISIONS
)

# What the connect-time membership check (#1135) did with each MCP request it
# saw, one increment per request. The vocabulary is closed and lives in
# middleware.connect_membership.OUTCOMES; every value is pre-created at zero at
# import, so an absent series means the recording is broken (#1015).
#
#   challenged               - api-v2 says the token's user is not an active
#                              member of the token's workspace; answered 401.
#   suppressed_circuit_open  - the same answer again for the same person and
#                              workspace within the hour; let through, because
#                              a second challenge is a loop.
#   active                   - api-v2 answered 2xx; let through and remembered.
#   cache_hit                - answered from that memory, no api-v2 call.
#   refused_other            - a 403 that is not about membership, from api-v2
#                              or the edge; let through and remembered.
#   failed_open              - no usable answer (outage, timeout, 5xx, 429...);
#                              let through with a WARNING and retried in 60s.
#   skipped                  - not an MCP OAuth token with an org_id claim.
#   disabled                 - MCP_CONNECT_MEMBERSHIP_CHECK=off.
#
# The api-v2 calls themselves are in tallyfy_api_calls_total under
# operation="GET organizations/{id}/me", shared with the get_me tool.
connect_membership_check_total = Counter(
    'mcp_server_connect_membership_check_total',
    'Connect-time membership check outcomes, one per MCP request it saw',
    ['outcome']  # see middleware.connect_membership.OUTCOMES
)

# Failed requests the durable failure record deliberately does NOT file
# (tallyfy/mcp#1597), so the volume stays visible after it left the record.
#   reason       no_credential: a 401 on the MCP transport to a request with
#                no Authorization header, which is the protocol asking for a
#                credential. no_route: a 404 from the catch-all route, to a
#                request with no Authorization header.
#   http_method  GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS or other.
#   mcp_method   the JSON-RPC method from a closed list, none, or other.
# Every label value is mapped onto a closed set in
# middleware/request_logging.py before it gets here, because both methods come
# from the caller. Before this change these requests were about 98% of the rows
# in system_events for log_type='mcp'.
durable_record_skipped_total = Counter(
    'mcp_server_durable_record_skipped_total',
    'Failed requests counted here instead of being filed to the durable record',
    ['reason', 'http_method', 'mcp_method']
)

# ============================================================================
# Helpers
# ============================================================================

def _format_params(kwargs: dict) -> str:
    """
    Format tool kwargs for logging.
    - Drops keys containing sensitive words (api_key, token, etc.)
    - Truncates strings longer than 80 chars
    - Shows length hint for lists/dicts that would produce >120 chars
    """
    if not kwargs:
        return ""
    parts = []
    for k, v in kwargs.items():
        if any(s in k.lower() for s in SENSITIVE_KEYS):
            continue
        if v is None:
            continue
        if isinstance(v, str):
            display = repr(v[:80] + '…') if len(v) > 80 else repr(v)
        elif isinstance(v, list):
            raw = repr(v)
            display = f"[…{len(v)} items]" if len(raw) > 120 else raw
        elif isinstance(v, dict):
            raw = repr(v)
            display = f"{{…{len(v)} keys}}" if len(raw) > 120 else raw
        else:
            display = repr(v)
        parts.append(f"{k}={display}")
    return ', '.join(parts)


# ============================================================================
# Metric Decorators
# ============================================================================

def track_tool_execution(tool_name: str):
    """
    Decorator to track tool execution metrics.

    This decorator measures:
    - Request count by status (success, validation_error, tallyfy_error, error)
    - Request duration
    - Error counts by type

    Args:
        tool_name: Name of the tool being tracked

    Returns:
        Decorated function with metrics tracking

    Example:
        @mcp.tool()
        @track_tool_execution("create_task")
        def create_task(api_key: str, org_id: str, title: str):
            # tool implementation
            pass
    """
    def decorator(func: Callable) -> Callable:
        # Capture param names once at decoration time
        try:
            _param_names = list(inspect.signature(func).parameters.keys())
        except (ValueError, TypeError):
            _param_names = []

        @wraps(func)
        def wrapper(*args, **kwargs) -> Any:
            # Merge positional args (by position) with keyword args for logging
            all_params = dict(zip(_param_names, args))
            all_params.update(kwargs)

            # The organization of the request being handled (#987).
            #
            # `get_org_id()` alone names the PREVIOUS organization on the first
            # request after a token refresh that changes it. `OrgIdMiddleware`
            # seeds that ContextVar from the per-user session store whenever the
            # request carries no organization header, and this wrapper runs
            # BEFORE the tool body calls `get_authenticated_credentials()`,
            # which is the only thing that resolves and re-stores the verified
            # answer. So the stale value is what the TOOL ERROR line below and
            # the OTel span attribute would carry.
            #
            # `get_verified_org_claim()` reads the `org_id` claim off THIS
            # request's token via fastmcp's accessor, which resolves
            # `request.scope["user"]` and is fresh by construction -- the same
            # freshness reasoning as the `get_access_token` import below, and
            # the accessor `utils/auth_context.py` already provides for it.
            # It returns None when the token names no organization, which is
            # every chat.tallyfy.com session token, so the ContextVar stays the
            # fallback rather than being replaced.
            #
            # BOTH branches are bounded by `safe_org_label`, and the fallback
            # branch is the one that needed it. `get_org_id()` returns whatever
            # OrgIdMiddleware put in the ContextVar, which came from a header or
            # from the per-user store, and it is interpolated straight into the
            # TOOL ERROR line below. A newline there manufactures a whole log
            # line. A token carrying no org claim is the ORDINARY case here, not
            # an edge: every chat.tallyfy.com session token is one, so that is
            # the arm most requests take.
            from durable_event_log import safe_org_label
            org_id = ''
            try:
                from utils.auth_context import get_verified_org_claim
                org_id = safe_org_label(get_verified_org_claim()) or ''
            except Exception:
                org_id = ''
            if not org_id:
                from utils.org_id_middleware import get_org_id
                org_id = safe_org_label(get_org_id()) or 'unknown'

            # Read pre-decoded JWT claims from OrgIdMiddleware (P2-I — single decode per request)
            api_key = ''
            user_id = 'unknown'
            try:
                from utils.org_id_middleware import get_jwt_claims
                claims = get_jwt_claims()
                if claims:
                    user_id = claims.get('sub') or claims.get('user_id') or claims.get('uid', 'unknown')
                # fastmcp's accessor, NOT mcp.server.auth.middleware.auth_context's.
                # The SDK one returns the token captured at the MCP handshake and
                # never updates it for the life of the session, so on a refreshed
                # session `api_key` here is the DEAD token -- and its only consumer
                # is the 401 log hint below, which would then print the fingerprint
                # of a token that is not the one the request carried, next to a 401
                # caused by exactly that staleness. See utils/auth_context.py.
                from fastmcp.server.dependencies import get_access_token
                access_token = get_access_token()
                if access_token:
                    api_key = access_token.token
            except Exception:
                pass

            start_time = time.time()
            status = 'success'
            error_type = None

            # Log tool execution start with all non-sensitive params
            logger.info(f"{LogColors.GRAY}│ {LogColors.WHITE}┌─TOOL START {LogColors.GRAY}│{LogColors.WHITE} {tool_name}{LogColors.RESET}")
            params_str = _format_params(all_params)
            if params_str:
                logger.info(f"{LogColors.GRAY}│          └─ {LogColors.CYAN}{params_str}{LogColors.RESET}")

            try:
                # Open an OTel span around the tool body when tracing is on
                # (no-op when OTEL_EXPORTER_OTLP_ENDPOINT is unset).
                from utils.otel_init import trace_span
                with trace_span(
                    f"mcp.tool.{tool_name}",
                    tool_name=tool_name,
                    user_id=user_id,
                    org_id=org_id,
                ):
                    result = func(*args, **kwargs)

                # Log successful completion (white color with └─ prefix)
                logger.info(f"{LogColors.GRAY}│ {LogColors.WHITE}└─TOOL OK    {LogColors.GRAY}│{LogColors.WHITE} {tool_name}{LogColors.RESET}")

                return result

            except Exception as e:
                # Prefer the class @handle_tallyfy_errors stamped on the way
                # past. That decorator sits INSIDE this one on 107 of the 113
                # tools, so by the time we get here it has already replaced the
                # original TallyfyError with a ToolError -- and the class-name
                # test below then matches neither name and labels EVERYTHING
                # `unknown`. That is not a hypothetical: on the live Prometheus
                # the error_type label had exactly one value, `unknown`, across
                # the full retention window, so the one label whose job is to
                # say what kind of thing is failing could never say it. See
                # #603 (fifth suppression point) and the long comment in
                # server/utils/fastmcp_errors.py.
                #
                # The class-name test is KEPT as the fallback rather than
                # replaced. Three tools (the ask_user_* family in
                # user_interaction.py) carry no @handle_tallyfy_errors at all,
                # and a pydantic ValidationError can reach here unstamped, so
                # removing it would lose the only classification those paths
                # have ever had.
                stamped = _read_stamped_error_class(e)
                error_class = e.__class__.__name__

                if stamped is not None:
                    # `status` stays exactly where it was. It is a separate,
                    # coarser label on a different counter, and every error
                    # arriving here already reported 'error' before this change
                    # (a stamped error is always a ToolError by the time it
                    # reaches this decorator, which the old class-name test
                    # below sent to its else branch). Sharpening it too would
                    # move an existing series distribution as a side effect of
                    # an observability fix, which is the kind of change that
                    # should be asked for rather than bundled.
                    status = 'error'
                    error_type = stamped
                elif 'ValidationError' in error_class:
                    status = 'validation_error'
                    error_type = 'validation'
                elif 'TallyfyError' in error_class or 'Tallyfy' in error_class:
                    status = 'tallyfy_error'
                    error_type = 'tallyfy_api'
                else:
                    status = 'error'
                    error_type = 'unknown'

                # Track error
                mcp_tool_errors_total.labels(
                    tool_name=tool_name,
                    error_type=error_type
                ).inc()

                # Log error with context (warning level — @handle_tallyfy_errors already logs at ERROR)
                duration_ms = (time.time() - start_time) * 1000
                error_msg = str(e)[:200]  # First 200 chars
                logger.warning(f"✗ TOOL ERROR │ {tool_name:30} │ {duration_ms:6.1f}ms │ {error_type}={error_msg} │ user={user_id} │ org={org_id}")

                # Log token fingerprint on 401 errors (debug level, diagnostic detail).
                # Keyed on the upstream status, never on the text (#1566).
                if _upstream_status(e) == 401 and api_key:
                    token_hint = api_key[-8:] if len(api_key) > 8 else "***"
                    logger.debug(f"✗ AUTH 401   │ token=...{token_hint} │ org={org_id}")

                raise

            finally:
                # Track request metrics
                duration = time.time() - start_time
                mcp_requests_total.labels(
                    tool_name=tool_name,
                    status=status
                ).inc()
                mcp_request_duration_seconds.labels(
                    tool_name=tool_name
                ).observe(duration)

        return wrapper
    return decorator


# The tallyfy_api_* series above are written in exactly ONE place:
# utils/sdk_metrics_patch.py, whose record_request is the SDK request hook
# every server client carries (utils/sdk_client.py). It labels every call with
# the SDK's path_template, the normaliser (operation_label) that keeps ids out of
# the `operation` label (#1353). A decorator named track_tallyfy_api_call used
# to sit here. It had no caller, and it took `operation` as a free string, so
# the first person to use it would have brought back an id-bearing label the
# normaliser never sees. It was removed rather than rerouted (#1357).
# tests/unit/server/utils/test_sdk_metrics_patch.py fails if any other module
# under server/ or host/ starts writing these two series.


# ============================================================================
# Context Managers
# ============================================================================

# ============================================================================
# Manual Metric Functions
# ============================================================================

def record_tool_success(tool_name: str, duration: float):
    """Record a successful tool execution."""
    mcp_requests_total.labels(tool_name=tool_name, status='success').inc()
    mcp_request_duration_seconds.labels(tool_name=tool_name).observe(duration)


def record_tool_error(tool_name: str, error_type: str, duration: float):
    """Record a failed tool execution."""
    mcp_requests_total.labels(tool_name=tool_name, status='error').inc()
    mcp_tool_errors_total.labels(tool_name=tool_name, error_type=error_type).inc()
    mcp_request_duration_seconds.labels(tool_name=tool_name).observe(duration)


def increment_requests_in_flight():
    """Increment the in-flight request gauge. Pair with the decrement."""
    mcp_requests_in_flight.inc()


def decrement_requests_in_flight():
    """Decrement the in-flight request gauge. Pair with the increment."""
    mcp_requests_in_flight.dec()


def set_active_sessions(count):
    """Publish the current MCP session count. See the gauge for its limits."""
    mcp_active_sessions.set(count)


# ============================================================================
# Authentication Metric Functions (JWT validation)
# ============================================================================

def record_jwt_validation(status: str):
    """
    Record a JWT validation attempt.

    Args:
        status: Validation status, one of JWT_VALIDATION_STATUSES
    """
    jwt_validation_total.labels(status=status).inc()


def record_jwt_audience_class(audience_class: str):
    """
    Record the audience class of one signature-verified JWT.

    Changes no behaviour: the caller counts and then returns exactly what it
    would have returned anyway. See the counter's declaration above for why
    the label vocabulary must stay closed.

    Args:
        audience_class: One of utils.tallyfy_auth_provider.AUDIENCE_CLASSES
    """
    jwt_audience_class_total.labels(audience_class=audience_class).inc()


def record_downstream_token_exchange(mode: str, outcome: str):
    """Record one downstream-token decision.

    Changes no behaviour: every caller counts and then returns exactly what it
    would have returned anyway, in every mode. See the counter's declaration
    above for why the label vocabulary must stay closed and why `off` is counted.

    Args:
        mode: one of utils.downstream_token._VALID_MODES
        outcome: one of utils.downstream_token._OUTCOMES
    """
    downstream_token_exchange_total.labels(mode=mode, outcome=outcome).inc()


def record_forwarded_token_freshness(state: str):
    """Record where the credential about to be forwarded upstream came from.

    Changes no behaviour. See the counter's declaration above for the label
    vocabulary and for why `stale_avoided` is expected to stay non-zero.

    Args:
        state: one of utils.auth_context._FRESHNESS_STATES
    """
    forwarded_token_freshness_total.labels(state=state).inc()


def record_durable_record_skip(reason: str, http_method: str, mcp_method: str):
    """Count one failed request that was deliberately not filed durably.

    Every argument must already be from a closed set; see the counter's
    declaration and middleware/request_logging.py.
    """
    durable_record_skipped_total.labels(
        reason=reason, http_method=http_method, mcp_method=mcp_method
    ).inc()


def record_auth_challenge(decision: str):
    """Record one downstream-401 challenge decision.

    Changes no behaviour: the caller counts and then acts exactly as it would
    have. See the counter's declaration above for the vocabulary.

    Args:
        decision: one of middleware.downstream_auth_challenge.CHALLENGE_DECISIONS
    """
    auth_challenge_total.labels(decision=decision).inc()


def initialize_auth_challenge_series(decisions: Iterable[str]) -> None:
    """Create every child of ``auth_challenge_total`` at zero, once, at startup.

    WHY THIS EXISTS (#1015)
    -----------------------
    A labelled Prometheus counter has NO children until something calls
    ``.labels()``, so before its first increment the metric contributes no
    samples at all and Prometheus never ingests a series for it. That makes two
    completely different situations look identical from a dashboard:

        never fired          -- the code ran, decided nothing, and is healthy
        not wired            -- the code cannot record, and nobody will find out

    Those need opposite responses, and #1015 was filed because the estate could
    not tell them apart: ``mcp_server_auth_challenge_total`` had zero series in
    both environments and that reading was, on its own, unfalsifiable.

    Pre-creating the whole vocabulary at zero settles it permanently. From here
    on, five series present and all at zero means "this path has not been taken",
    and the series being ABSENT means the recording is broken. A dashboard can
    finally distinguish them, and an alert can be written against either.

    ⚠️ Takes the vocabulary as an ARGUMENT rather than importing it. The closed
    set lives in ``middleware.downstream_auth_challenge`` beside the code that
    branches on it, and importing it here would pull ``middleware/__init__`` in,
    which imports ``request_logging``, which imports this module at module scope
    -- a cycle. Passing it in keeps one source of truth and no cycle.

    Args:
        decisions: the complete closed vocabulary, i.e.
            ``middleware.downstream_auth_challenge.CHALLENGE_DECISIONS``.
    """
    for decision in decisions:
        auth_challenge_total.labels(decision=decision)


def record_connect_membership_check(outcome: str) -> None:
    """Count one connect-time membership outcome (#1135).

    Args:
        outcome: one of middleware.connect_membership.OUTCOMES
    """
    connect_membership_check_total.labels(outcome=outcome).inc()


def initialize_connect_membership_series(outcomes: Iterable[str]) -> None:
    """Create every child of ``connect_membership_check_total`` at zero.

    Same reason as ``initialize_auth_challenge_series`` above, and the
    vocabulary is passed in for the same reason: importing it from the
    middleware would be an import cycle.
    """
    for outcome in outcomes:
        connect_membership_check_total.labels(outcome=outcome)
