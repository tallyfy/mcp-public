"""Sentry configuration for MCP Server component."""

import logging
import re
import sys

import sentry_sdk
from fastmcp.exceptions import ToolError
from sentry_sdk.integrations.logging import LoggingIntegration
from sentry_sdk.integrations.starlette import StarletteIntegration

from constants import (
    SENTRY_DSN,
    SENTRY_ENABLED,
    SENTRY_ENVIRONMENT,
    SENTRY_PROFILES_SAMPLE_RATE,
    SENTRY_RELEASE,
    SENTRY_TRACES_SAMPLE_RATE,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Exception-tree helpers.
#
# These exist because `ignore_errors` and any `exc_info[0].__name__` check are
# both blind to an ExceptionGroup, and this server produces them routinely: an
# ASGI/anyio task group wraps whatever its children raised.
#
# Measured, because the naive fix looks correct and does nothing. With
# `ignore_errors=["ClientDisconnect"]` configured:
#
#     bare ClientDisconnect               -> 0 events   (suppressed)
#     ExceptionGroup[ClientDisconnect]    -> 1 event    (NOT suppressed)
#     unrelated RuntimeError              -> 1 event    (control)
#
# `Client._is_ignored_error` reads `exc_info[0]` only, which for a raised group
# is the group itself. MCP-SERVER-5M arrives with
# `mechanism.is_exception_group: true` and `ClientDisconnect` as a CHILD, so an
# `ignore_errors` entry would never have matched it.
# ---------------------------------------------------------------------------

# Exception type names that are never actionable. Matched by name rather than by
# import so this module does not have to import anyio or starlette just to build
# a denylist, and so a dependency shuffle cannot turn a suppression into a
# silent import error.
NOISE_EXCEPTION_TYPES = frozenset({
    # Client closed the browser tab, navigated away, or the tunnel dropped the
    # connection mid-stream. Normal for an SSE server.
    "ClientDisconnect",   # starlette.requests
    "ClosedResourceError",  # anyio
})


def iter_exception_tree(exc):
    """Yield ``exc`` and every exception nested inside it, groups included."""
    seen = set()
    stack = [exc]
    found = []
    while stack:
        current = stack.pop()
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))
        found.append(current)
        stack.extend(getattr(current, "exceptions", None) or ())
    return found


def leaf_exceptions(exc):
    """The exceptions that actually failed, with grouping containers removed.

    An ``ExceptionGroup`` is packaging, not a fault, so it must not be the thing
    a suppression decision is made about.
    """
    return [
        e for e in iter_exception_tree(exc)
        if not isinstance(e, BaseExceptionGroup)
    ]


def is_pure_noise(exc) -> bool:
    """True only when EVERY leaf is a known-noise type.

    Deliberately ``all`` rather than ``any``. A group carrying a real failure
    alongside a disconnect is a real failure, and dropping it because one child
    was noise would be a silent loss. An empty leaf list returns False, so an
    exception shape this cannot decode stays visible.
    """
    leaves = leaf_exceptions(exc)
    if not leaves:
        return False
    return all(type(e).__name__ in NOISE_EXCEPTION_TYPES for e in leaves)


def is_unknown_tool_call(exc) -> bool:
    """True when a client asked for a tool this server does not expose.

    FastMCP raises ``NotFoundError`` from its own middleware chain, before any
    of our decorators run, so nothing in `utils/fastmcp_errors.py` ever sees it
    and it reaches Sentry as an unhandled-looking error. It is a CALLER fault
    of exactly the class #694 says not to page on: an external client, usually
    a directory listing that is out of date, calling a tool we removed.

    Narrow on purpose. It matches only FastMCP's own ``NotFoundError`` carrying
    an "Unknown tool" message, so a ``NotFoundError`` meaning "this template does
    not exist" is untouched.
    """
    for e in leaf_exceptions(exc):
        cls = type(e)
        if cls.__name__ != "NotFoundError":
            continue
        if not (cls.__module__ or "").startswith("fastmcp"):
            continue
        if "unknown tool" in str(e).lower():
            return True
    return False


# The only request headers that go along with an event. Any other header can hold a login, or say who
# and where a person is, and a new one would pass a list of what to take out (#1996).
KEPT_HEADERS = frozenset({
    "host", "user-agent", "content-type", "content-length", "cf-ray", "x-organization-id",
})


def keep_named_request_parts(event):
    """Leave the request of an event its address, its method and the kept headers, and nothing else."""
    request = event.get("request")
    if isinstance(request, dict):
        event["request"] = {part: request[part] for part in ("url", "method", "headers") if part in request}
        if request.get("headers"):
            event["request"]["headers"] = {
                name: value for name, value in request["headers"].items() if name.lower() in KEPT_HEADERS
            }


# A mail address in any alphabet, as a person types it or as a web address holds it, encoded once or more.
# It ends at the signs that end a word in a sentence, in a JSON text or in a web address, and at a quotation
# mark around it. It starts where its word starts, so that a very long word is read once and not once for
# each letter. One that hangs on another, by an encoded comma or space in a web address, goes with it.
ENDS_A_WORD = r"\s@<>()\[\]{},;:\"\\/=&?|`"
ONE_ADDRESS = (
    rf"[^{ENDS_A_WORD}]+(?:@|%(?:25)*40)"
    rf"(?:[^{ENDS_A_WORD}.%]+\.)+[^\W\d_][^{ENDS_A_WORD}.%\d'!]+"
)
MAIL_ADDRESS = re.compile(rf"((?<![^{ENDS_A_WORD}])'?)(?:{ONE_ADDRESS})+")


def without_mail_addresses(part):
    """The same event, or part of one, with the mail addresses taken out of all its texts (#1577).

    The message of an error goes along, because it says what went wrong. It can name a person: Tallyfy's
    answer to a failed call does. Rare forms stay: an at sign written as ``&#64;`` or ``\\u0040``, a name in
    quotation marks, a number or an encoded dot after the at sign, and an address that was cut off.
    """
    if isinstance(part, str):
        return MAIL_ADDRESS.sub(r"\1(mail address left out)", part)
    if isinstance(part, dict):
        return {name: without_mail_addresses(value) for name, value in part.items()}
    if isinstance(part, (list, tuple)):
        return [without_mail_addresses(value) for value in part]
    return part


# What the Sentry library itself writes about a web call, a Redis command and a program we start. Each holds
# a whole address, key or command line, and the path of a call to Tallyfy can hold a mail address (#1996).
CALLS_IT_WRITES = frozenset({"httplib", "redis", "subprocess", "http.client", "db.redis"})


def keep_named_call_parts(data):
    """The method, the status and the host of a web call, and nothing of any other call."""
    kept = {part: data[part] for part in ("http.method", "http.response.status_code") if part in data}
    host = re.match(r"https?://(?:[^/?#]*@)?([^/?#]+)", str(data.get("url")))
    if host:
        kept["url"] = host.group(1)
    return kept


def drop_arguments_from_spans(event):
    """Take the arguments of a tool, and all but the named parts of a call, off every span of a trace.

    An error inside a trace carries the first span of it. Traces are off (SENTRY_TRACES_SAMPLE_RATE).
    This is for the day someone switches them on.
    """
    root = (event.get("contexts") or {}).get("trace") or {}
    for span in [root, *(event.get("spans") or [])]:
        if span.get("op") in CALLS_IT_WRITES:
            span.pop("description", None)
            span.pop("tags", None)
            span["data"] = keep_named_call_parts(span.get("data") or {})
        elif span.get("data"):
            span["data"] = {
                name: value for name, value in span["data"].items()
                if name != "http.query" and not name.startswith("mcp.request.argument.")
            }


def keep_no_words(crumb, hint):
    """Send a log line as its place in the code, and a web call as its method, status and host.

    Both can hold what a person typed, such as the arguments of a tool. The words of the line stay
    in the log of the container.
    """
    record = (hint or {}).get("log_record")
    if record is not None:
        crumb["message"] = f"{record.filename}:{record.lineno} in {record.funcName}"
        crumb["data"] = {}
    elif crumb.get("category") in CALLS_IT_WRITES:
        crumb.pop("message", None)
        crumb["data"] = keep_named_call_parts(crumb.get("data") or {})
    return crumb


def filter_metrics_transactions(event, hint):
    """
    Filter out /metrics endpoint transactions from Sentry, and clean the rest.

    Prometheus scrapes /metrics every few seconds, generating high-volume
    transaction noise that doesn't provide actionable insights.

    Args:
        event: Sentry transaction event dict
        hint: Additional hints about the event

    Returns:
        None to drop the transaction, or the event to send it
    """
    # Check if this is a transaction (not an error event)
    if event.get("type") == "transaction":
        transaction_name = event.get("transaction", "")

        # Drop /metrics transactions (e.g., "GET /metrics")
        if "/metrics" in transaction_name:
            return None

        keep_named_request_parts(event)
        drop_arguments_from_spans(event)
        # The details of a failed call stay with the request, so its trace carries them too.
        event = without_mail_addresses(event)

    return event


def init_sentry_server():
    """Initialize Sentry for MCP Server with FastMCP-specific configuration."""
    # Check if Sentry is explicitly disabled
    if SENTRY_ENABLED == "false":
        logger.info("Sentry is disabled for mcp-server (SENTRY_ENABLED=false)")
        return

    if not SENTRY_DSN:
        logger.warning("Sentry DSN not configured for mcp-server, skipping initialization")
        return

    # A 0 rate must reach the SDK as None, not 0.0. With 0.0 the SDK leaves
    # performance tracing *enabled* at 0% sampling: the Starlette/FastMCP
    # integration still opens a transaction on every request, then drops it
    # client-side (an unbilled `client_discard`) — wasted CPU and millions of
    # phantom spans cluttering Sentry's "Usage" view. None disables tracing
    # outright so no transaction is ever created. Errors are unaffected: they
    # ride LoggingIntegration / `sample_rate`, independent of traces_sample_rate.
    traces_sample_rate = SENTRY_TRACES_SAMPLE_RATE or None
    profiles_sample_rate = SENTRY_PROFILES_SAMPLE_RATE or None

    sentry_sdk.init(
        dsn=SENTRY_DSN,
        environment=SENTRY_ENVIRONMENT,
        release=SENTRY_RELEASE,
        integrations=[
            LoggingIntegration(
                level=logging.INFO,
                event_level=logging.ERROR
            ),
            StarletteIntegration(),
        ],
        traces_sample_rate=traces_sample_rate,
        profiles_sample_rate=profiles_sample_rate,
        send_default_pii=False,
        # A frame or a request body can hold a login or a customer's data, under a name no scrubber knows.
        include_local_variables=False,
        max_request_body_size="never",
        before_send=scrub_tool_arguments,
        before_send_transaction=filter_metrics_transactions,
        before_breadcrumb=keep_no_words,
        # Ignore FastMCP-specific errors
        ignore_errors=[
            ToolError,  # middleware/expected_tool_errors.py reports it. The class, not its name, so that a Refusal and a Fault count
            "ValidationError",  # Validation errors are expected
        ],
    )

    # Set global tags
    sentry_sdk.set_tag("component", "mcp-server")
    sentry_sdk.set_tag("python_version", f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")

    logger.info(f"✓ Sentry initialized for mcp-server (env={SENTRY_ENVIRONMENT}, release={SENTRY_RELEASE}, traces={traces_sample_rate}, profiles={profiles_sample_rate})")


def scrub_tool_arguments(event, hint):
    """
    Scrub sensitive tool arguments before sending to Sentry.

    Args:
        event: Sentry event dict
        hint: Additional hints about the event

    Returns:
        Scrubbed event dict
    """
    # Drop FastMCP client-disconnect noise — fires when a direct MCP client
    # (ChatGPT, Claude Desktop) drops the HTTP connection before the SSE
    # response is delivered. Not actionable; captured by LoggingIntegration
    # because FastMCP logs it at ERROR level.
    if event.get("logger") == "mcp.server.streamable_http":
        msg = (event.get("logentry") or {}).get("message") or event.get("message", "")
        if "No response message received before stream closed" in msg:
            return None

    # Drop FastMCP's "Error calling tool 'X'" noise. Our @handle_tallyfy_errors
    # decorator already handles Sentry reporting: 400/401/403/404/422 are demoted
    # to WARNING (never reach Sentry), and real errors (5xx/unexpected) are logged
    # at ERROR with proper tags (operation, error_type, http_status). FastMCP then
    # catches the ToolError we raise and re-logs a generic message at ERROR level
    # via its own logger — no status code, no context, not actionable.
    if event.get("logger") == "fastmcp.server.server":
        msg = (event.get("logentry") or {}).get("message") or event.get("message", "")
        if "Error calling tool" in msg:
            return None

    # Drop the SDK's own error line. It writes one when it trips over an answer, with what it was called
    # with, such as a mail address. handle_tallyfy_errors reports the same failure without that (#1996).
    if (event.get("logger") or "").startswith("tallyfy."):
        return None

    # Drop the uvicorn lifespan shutdown traceback. On SIGTERM uvicorn cancels
    # the lifespan task, and Starlette's `lifespan` is sitting in `await
    # receive()`, so the CancelledError unwinds through uvicorn's own error
    # logger at ERROR level. It is what an orderly shutdown looks like.
    #
    # It is a LATENT path, not ongoing noise. Measured 2026-08-05: 2 events
    # total, 6 seconds apart on 2026-07-21, both belonging to the single
    # deploy that replaced the pre-#591 container; 28 successful staging
    # deploys since produced none. So a quiet dashboard is not evidence this
    # guard works. It is here because the shutdown path is unchanged.
    #
    # This has to be matched HERE rather than via `ignore_errors`, and the
    # reason is not the ExceptionGroup problem above. MCP-SERVER-5Q carries
    # `hasException: 0`: uvicorn formats the traceback into the log MESSAGE, so
    # there is no `exc_info` in the hint for `ignore_errors` to inspect at all.
    # Adding "CancelledError" to that list would change nothing.
    #
    # Deliberately narrow: uvicorn's logger, plus BOTH the lifespan frame and
    # the CancelledError. A CancelledError from anywhere else, or any other
    # uvicorn error, still reaches Sentry.
    #
    # Note the asymmetry with `host/sentry_config.py`, which DOES list
    # "CancelledError" in `ignore_errors` (MCP-45). That is not copied here on
    # purpose: it was added for the host's own `periodic_cleanup()` task, and a
    # blanket cancellation filter on this process would also hide cancellations
    # during real request handling.
    if event.get("logger") == "uvicorn.error":
        msg = (event.get("logentry") or {}).get("message") or event.get("message", "")
        if "CancelledError" in msg and "in lifespan" in msg:
            return None

    # Drop client-disconnect noise: ClosedResourceError (anyio) and
    # ClientDisconnect (starlette), raised when a client closes the tab or the
    # connection drops mid-stream. Expected in an SSE server; no DB or Redis
    # client in this codebase produces either from a real error.
    #
    # Walks the exception TREE rather than reading exc_info[0].__name__. The old
    # check did the latter and is blind to an ExceptionGroup, which is the shape
    # these actually arrive in: MCP-SERVER-5M carries
    # `mechanism.is_exception_group: true` with ClientDisconnect as a child, so
    # a name check on the outermost type never matches. `ignore_errors` has the
    # identical blind spot, which is why this is here and not in that list.
    exc_info = hint.get("exc_info") if hint else None
    raised = exc_info[1] if exc_info and len(exc_info) > 1 else None
    if raised is not None:
        if is_pure_noise(raised):
            return None

        # A client calling a tool this server does not expose is the caller's
        # fault, not an outage. Dropped here rather than demoted because
        # FastMCP raises it inside its own middleware, upstream of every
        # decorator that could have lowered a log level. The signal is not lost:
        # the call still fails for the caller and FastMCP still logs it.
        if is_unknown_tool_call(raised):
            return None

    # Scrub tool arguments in extra context
    if "extra" in event:
        if "tool_args" in event["extra"]:
            args = event["extra"]["tool_args"]
            if isinstance(args, dict):
                # Redact api_key
                if "api_key" in args and isinstance(args["api_key"], str):
                        args["api_key"] = "[REDACTED]"

                # Redact any other sensitive fields
                for key in list(args.keys()):
                    if any(sensitive in key.lower() for sensitive in ["token", "password", "secret", "credential"]):
                        args[key] = "[REDACTED]"

        # Scrub operation context
        if "operation" in event["extra"]:
            op = event["extra"]["operation"]
            if isinstance(op, dict):
                for key in ["api_key", "token", "password"]:
                    if key in op:
                        op[key] = "[REDACTED]"

    keep_named_request_parts(event)
    drop_arguments_from_spans(event)
    # After the line above, because an address of a call can look like a mail address, and its host is kept.
    event = without_mail_addresses(event)

    # Scrub contexts
    if "contexts" in event:
        for context_name in list(event["contexts"].keys()):
            context = event["contexts"][context_name]
            if isinstance(context, dict):
                for key in list(context.keys()):
                    if any(sensitive in key.lower() for sensitive in ["api_key", "token", "password", "secret"]):
                        if isinstance(context[key], str) and len(context[key]) > 8:
                            context[key] = f"{context[key][:8]}...[REDACTED]"
                        else:
                            context[key] = "[REDACTED]"

    # Scrub user data
    if "user" in event and isinstance(event["user"], dict):
        # Don't send IP addresses
        if "ip_address" in event["user"]:
            event["user"]["ip_address"] = None


    # Group errors by tool operation + error type to prevent fragmented Sentry issues
    tags = event.get("tags", {})
    # tags can be a list of [key, value] pairs or a dict
    if isinstance(tags, list):
        tags_dict = {item[0]: item[1] for item in tags if isinstance(item, (list, tuple)) and len(item) == 2}
    else:
        tags_dict = tags
    operation_tag = tags_dict.get("operation")
    error_type_tag = tags_dict.get("error_type")
    if operation_tag and error_type_tag:
        event["fingerprint"] = ["{{ default }}", operation_tag, error_type_tag]

    return event



def add_tool_breadcrumb(tool_name: str, operation: str, duration_ms: float = None, success: bool = True):
    """
    Add a breadcrumb for tool execution.

    Args:
        tool_name: Name of the tool
        operation: Operation being performed
        duration_ms: Duration in milliseconds
        success: Whether the operation succeeded
    """
    data = {
        "tool": tool_name,
        "operation": operation,
        "success": success
    }

    if duration_ms is not None:
        data["duration_ms"] = duration_ms

    sentry_sdk.add_breadcrumb(
        category="mcp.tool",
        message=f"Tool: {tool_name} - {operation}",
        level="info" if success else "error",
        data=data
    )
