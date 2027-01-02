"""
FastMCP Error Handling Utilities
Standardized error handling patterns for MCP tools
"""

import logging
import re
from functools import wraps
from http.client import responses
from typing import Any, Optional

import sentry_sdk
from fastmcp.exceptions import ToolError
from tallyfy import TallyfyError, TallyfyIndeterminateError

from constants import (
    SENTRY_ENVIRONMENT,
    TOOL_ERROR_CLASS_ATTR,
    TOOL_ERROR_CLASSES,
)

logger = logging.getLogger(__name__)


_LEAKED_INTERNALS_RE = re.compile(
    # SQL errors & queries
    r"SQLSTATE\[|"
    r"\bSELECT\b.*\bFROM\b|"
    r"\bINSERT\b.*\bINTO\b|"
    r"\bUPDATE\b.*\bSET\b|"
    r"\bDELETE\b.*\bFROM\b|"
    r"\bALTER\s+TABLE\b|"
    r"\bCREATE\s+TABLE\b|"
    r"\bDROP\s+TABLE\b|"
    # Laravel / PHP internals
    r"\(Connection:\s*\w+,\s*SQL:|"
    r"\bIlluminate\\|"
    r"\bPDOException\b|"
    r"\bQueryException\b|"
    r"\bErrorException\b|"
    r"in /[^\s]+\.php on line \d+|"
    r"\bvendor/|"
    # PostgreSQL context lines
    r"\bCONTEXT:\s*unnamed portal|"
    r"\bHINT:|"
    r"\bDETAIL:|"
    r"\bFATAL:|"
    # Stack traces (generic, PHP, Python)
    r"Stack trace:|"
    r"#\d+\s+/[^\s]+\.php|"
    r"at /[^\s]+\.py:\d+|"
    r"\bTraceback \(most recent call",
    re.IGNORECASE,
)

_GENERIC_ERROR = "an internal error occurred. Please try again or contact support."


_LEAK_SPLIT_MARKERS = [
    "SQLSTATE", "Stack trace", "Traceback", "Illuminate\\",
    "PDOException", "QueryException", "ErrorException",
    "HINT:", "DETAIL:", "FATAL:", "vendor/",
    "ALTER TABLE", "CREATE TABLE", "DROP TABLE",
    "in /",
]


def _sanitize_api_error(message: str) -> str:
    """Strip leaked internals (SQL, stack traces, file paths) from API error messages."""
    if _LEAKED_INTERNALS_RE.search(message):
        before_leak = message
        for marker in _LEAK_SPLIT_MARKERS:
            before_leak = before_leak.split(marker)[0]
        before_leak = before_leak.strip().rstrip(" ——-:")
        if len(before_leak) > 10:
            return before_leak
        return _GENERIC_ERROR
    return message


# ===========================================================================
# Tool-error classification for `mcp_server_tool_errors_total{error_type}`
# ===========================================================================
#
# WHY THIS EXISTS. The counter has carried an `error_type` label since it was
# added, and on the live Prometheus that label has exactly ONE value:
#
#     GET /api/v1/label/error_type/values -> {"status":"success","data":["unknown"]}
#
# (measured 2026-08-22; control on the same sweep, `tool_name` returns 79
# distinct values, so the metric is genuinely populated and the label endpoint
# works.) So the one label whose job is to answer "what KIND of thing is
# failing" could never answer it, and an operator had to infer the answer from
# Sentry's SILENCE instead. Recorded on #603 as its fifth suppression point.
#
# THE CAUSE IS DECORATOR ORDER, not a broken counter. 107 of the 113 tools are
# declared as
#
#     @track_tool_execution("get_tags")     <- classifies the exception
#     @handle_tallyfy_errors("get tags")    <- converts TallyfyError -> ToolError
#
# so by the time `track_tool_execution` sees the exception, this decorator has
# already replaced the `TallyfyError` with a `ToolError`, whose class name
# matches neither of the two names that decorator tests for. Every tool error
# therefore falls to its `else` branch and is labelled `unknown`.
#
# THE FIX is to hand the classification forward rather than make the outer
# decorator guess at it: this decorator already knows the upstream HTTP status,
# so it stamps the derived class onto the ToolError it raises and the metrics
# decorator reads it back. `classify_upstream_status` is the single place that
# maps a status to a label.
#
# TWO PROPERTIES ARE DELIBERATE AND BOTH ARE ASSERTED BY TESTS.
#
# 1. The label is derived ONLY from an integer status and this closed map. It
#    is never taken from message text and never from anything a caller
#    supplies, so no request can mint an unbounded Prometheus time series.
#
# 2. The enumeration cannot go stale in the way a BEHAVIOURAL list can.
#    `tallyfy_error_handler` in host/core/server.py argues at length against
#    enumerating "expected" statuses, because such a list is always one
#    incident late (#687, #184, #509, #510, #511). That argument is about which
#    codes change what the server DOES. Here an unlisted status still lands in
#    a correct, honest bucket -- any other 4xx is CLIENT_ERROR, any 5xx is
#    UPSTREAM_ERROR -- so adding a name only ever sharpens a label that was
#    already right. Nothing about behaviour depends on this map.
#
# THIS CHANGES NO LOG LEVEL AND NO SENTRY BEHAVIOUR. Which statuses are demoted
# to WARNING is a separate judgement call and is #603's own acceptance
# criterion 2; it is untouched here on purpose.

# The attribute name and the closed vocabulary live in `constants` so that
# `metrics` can read both without importing this module (it would be a heavier
# import and an easy cycle to create later). This module owns the LOGIC that
# produces a member; `constants` owns the SET of members.
ERROR_CLASS_VALIDATION = "validation"
ERROR_CLASS_NOT_FOUND = "not_found"
ERROR_CLASS_AUTH = "auth"
ERROR_CLASS_BAD_REQUEST = "bad_request"
ERROR_CLASS_CONFLICT = "conflict"
ERROR_CLASS_RATE_LIMITED = "rate_limited"
ERROR_CLASS_CLIENT_ERROR = "client_error"
ERROR_CLASS_UPSTREAM_ERROR = "upstream_error"
ERROR_CLASS_UPSTREAM_UNAVAILABLE = "upstream_unavailable"
ERROR_CLASS_INTERNAL_ERROR = "internal_error"
ERROR_CLASS_TOOL_REJECTED = "tool_rejected"
ERROR_CLASS_PAYLOAD_REJECTED = "payload_rejected"
ERROR_CLASS_UNKNOWN = "unknown"

_STATUS_ERROR_CLASSES = {
    400: ERROR_CLASS_BAD_REQUEST,
    401: ERROR_CLASS_AUTH,
    403: ERROR_CLASS_AUTH,
    404: ERROR_CLASS_NOT_FOUND,
    409: ERROR_CLASS_CONFLICT,
    422: ERROR_CLASS_VALIDATION,
    429: ERROR_CLASS_RATE_LIMITED,
}


def classify_upstream_status(status: Any) -> str:
    """Map an upstream Tallyfy API status onto the closed error-class vocabulary.

    A non-integer status is NOT a fallback case worth burying in `unknown`: the
    SDK raises ``TallyfyError`` with ``status_code=None`` when retries are
    exhausted on a transport failure, so "no status at all" is precisely the
    shape a real upstream outage takes. It gets its own value.
    """
    if not isinstance(status, int) or isinstance(status, bool):
        return ERROR_CLASS_UPSTREAM_UNAVAILABLE
    named = _STATUS_ERROR_CLASSES.get(status)
    if named:
        return named
    if 400 <= status < 500:
        return ERROR_CLASS_CLIENT_ERROR
    if 500 <= status < 600:
        return ERROR_CLASS_UPSTREAM_ERROR
    return ERROR_CLASS_UNKNOWN


# ===========================================================================
# Pre-flight SDK payload errors: refused before a socket was opened (#835)
# ===========================================================================
#
# The SDK's `TallyfyPayloadError` family is raised by the payload builders
# BEFORE any HTTP request is made, so there is no status to attach and
# `status_code` is None. `EXPECTED_UPSTREAM_STATUSES` therefore cannot demote
# it and it lands at ERROR, which pages Sentry.
#
# WHY THAT MATTERS, AND WHY IT IS NOT THEORETICAL. Six builders are reached by
# tools that splat an LLM-supplied free-form dict straight in
# (`update_template_metadata`, `update_form_field`, `add_form_field_to_step`,
# `add_step_to_template`, `create_automation_rule`, `update_automation_rule`,
# all typed `GenericDict`). The SDK ships a hint map -- `description` to
# `summary`, `name` to `title` -- precisely BECAUSE models pass those names. So
# the expected failure is a model getting a field name slightly wrong, which is
# routine, and every occurrence would page an operator who can do nothing about
# it. That is the "alert nobody can act on" that trains people to ignore the
# channel, which is #603's whole subject.
#
# ⚠️ A STATUS TEST CANNOT DO THIS JOB, and that is the entire reason this is a
# TYPE test. `EXPECTED_UPSTREAM_STATUSES` says in its own comment that a
# missing status must never join it, because an exhausted transport also has
# no status and demoting it would remove the only signal that Tallyfy is
# unreachable. Both failures wear the same shape. The exception TYPE is the one
# thing that separates them, which is why the fix lives here rather than as a
# new member of that tuple.
#
# ⚠️ `side_effect_possible` IS THE WRONG DISCRIMINATOR, and it is the obvious
# one to reach for. Read off the SDK on origin/main: the flag is declared on
# the BASE class as `side_effect_possible: bool = False`, and
# `TallyfyNotDeliveredError` -- a ConnectTimeout, i.e. Tallyfy being
# unreachable -- also carries False. Keying on it would demote every plain
# `TallyfyError` with no status, destroying exactly the signal the paragraph
# above protects. Only `TallyfyIndeterminateError` sets it True.
#
# ⚠️ `TallyfyNotDeliveredError` IS NOT A MEMBER OF THIS FAMILY. It is a sibling
# of `TallyfyError`, not a subclass of `TallyfyPayloadError`, so the isinstance
# test below already excludes it. Stated explicitly because #835's own summary
# table lists it beside the payload errors, and a future reader widening this
# to "the SDK errors with no status" would silence an outage.
#
# THE IMPORT IS DEFENSIVE ON PURPOSE. It was written when the pin was an exact
# `tallyfy==1.3.12` in every install path, and `tallyfy/payload.py` does not
# exist at that tag (verified: `git cat-file -e v1.3.12:tallyfy/payload.py`
# fails). A plain `from tallyfy import TallyfyPayloadError` would then have
# failed at import time and taken the server down. With the class absent the
# tuple is empty, `isinstance(x, ())` is False, and this whole path is inert.
# The pin has had the class since `tallyfy==4.0.0` (tallyfy/mcp#1545), so the
# path is live; the import stays defensive for an older SDK.
try:  # pragma: no cover - exercised by whichever SDK version is installed
    from tallyfy import TallyfyPayloadError as _TallyfyPayloadError
except ImportError:  # SDK older than the payload-error family (<= 1.3.12)
    _TallyfyPayloadError = None

#: Exception types that mean "refused locally, nothing was sent". Module-level
#: so a test can substitute a stand-in on an SDK that predates the real class,
#: and so the predicate below reads it at call time rather than capturing it.
PREFLIGHT_PAYLOAD_ERROR_TYPES: tuple = (
    (_TallyfyPayloadError,) if _TallyfyPayloadError is not None else ()
)


def is_preflight_payload_error(error: BaseException) -> bool:
    """True when the SDK refused the payload before any request went out.

    Deliberately NOT keyed on a missing status, on `side_effect_possible`, or
    on the exception's class NAME -- see the block comment above for why each
    of those three is wrong. Subclasses (`TallyfyUnknownFieldError`,
    `TallyfyMissingFieldError`, `TallyfyEmptyPayloadError`) are covered by
    inheritance rather than by enumeration, so a new one added by the SDK is
    handled without a change here.
    """
    return isinstance(error, PREFLIGHT_PAYLOAD_ERROR_TYPES)


# ===========================================================================
# SDK 4.0's typed answers: answered, but not found / unreadable / ambiguous
# ===========================================================================
#
# Until SDK 4.0 the SDK raised a bare `TallyfyError` with `status_code` None
# for three things that are not an outage, and this module read every one as
# `upstream_unavailable` at ERROR, because an exhausted transport has the same
# shape. SDK 4.0 (tallyfy/sdk PR #267, CHANGELOG "a not-found or unreadable
# answer is no longer a bare TallyfyError") gives each its own class. Each is
# recognised here by TYPE, never by message or by the absent status, for the
# same reason as the payload errors above:
#
#   TallyfyNotFoundError (status 404). api-v2 answered and the thing is not
#     there (a field not on its step, a step not in its template, no template
#     or process by that name). Its status is already 404, so the status path
#     classifies it `not_found` and logs it at WARNING; the type test is a
#     backstop should a future SDK raise one without the status.
#   TallyfyAmbiguousMatchError (no status). A by-name lookup found several
#     candidates and none matched exactly. api-v2 answered normally; the
#     caller's name did not pick one thing, so it is `bad_request` (the
#     client's own input, as for a missing org id) and logs at WARNING.
#   TallyfyUnexpectedResponseError (no status). api-v2 answered 2xx with a body
#     the SDK cannot read. Tallyfy is reachable, so it is not
#     `upstream_unavailable`, but api-v2 broke the shape its transformer always
#     sends, which is an upstream fault: `upstream_error`, still at ERROR, so
#     contract drift keeps paging.
#   TallyfyCreatedButUnreadError (status usually None). A create landed and its
#     result could not be read back. Same reasoning: `upstream_error`, ERROR.
#   TallyfyProbeAcceptedError (no status). api-v2 answered 2xx to a body it
#     must always refuse: RecurringJobManager.supports_days_of_week posts a
#     scheduled job with no name, and a 2xx means one may have been saved.
#     Tallyfy is reachable and broke its own contract: `upstream_error`, ERROR.
#
# The unreadable kinds carry a hint, because after a write the 2xx means
# api-v2 applied it: a retry could do it twice (`side_effect_possible` is True
# on the created-but-unread and probe-accepted errors).
#
# The imports are defensive like `TallyfyPayloadError`'s. The pin has had all
# five since `tallyfy==4.0.0`, so every path below is live; on an SDK older than
# 4.0 each tuple would be empty and nothing would change.
try:  # pragma: no cover - exercised by whichever SDK version is installed
    from tallyfy import TallyfyNotFoundError as _TallyfyNotFoundError
except ImportError:  # SDK older than 4.0
    _TallyfyNotFoundError = None
try:  # pragma: no cover
    from tallyfy import TallyfyAmbiguousMatchError as _TallyfyAmbiguousMatchError
except ImportError:  # SDK older than 4.0
    _TallyfyAmbiguousMatchError = None
try:  # pragma: no cover
    from tallyfy import (
        TallyfyUnexpectedResponseError as _TallyfyUnexpectedResponseError,
    )
except ImportError:  # SDK older than 4.0
    _TallyfyUnexpectedResponseError = None
try:  # pragma: no cover
    from tallyfy import TallyfyCreatedButUnreadError as _TallyfyCreatedButUnreadError
except ImportError:  # SDK older than 4.0
    _TallyfyCreatedButUnreadError = None
try:  # pragma: no cover
    from tallyfy import TallyfyProbeAcceptedError as _TallyfyProbeAcceptedError
except ImportError:  # SDK older than 4.0
    _TallyfyProbeAcceptedError = None


def _present(*types: Any) -> tuple:
    return tuple(t for t in types if t is not None)


#: Module-level, like PREFLIGHT_PAYLOAD_ERROR_TYPES, so a test can substitute a
#: stand-in on an SDK without the class, and the predicates read them at call time.
NOT_FOUND_ERROR_TYPES: tuple = _present(_TallyfyNotFoundError)
AMBIGUOUS_MATCH_ERROR_TYPES: tuple = _present(_TallyfyAmbiguousMatchError)
UNREADABLE_ANSWER_ERROR_TYPES: tuple = _present(_TallyfyUnexpectedResponseError)
CREATED_BUT_UNREAD_ERROR_TYPES: tuple = _present(_TallyfyCreatedButUnreadError)
PROBE_ACCEPTED_ERROR_TYPES: tuple = _present(_TallyfyProbeAcceptedError)


def is_answered_not_found(error: BaseException) -> bool:
    """True for the SDK's ``TallyfyNotFoundError``: api-v2 answered, it is not there."""
    return isinstance(error, NOT_FOUND_ERROR_TYPES)


def is_ambiguous_match(error: BaseException) -> bool:
    """True for the SDK's ``TallyfyAmbiguousMatchError``: the name matched several."""
    return isinstance(error, AMBIGUOUS_MATCH_ERROR_TYPES)


def is_unreadable_answer(error: BaseException) -> bool:
    """True when api-v2 answered 2xx and the SDK could not read the answer:
    ``TallyfyUnexpectedResponseError`` or ``TallyfyCreatedButUnreadError``."""
    return isinstance(error, UNREADABLE_ANSWER_ERROR_TYPES + CREATED_BUT_UNREAD_ERROR_TYPES)


def is_probe_accepted(error: BaseException) -> bool:
    """True for the SDK's ``TallyfyProbeAcceptedError``: api-v2 answered 2xx to a
    body it must always refuse, so something may have been saved. Kept apart
    from ``is_unreadable_answer``, whose callers read a 2xx with no record."""
    return isinstance(error, PROBE_ACCEPTED_ERROR_TYPES)


def _unreadable_answer_hint(error: BaseException) -> str:
    """What the caller should do after an unreadable answer, or after a write that
    ended in a server error, or '' otherwise."""
    if isinstance(error, PROBE_ACCEPTED_ERROR_TYPES):
        return (
            " Tallyfy accepted a request it should have refused, so something may"
            " have been saved: check before trying again."
        )
    if isinstance(error, CREATED_BUT_UNREAD_ERROR_TYPES):
        return (
            " The create was applied: do not repeat it, or it is made twice."
            " Read the result back instead."
        )
    if isinstance(error, UNREADABLE_ANSWER_ERROR_TYPES):
        return (
            " Tallyfy answered, in a shape this server could not read. If this"
            " was a change, it may have been applied: read it back before"
            " trying again."
        )
    if isinstance(error, TallyfyIndeterminateError) and error.response_data is not None:
        # The SDK says so in the text of the error, and the message comes from the answer.
        return (
            " (Tallyfy may have applied this change before it failed:"
            " read it back before trying again.)"
        )
    return ""


# The sentences SDK 3.x raised as a bare, status-less TallyfyError for a name
# that matched nothing or several things (`search_management/operations.py`,
# tallyfy 3.2.1:382-386 and 430-434). SDK 4.0 raises the same sentences as
# TallyfyNotFoundError / TallyfyAmbiguousMatchError, so the prefixes are only
# read for an error that has no type to read.
_LEGACY_NAME_MISS_PREFIXES = (
    ("No template found matching name: ", ERROR_CLASS_NOT_FOUND),
    ("No process found matching name: ", ERROR_CLASS_NOT_FOUND),
    ("Multiple templates found matching ", ERROR_CLASS_BAD_REQUEST),
    ("Multiple processes found matching ", ERROR_CLASS_BAD_REQUEST),
)


def name_lookup_miss_class(error: BaseException) -> Optional[str]:
    """The error class when a by-name lookup found nothing or several, else None.

    For ``search_templates_by_name`` / ``search_processes_by_name``. A miss or
    an ambiguity is a normal answer to a name the caller gave, so the caller
    turns it into a ToolError naming the next step (#1080). Anything else, an
    outage, a 401, an unreadable search answer, returns None and must be
    re-raised for ``handle_tallyfy_errors`` to classify and log: until SDK 4.0
    every TallyfyError from these calls was reworded as the caller's mistake.
    """
    if is_ambiguous_match(error):
        return ERROR_CLASS_BAD_REQUEST
    if is_answered_not_found(error):
        return ERROR_CLASS_NOT_FOUND
    if type(error) is not TallyfyError or getattr(error, "status_code", None) is not None:
        return None
    message = str(error)
    for prefix, error_class in _LEGACY_NAME_MISS_PREFIXES:
        if message.startswith(prefix):
            return error_class
    return None


def classify_tool_error(error: BaseException, status: Any) -> str:
    """Error-class label for a failed tool call, status or no status.

    A pre-flight payload rejection has no status, and `classify_upstream_status`
    correctly maps "no status" to `upstream_unavailable` because that is what an
    exhausted transport looks like. Applying that to a caller's bad field name
    would count a model's typo as evidence that Tallyfy is down, so the type
    tests run first and only then does the status decide. The same holds for
    SDK 4.0's ambiguous, unreadable, probe-accepted and not-found answers (block
    comment above).
    """
    if is_preflight_payload_error(error):
        return ERROR_CLASS_PAYLOAD_REJECTED
    if is_ambiguous_match(error):
        return ERROR_CLASS_BAD_REQUEST
    if is_unreadable_answer(error) or is_probe_accepted(error):
        return ERROR_CLASS_UPSTREAM_ERROR
    if is_answered_not_found(error):
        return ERROR_CLASS_NOT_FOUND
    return classify_upstream_status(status)


def tag_error_class(error: BaseException, error_class: str) -> BaseException:
    """Stamp an error class onto an exception and return it, for `raise tag_...`.

    Returning the exception keeps the raise site a single expression, so the
    stamp cannot drift away from the `raise` it belongs to.
    """
    setattr(error, TOOL_ERROR_CLASS_ATTR, error_class)
    return error


def read_error_class(error: BaseException) -> Optional[str]:
    """Read back a stamped error class, or None when the exception carries none.

    Guarded rather than trusted: only a member of the closed vocabulary is
    returned, so a stray attribute of the same name can never widen the label
    set that reaches Prometheus.
    """
    value = getattr(error, TOOL_ERROR_CLASS_ATTR, None)
    return value if value in TOOL_ERROR_CLASSES else None


class Refusal(ToolError):
    """A normal answer to a call that this server or Tallyfy could not accept (#729, #2001).

    The call asked for what is not there, is not allowed, is past a limit or is
    written wrongly. Nobody has to mend anything, so it must not become a Sentry
    event: this server makes none, and ``middleware/expected_tool_errors.py`` tells
    the chat host, which logs the call at WARNING.
    """


class Fault(ToolError):
    """Something broke that a person may have to mend (#729, #2001).

    Tallyfy did not answer, or its answer cannot be right, or this server is not
    set up. This server makes the one Sentry event of it and tells the chat host so
    (``middleware/expected_tool_errors.py``, #2052).

    Every error that this server raises for a tool call is a ``Refusal`` or a
    ``Fault``, never a bare ``ToolError``, so its author says which one it is
    (``tests/unit/server/test_every_tool_error_says_its_kind.py``).

    ``reason`` is ``TRY_AGAIN_LATER`` or ``NOT_SET_UP`` (``constants.py``) when a
    caller that is code needs to tell the two apart. It goes with the error (#2019).

    ``reported`` is True when the line that makes the Sentry event is written already.
    ``callers_doing`` is True for what any client outside can cause, such as an old name
    of a tool or a search that Cloudflare blocks. This server then makes no event. The chat host still does, because there
    it is our own mistake.
    """

    def __init__(
        self, message: str, reason: Optional[str] = None, *, reported: bool = False, callers_doing: bool = False
    ):
        super().__init__(message)
        self.reason = reason
        self.reported = reported
        self.callers_doing = callers_doing


def step_not_in_template(
    error: BaseException, template_id: str, step_id: str
) -> Optional[ToolError]:
    """The SDK's verdict that a step is not in a template, as a ToolError, else None.

    The SDK's ``get_step_dependencies`` and ``get_step_visibility_conditions``
    read the template and, when ``step_id`` is not among its steps, raise a bare
    ``TallyfyError`` with no status (``template_management/analysis.py`` in
    ``tallyfy==3.0.4``). With no status, ``handle_tallyfy_errors`` logged it at
    ERROR as if Tallyfy were unreachable, so a model passing a step id from
    another template paged us: Sentry MCP-SERVER-68, a Cursor client on
    2026-09-27.

    SDK 4.0 raises the same sentence as ``TallyfyNotFoundError``, status 404
    (``template_management/analysis.py``, tallyfy/sdk PR #267), so both shapes
    are recognised: no status (3.x) or 404 (4.0).

    The match is EQUALITY with the exact sentence the SDK builds from the two
    ids this server passed, and only with no status or 404. A transport
    failure also has no status and must keep logging at ERROR (see
    EXPECTED_UPSTREAM_STATUSES), and no message of that kind can equal this
    sentence, so nothing else is reclassified.
    """
    if not isinstance(error, TallyfyError):
        return None
    if getattr(error, "status_code", None) not in (None, 404):
        return None
    if str(error) != f"Step {step_id} not found in template {template_id}":
        return None
    logger.warning(f"Step {step_id} is not in template {template_id}")
    return tag_error_class(
        Refusal(
            f"Step {step_id} is not a step of template {template_id}. "
            f"Read this template's step ids with get_template_steps("
            f"template_id='{template_id}'), and check the step id came from this "
            f"template rather than from another template or a process."
        ),
        ERROR_CLASS_NOT_FOUND,
    )


# ===========================================================================
# Which upstream answers are EXPECTED, and therefore log at WARNING
# ===========================================================================
#
# A member of this set is a definitive answer from api-v2 that is not a fault
# of this server. It is logged at WARNING and creates no Sentry event. Anything
# else, INCLUDING a missing status, is logged at ERROR. The one exception is a
# 530 on staging (`is_staging_tunnel_down`, below).
#
#   400  the client's own input was missing, e.g. MissingOrgIdError when no
#        X-Organization-ID header, JWT claim or env var is present (Sentry
#        MCP-4T, issue #511). The user-facing message names the remedy.
#   401  the credential is expired or no longer accepted.
#   402  a plan limit refused the write. Today that is the trial cap. Same
#        class as 409 below: a gate working as designed, on customer-controlled
#        state we cannot fix, whose own message names the remedy. Without it
#        every trial org that reaches its cap pages us once per attempt
#        (Sentry MCP-SERVER-5T, issue #1080).
#
#        Its words come from api-v2's
#        ActiveUsersLimitReachedException::trialAssignmentCap: "Your free
#        trial is limited to <limit> task assignments in this account, and
#        this would go past it. Upgrade, or email support@tallyfy.com and we
#        can raise the limit." (#10487, on production, read 2026-12-30).
#        api-v2 derives `code` from the message text
#        (api_error_payload_translation_code: upper-cased, punctuation removed,
#        spaces to underscores, first 25 characters). Computed from that
#        function it is YOUR_FREE_TRIAL_IS_LIMITE, not read off a live
#        response. Nothing in this repository branches on the
#        message or the code; classify_upstream_status keys on the HTTP status,
#        and 402 is unchanged.
#   403  insufficient scope, or a business rule refusing the call.
#   404  the resource was deleted, or the model referenced a stale id.
#   409  a business rule refused the write, currently the allocated-seats gate
#        (SEAT_POOL_EXHAUSTED, api-v2 #9206), which fires whenever an org
#        invites, promotes or enables past its committed seat pool.
#   422  request validation failed, e.g. a missing field on an approval task.
#
# ⚠️ A MISSING status is deliberately NOT a member, and must not become one.
# `classify_upstream_status` records why: the SDK raises TallyfyError with
# status_code=None when retries are exhausted on a transport failure, so "no
# status at all" is the shape a real upstream outage takes. Demoting it would
# remove the only signal that Tallyfy is unreachable.
#
# ⚠️ That leaves a second producer of a missing status, and it is a DIFFERENT
# failure wearing the same shape: the SDK also raises a bare TallyfyError for
# an argument it rejected LOCALLY, before any request went out
# (`except ValueError as e: raise TallyfyError(f"Invalid step data: {e}")`).
# Those are NOT fixed here, because widening this set cannot tell the two
# apart. They are fixed where they belong, by refusing the bad shape at the
# tool boundary so the SDK is never reached with it. See issue #1080 and
# `tools/template_management.py::_validate_step_participants`. The SDK's
# "Step X not found in template Y" from its step analysis is the same shape,
# and `step_not_in_template` below recognises that one sentence exactly
# (Sentry MCP-SERVER-68, 2026-11-04).
#
# The membership is pinned as an EXACT set by
# tests/unit/server/utils/test_fastmcp_errors_status_split.py. Exact rather
# than a superset, because here an ADDITION is the dangerous direction: each
# new member silences a class of error permanently, so it must be a reviewed
# decision rather than a free one.
#
# 423 was added for tallyfy/mcp#577, ahead of the api-v2 change that starts
# emitting it. api-v2 PR #9466 adds RUN_STATUS_ISSUE and refuses writes to a run
# blocked by an open issue with a 423 whose own message names the remedy. That is
# an ordinary business refusal, the same class as the 403 of #592 and the 402 of
# #1080, so it belongs here. It is added BEFORE the gate opens on purpose: the
# whole value is that the first 423 in production does not page, and landed
# afterwards the noise has already happened.
EXPECTED_UPSTREAM_STATUSES = (400, 401, 402, 403, 404, 409, 422, 423)


def is_staging_tunnel_down(status: Any) -> bool:
    """Whether Cloudflare had no tunnel to a staging Tallyfy API, its status 530.

    Staging is restarted and its tunnel drops as a matter of course (Sentry
    MCP-SERVER-6G, 6H and 6J), so there it is no fault of this server. In
    production the same answer is an outage and stays an ERROR. So do 520 to 527
    everywhere, because they can mean an API that crashed or is too slow.
    """
    return SENTRY_ENVIRONMENT == "staging" and status == 530


def is_no_fault(error: BaseException) -> bool:
    """Whether an error is an answer that a caller can cause, or staging being away.

    A failure with no status is a fault, except a call refused before it was sent (#835). So is an error that is
    not Tallyfy's, whatever its status: a ``DownstreamTokenError`` with a 401 can mean a wrong secret of ours (#2052).
    """
    status = getattr(error, "status_code", None) if isinstance(error, TallyfyError) else None
    return (
        isinstance(error, Refusal)
        or is_preflight_payload_error(error)
        or is_ambiguous_match(error)
        or is_answered_not_found(error)
        or status in EXPECTED_UPSTREAM_STATUSES
        or is_staging_tunnel_down(status)
    )


def is_refused_login(error: Optional[BaseException]) -> bool:
    """Whether Tallyfy refused the login itself: a 401, or one of the few 403s that say so."""
    if not isinstance(error, TallyfyError):
        return False
    status = getattr(error, "status_code", None)
    return status == 401 or (status == 403 and _is_login_problem_403(error))


def report_failed_part(part: str, *errors: BaseException) -> None:
    """Report what failed inside a tool that answers all the same: one report, and only for a fault (#2001).

    ``handle_tallyfy_errors`` reports the error that ends a tool. It never sees one that the tool caught.

    Args:
        part: What could not be done, to follow "Could not".
        errors: Every error of this part. The first fault among them is named.
    """
    fault = next((error for error in errors if not is_no_fault(error)), None)
    if fault is not None:
        logger.error(
            f"Could not {part}, and the tool answered all the same. {type(fault).__name__} "
            f"with status {getattr(fault, 'status_code', None)}: {_extract_api_message(fault)}",
            # Without the error itself where its text can hold data of a customer (TallyfyError, #1996),
            # and where Sentry would drop the report for it (ToolError, in ignore_errors). A ValidationError
            # is on that list too and keeps its error, by choice: its text can hold what a person typed.
            exc_info=None if isinstance(fault, (TallyfyError, ToolError)) else fault,
        )


_MAX_FIELD_ERRORS = 12
_MAX_FIELD_ERROR_CHARS = 900


def _flatten_detail(detail: Any) -> list:
    """
    Flatten one ``errors`` value into a list of plain strings.

    Laravel nests unpredictably here: a plain string, a list of strings, or —
    for keyed payloads such as ``tasks`` and ``prerun`` — a list of dicts whose
    values are themselves lists. Recursing keeps Python list reprs out of the
    message the caller reads.
    """
    if isinstance(detail, str):
        return [detail]
    if isinstance(detail, dict):
        out = []
        for key, value in detail.items():
            out.extend(f"{key}: {msg}" for msg in _flatten_detail(value))
        return out
    if isinstance(detail, (list, tuple)):
        out = []
        for item in detail:
            out.extend(_flatten_detail(item))
        return out
    return [str(detail)]


def _format_field_errors(errors: Any) -> str:
    """
    Flatten a Laravel ``errors`` block into a compact, agent-readable string.

    Laravel returns ``{"message": ..., "errors": {"<field.path>": ["msg", ...]}}``
    where ``message`` is often just "The given data was invalid." and every
    actionable detail — which field, what was wrong — lives only in ``errors``.
    Dropping it leaves the caller with nothing to correct, so we surface it.

    Values may be a list of strings, a bare string, or (for nested payloads such
    as ``tasks``) a list of dicts keyed by ID, so each shape is handled.
    """
    if not isinstance(errors, dict) or not errors:
        return ""

    parts = []
    for field, detail in list(errors.items())[:_MAX_FIELD_ERRORS]:
        messages = _flatten_detail(detail)

        joined = "; ".join(str(m) for m in messages if m)
        if joined:
            parts.append(f"{field}: {joined}")

    if not parts:
        return ""

    remaining = len(errors) - _MAX_FIELD_ERRORS
    if remaining > 0:
        parts.append(f"(+{remaining} more)")

    rendered = _sanitize_api_error(" | ".join(parts))
    if len(rendered) > _MAX_FIELD_ERROR_CHARS:
        rendered = rendered[:_MAX_FIELD_ERROR_CHARS].rstrip() + "…"
    return rendered


# 403 messages that mean the LOGIN is the problem, so the re-authentication
# hint can help (#1566). The test for an entry: a new sign-in gives a token that
# the SAME request accepts. A role, an object, a setting or a policy refusal
# fails that test, because a new login as the same person gets the same answer.
#
# This is an exact match on the whole message, never a word inside it. Until
# #1566 a 403 got the hint when its message held "token", "expired",
# "forbidden", "access denied" and five other words anywhere, so a business
# rule naming a tag, a field or a deadline by one of them told people to log
# in again over a correct refusal (#592). The api-v2 403s that held those words
# are listed with their emitters in REFERENCE/claude-md/tool-contract-rules.md,
# rule 37. None of them is a login problem.
#
# Read from api-v2 origin/production at c849f0065 on 2026-11-13. Name the
# emitter beside any entry you add (rule 32 says why).
_LOGIN_PROBLEM_403_MESSAGES = frozenset({
    # api-v2 app/Http/Middleware/Tenant.php:110
    #   abort(Response::HTTP_FORBIDDEN, 'You are not allowed to access this organization!');
    # The token's Passport `scopes` claim is an organization allowlist
    # (app/Passport/Token.php:18) that leaves this organization out. A token
    # minted with a non-empty claim gets this on every org-scoped request
    # (app/Console/Commands/MintMcpAccessToken.php:306-311), and a token for
    # this organization is the fix.
    "you are not allowed to access this organization!",
})


def _extract_primary_message(error: TallyfyError) -> str:
    """
    Extract only the primary API message for the 401 and 403 classifiers.

    Unlike _extract_api_message, this does NOT append field errors — preventing
    unrelated field text from influencing the auth classification. It also
    correctly treats an empty body after the SDK prefix as empty (not as the
    full SDK string).
    """
    response_data = getattr(error, "response_data", None)

    # Same envelope unwrap as _extract_api_message. This is a no-op on every
    # live 403 shape today (only the 409 seat gate nests its message), and is
    # here so the two readers of response_data cannot drift apart: if api-v2
    # ever nests a 403, a reader that saw no message would take it for the
    # opaque case and re-append the misleading "re-authenticate" hint that #592
    # removed.
    envelope = _structured_error_envelope(response_data)
    if envelope is not None and envelope.get("message"):
        return _sanitize_api_error(envelope["message"])

    if isinstance(response_data, dict) and "message" in response_data:
        return _sanitize_api_error(response_data["message"])

    raw = str(error)
    match = re.match(r"API request failed with status \d+:\s*(.*)", raw)
    if match:
        body = match.group(1).strip()
        return _sanitize_api_error(body) if body else ""
    return _sanitize_api_error(raw)


def _is_login_problem_403(error: TallyfyError) -> bool:
    """
    Decide whether a 403 is a login problem (hint helps) or a refusal a new
    login cannot change (hint actively misleads, see #592 and #1566).

    The message must equal one in ``_LOGIN_PROBLEM_403_MESSAGES``, compared
    with case folded and surrounding space stripped, as the 401 sets are.

    A 403 with no message at all AND no field errors keeps the hint,
    preserving the old behaviour for the opaque case where the caller has
    nothing else to go on.  When ``response_data`` carries an ``errors`` block
    the 403 is a business-rule rejection even if ``message`` is blank.
    """
    message = _extract_primary_message(error)
    if not message or not message.strip():
        response_data = getattr(error, "response_data", None)
        if isinstance(response_data, dict) and response_data.get("errors"):
            return False
        return True
    return message.strip().lower() in _LOGIN_PROBLEM_403_MESSAGES


# ---------------------------------------------------------------------------
# 401 classification: is this about the CREDENTIAL, or about the OBJECT? (#652)
# ---------------------------------------------------------------------------
#
# Honest constraint first, because it bounds what this can ever answer.
# ``TallyfyError`` carries only ``message``, ``status_code`` and
# ``response_data`` (tallyfy/models.py:12-15) -- NO RESPONSE HEADERS. So "did
# the Cloudflare edge or Laravel answer this" cannot be decided at the tool
# layer without an SDK change. What follows classifies on the body alone.
#
# Each entry below was read from its emitter's source, not inferred.

#: 401 bodies that DO mean "this credential is no longer accepted". Used only to
#: LABEL the metric; the decision itself does not depend on this set.
_CREDENTIAL_401_MESSAGES = frozenset({
    # cloudflare-workers/app-production-api/index.js:1966 -- the edge refusing a
    # token it could not validate. NOTE: that body is {error, message} and
    # carries NO `code` key, so a classifier keyed on `code` sees nothing.
    "permission denied. error code: apsh213.",
    # Laravel's stock AuthenticationException. api-v2's app/Exceptions/Handler.php
    # has no unauthenticated() override (verified: line 150 delegates to the base
    # handler), so this is the framework default text, trailing stop included.
    "unauthenticated.",
})

#: 401 bodies that are about the OBJECT, not the credential. Re-authenticating
#: cannot fix any of these, so challenging on one sends a client round the OAuth
#: loop over a correct rejection -- #592 arriving one status code down.
#:
#: 🔴 TWO ENTRIES HERE DIFFER BY A SINGLE TRAILING FULL STOP, THEY COME FROM
#: DIFFERENT MIDDLEWARE, AND NEITHER COVERS THE OTHER. Do not "tidy" one into
#: the other, and do not delete either as a duplicate:
#:
#:     "unauthorized"   <- Support.php:18,          abort(401, 'Unauthorized')
#:     "unauthorized."  <- ExplicitUserAccess.php:36, response('Unauthorized.', 401)
#:
#: `_normalized_401_message` folds case and strips surrounding whitespace and
#: does NOT strip punctuation, so the two are distinct keys in this frozenset.
#: The wire shapes differ too: Support.php goes through Laravel's exception
#: handler and arrives as JSON `{"message": "Unauthorized", "code": ...}`, while
#: ExplicitUserAccess.php returns a PLAIN-TEXT body, so `response_data` is a
#: `str`. Collapsing them would re-open whichever one got deleted.
_NON_CREDENTIAL_401_MESSAGES = frozenset({
    # api-v2 app/Services/GuestTasksMessagingService.php:120
    #   throw new UserException('Unauthorized action', 401);
    # The guest is authenticated fine; that thread is not theirs.
    "unauthorized action",
    # api-v2 app/Http/Middleware/Support.php:18  -- NO trailing full stop (#1196)
    #   return abort(401, 'Unauthorized');
    # The `support` middleware guarding /api/support/* (routes/api.php:845 and
    # :648). It refuses a caller who is authenticated perfectly well but is not
    # a SUPPORT user, which is an account property. Re-authenticating cannot
    # grant it, so a challenge here asks the client to do something that cannot
    # possibly help.
    #
    # This reaches us as JSON, unlike its near-twin below: `abort()` raises an
    # HttpException, app/Exceptions/Handler.php falls through to
    # `setErrorResponse($e, 0, ['error' => true])`, and
    # app/Helpers/errors-helper.php:56 emits
    #   {"message": "Unauthorized", "code": "UNAUTHORIZED", "error": true}
    # so `_extract_primary_message` reads response_data["message"].
    "unauthorized",
    # api-v2 app/Http/Middleware/ExplicitUserAccess.php:36  -- WITH a full stop
    #   return response('Unauthorized.', Response::HTTP_UNAUTHORIZED);
    # A PLAIN-TEXT body, so response_data is a `str`. The SDK renders it as
    # "API request failed with status 401: Unauthorized." and
    # _extract_primary_message strips the prefix back to this.
    "unauthorized.",
    # api-v2 app/Http/Middleware/Saml.php:23
    #   abort(401, 'Saml Is Not Enabled In this Organization');
    # An organization configuration fact. No token fixes it.
    "saml is not enabled in this organization",
})


def _normalized_401_message(error: TallyfyError) -> str:
    """The comparable form of a 401's primary message.

    ``_extract_primary_message`` already does the envelope unwrap, the SDK
    prefix strip and the plain-string body, so this only normalises case and
    whitespace. Kept as a named function so the classifier and the metric label
    cannot normalise differently.
    """
    return _extract_primary_message(error).strip().lower()


def is_known_401_message(error: TallyfyError) -> bool:
    """Whether this 401's body is one we have actually read the emitter for.

    Only ever used to label ``mcp_server_auth_challenge_total``. A False here
    with a challenge issued means api-v2 has a 401 shape nobody has classified,
    which is a thing to go and read rather than a thing to suppress.
    """
    message = _normalized_401_message(error)
    return message in _CREDENTIAL_401_MESSAGES or message in _NON_CREDENTIAL_401_MESSAGES


def is_credential_401(error: TallyfyError) -> bool:
    """Would re-authenticating plausibly fix this 401?

    🔴 THIS IS A DENYLIST AND IT MUST STAY ONE. Unknown means "challenge".

    The temptation is an allowlist -- challenge only on messages we recognise --
    and it is wrong in the one direction that matters. The day api-v2 adds a new
    credential-failure message, an allowlist silently stops challenging, and the
    failure is invisible: the connector just goes quiet. That is #652 verbatim,
    reintroduced by a change that looks like tightening.

    A denylist fails the other way: an unclassified 401 produces one extra
    re-authentication. The runaway cost of that is what the circuit breaker in
    ``middleware/downstream_auth_challenge`` bounds, which is why the two shipped
    together.

    Returns:
        False when the body names a known object-scoped refusal, or carries a
        field-``errors`` block (a validation rejection, never a credential
        problem). True otherwise.
    """
    response_data = getattr(error, "response_data", None)
    if isinstance(response_data, dict) and response_data.get("errors"):
        return False

    return _normalized_401_message(error) not in _NON_CREDENTIAL_401_MESSAGES


def _auth_error_hint(decision: Optional[str]) -> str:
    """The parenthetical that follows the API's own message on a 401 or 403.

    ``decision`` is None for a 403 (which never reaches the challenge path) and
    one of ``CHALLENGE_DECISIONS`` for a 401.

    A non-credential 401 gets NO re-authentication hint. The API's own message
    already names the real problem, and telling a user to re-authenticate over a
    correct object-scoped refusal is exactly the trade #592 made one status code
    up.
    """
    from middleware.downstream_auth_challenge import (
        CHALLENGE_SUPPRESSED_CIRCUIT_OPEN,
        CHALLENGE_SUPPRESSED_NOT_CREDENTIAL,
        circuit_open_notice,
    )

    if decision == CHALLENGE_SUPPRESSED_NOT_CREDENTIAL:
        return ""

    if decision == CHALLENGE_SUPPRESSED_CIRCUIT_OPEN:
        session_id = None
        try:
            from fastmcp.server.dependencies import get_http_request

            session_id = get_http_request().headers.get("mcp-session-id")
        except Exception:  # pragma: no cover - defensive
            pass
        return circuit_open_notice(session_id)

    return (
        "(Your session may be expired or misconfigured. "
        "Please re-authenticate the MCP connector and retry.)"
    )


def _structured_error_envelope(response_data: Any) -> Optional[dict]:
    """
    Return api-v2's structured ``{"error": {...}}`` payload, or None.

    Guarded rather than assumed: `error` is a common key and some responses
    carry it as a bare string. Only a dict is an envelope.
    """
    if not isinstance(response_data, dict):
        return None
    envelope = response_data.get("error")
    return envelope if isinstance(envelope, dict) else None


# Codes whose ``details`` carry something the caller can act on. Keep this
# narrow: a hint is only useful if it names the fix, and an unrecognised code
# must fall through to the plain API message rather than guessing at one.
_ACTIONABLE_ERROR_HINTS = {
    # Allocated-seats billing v2 (api-v2 #9206). The org is at its committed
    # seat cap, so the invite / role-change / enable was refused. `pool_type`
    # says WHICH pool, which is the whole difference between "buy light seats"
    # and "buy full seats".
    "SEAT_POOL_EXHAUSTED": (
        "The organization has no {pool_type} seats left in its committed pool. "
        "An organization admin can purchase more seats in Settings > Billing, "
        "or free one by disabling an existing {pool_type} member."
    ),
}


def _structured_error_hint(envelope: dict) -> str:
    """Build an actionable suffix for a recognised structured error code."""
    template = _ACTIONABLE_ERROR_HINTS.get(envelope.get("code"))
    if not template:
        return ""

    details = envelope.get("details")
    details = details if isinstance(details, dict) else {}
    # `pool_type` is documented as always present, but a hint that renders
    # "no None seats left" is worse than a slightly vaguer one.
    pool_type = details.get("pool_type") or "available"
    return template.format(pool_type=pool_type)


def _in_place_of_the_text(error: BaseException) -> Optional[str]:
    """What to say of a failure when the text of its error holds more than its kind, or None (#1996).

    Such a text goes to our own log only: Sentry gets it neither from here nor from the chat host.
    """
    if isinstance(error.__cause__, OSError):
        # No answer came (every error of requests is an OSError). For a file, and for every call of an
        # SDK older than 4.6.0, the text holds the whole address of the call, which can hold the words
        # of a search or the mail address of a guest. A route, such as organizations/{id}/runs, is no
        # address and stays. The chat host reads the rest to know a lost connection.
        return re.sub(r"(?:https?:/|(?<![\w}]))/\S+", "(address left out)", str(error))
    tripped = re.match(r"Failed to [^(:]+", str(error))
    if tripped and error.__context__:
        # The SDK tripped over an answer, and writes what it was called with.
        return f"{tripped.group().strip()} ({type(error.__context__).__name__})"
    answer = getattr(error, "response_data", None)
    if (
        isinstance(answer, str)
        and getattr(error, "status_code", None) not in EXPECTED_UPSTREAM_STATUSES
        and not is_unreadable_answer(error)
    ):
        # A fault of Tallyfy, or of Cloudflare before it. The text holds that answer, whole or cut short.
        what = "a web page or plain text in place of data" if answer.strip() else "an empty answer"
        return f"Tallyfy sent {what} ({responses.get(error.status_code, error.status_code)})"
    if isinstance(error, TallyfyIndeterminateError) and error.status_code and not is_unreadable_answer(error):
        # The SDK adds the route of the call, and advice that _unreadable_answer_hint gives already.
        return f"API request failed with status {error.status_code}"
    return None


def _extract_api_message(error: BaseException) -> str:
    """
    Extract a clean, user-facing message from a TallyfyError.

    The SDK formats messages as:
      "API request failed with status 400: <actual message>"
    This strips the technical prefix and returns just the API message.
    If response_data contains a 'message' key, prefer that, and append the
    per-field ``errors`` block when present so the caller can self-correct.

    api-v2's newer structured errors nest everything one level deeper, as
    ``{"error": {"code", "message", "details"}}`` — the seat-pool gate
    (SEAT_POOL_EXHAUSTED) is the first of these to reach a tool. A top-level
    ``message`` lookup misses it entirely and falls through to the SDK's
    generic "API request failed with status 409" string, so the human-readable
    reason AND the actionable ``details`` are both discarded. Unwrap the
    envelope generically rather than special-casing one code: every future
    structured error inherits the fix.

    Internal system details (SQL queries, stack traces, file paths) are
    stripped before returning — the full error is already in our own log.
    """
    response_data = getattr(error, "response_data", None)
    envelope = _structured_error_envelope(response_data)
    in_its_place = _in_place_of_the_text(error)

    # The per-field ``errors`` block is the only part that names the offending
    # field, so it must survive regardless of which source supplies the message.
    # Some api-v2 responses (custom ResourceExceptions) carry `errors` with no
    # `message` at all — dropping them there would defeat the whole point.
    field_errors = ""
    if isinstance(response_data, dict):
        field_errors = _format_field_errors(response_data.get("errors"))

    if envelope is not None and envelope.get("message"):
        message = _sanitize_api_error(envelope["message"])
        hint = _structured_error_hint(envelope)
        if hint:
            message = f"{message} {hint}"
    elif isinstance(response_data, dict) and ("message" in response_data or isinstance(response_data.get("detail"), str)):
        said = response_data.get("message", response_data.get("detail"))
        # The message can be null, and then only the words are made up here. is_credential_401 must still
        # fail on it: its callers take that failure to mean "not a login problem".
        message = _sanitize_api_error(said) if isinstance(said, str) else _GENERIC_ERROR
    elif in_its_place:
        message = in_its_place
    else:
        # Strip the SDK's "API request failed with status NNN: " prefix
        raw = str(error)
        match = re.match(r"API request failed with status \d+:\s*(.+)", raw)
        message = _sanitize_api_error(match.group(1) if match else raw)

    if field_errors:
        return f"{message} [{field_errors}]"
    return message


def _build_error_message(operation_name: str, error: TallyfyError) -> str:
    """
    Build a user-facing error message from a TallyfyError.

    Only exposes the API's own message — no HTTP status codes, internal
    error codes, or implementation details. Technical context is already
    captured in logs and Sentry.
    """
    api_msg = _extract_api_message(error)
    return f"Could not {operation_name}: {api_msg}"


def handle_tallyfy_errors(operation_name: str):
    """
    Decorator to standardize Tallyfy API error handling for MCP tools.

    Converts TallyfyError and other exceptions into FastMCP ToolError
    with user-friendly messaging while preserving detailed logging.

    Args:
        operation_name: Human-readable description of the operation

    Returns:
        Decorator function for tool methods

    Example:
        @mcp.tool(...)
        @handle_tallyfy_errors("get organization users")
        def get_organization_users(...):
            # Clean implementation - error handling is automatic
            with TallyfySDK(api_key=api_key) as sdk:
                return sdk.get_organization_users(org_id, with_groups)
    """
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            try:
                return func(*args, **kwargs)
            except TallyfyError as e:
                # See EXPECTED_UPSTREAM_STATUSES for what each member means and
                # why it is there. A status OUTSIDE that set, and a MISSING
                # status, are both logged at ERROR and reach Sentry, except a
                # 530 on staging (is_staging_tunnel_down).
                #
                # The one exception to "a missing status logs at ERROR" is a
                # pre-flight payload rejection, which never reached Tallyfy at
                # all and so cannot be evidence of anything wrong with it. It
                # is recognised by exception TYPE, not by the absent status,
                # because an exhausted transport has the same absent status and
                # must keep paging. See is_preflight_payload_error (#835).
                status = getattr(e, "status_code", None)
                preflight = is_preflight_payload_error(e)
                expected = is_no_fault(e)
                if preflight:
                    logger.warning(
                        f"{operation_name} rejected before sending "
                        f"({type(e).__name__}): {e}"
                    )
                elif is_ambiguous_match(e) or is_answered_not_found(e):
                    # api-v2 answered; the caller's name matched several
                    # things, or what it named is not there. Not an outage.
                    logger.warning(
                        f"{operation_name} answered ({type(e).__name__}): {e}"
                    )
                elif expected:
                    logger.warning(f"{operation_name} returned {status}: {e}")
                else:
                    # Set Sentry tags so LoggingIntegration event has context
                    sentry_sdk.set_tag("operation", operation_name)
                    sentry_sdk.set_tag("error_type", "tallyfy_api")
                    if status:
                        sentry_sdk.set_tag("http_status", str(status))
                    # What the API answered: its message and the names of its fields. The
                    # values, and the text of some errors, can be data of a customer, so
                    # they go to our own log only (#1996).
                    response_data = getattr(e, "response_data", None)
                    fields = sorted(response_data) if isinstance(response_data, dict) else type(response_data).__name__
                    error_text, message = str(e), _extract_api_message(e)
                    if _in_place_of_the_text(e) or isinstance(e, TallyfyIndeterminateError):
                        error_text = f"{type(e).__name__} with status {status}. {message}"
                    sentry_sdk.set_context("api_response", {
                        "status_code": status,
                        "message": message,
                        "fields": fields,
                    })
                    if response_data is not None:
                        logger.info(f"What Tallyfy answered to {operation_name}: {str(response_data)[:2000]}")
                    elif error_text != str(e):
                        logger.info(f"The whole error of {operation_name}: {str(e)[:2000]}")
                    # logger.error triggers Sentry via LoggingIntegration — no explicit capture needed
                    if is_unreadable_answer(e):
                        logger.error(
                            f"Tallyfy answered {operation_name} in a shape the SDK "
                            f"could not read ({type(e).__name__}): {error_text}"
                        )
                    else:
                        logger.error(f"Tallyfy API error in {operation_name}: {error_text}")

                # A 401, and the few 403s whose emitter says the token is the
                # problem, mean a new login can help, so a re-authentication hint
                # helps. A 403 is ALSO how api-v2 refuses a business rule ("Cannot
                # disable guest with incomplete tasks"), and appending the hint
                # there told users to re-authenticate over a correct, specific
                # rejection they could do nothing about (#592). Trust a specific
                # domain message; only add the hint for a message listed in
                # _LOGIN_PROBLEM_403_MESSAGES, never for a word inside one (#1566).
                if is_refused_login(e):
                    api_msg = _extract_api_message(e)

                    # A 401 means the credential this request carried is no
                    # longer accepted, which is an authentication failure of the
                    # HTTP request and not merely of this tool. FastMCP has no
                    # way to say that from here: every exception a tool raises,
                    # ToolError included, comes back to the client as HTTP 200
                    # with isError:true, and clients re-authenticate on a real
                    # 401 and on nothing else. So flag the request and let
                    # DownstreamAuthChallengeMiddleware answer with the 401
                    # challenge the MCP authorization spec requires (#652).
                    #
                    # 403 is deliberately excluded even when the message reads
                    # like auth: api-v2 answers 403 for business rules too, and
                    # re-authenticating cannot fix those (#592).
                    #
                    # The ToolError below is raised either way. If the flag
                    # cannot be delivered (no HTTP request, SSE streaming, a
                    # background task) the client still gets today's descriptive
                    # result rather than nothing.
                    #
                    # Not every 401 earns a challenge, and not every challenge is
                    # issued. is_credential_401 refuses the object-scoped ones (a
                    # guest thread, an explicit-access middleware, a SAML
                    # refusal), and the circuit breaker refuses one that has
                    # already been asked three times on this session with no
                    # successful upstream call in between. The DECISION decides
                    # the hint, because a re-authentication hint attached to a
                    # rejection re-authenticating cannot fix is #592 verbatim.
                    decision = None
                    if status == 401:
                        from middleware.downstream_auth_challenge import (
                            flag_downstream_auth_failure,
                        )
                        decision = flag_downstream_auth_failure(
                            api_msg,
                            credential_failure=is_credential_401(e),
                            known_message=is_known_401_message(e),
                        )

                    # A Fault although this server logged a WARNING: the chat
                    # host has to see that its login stopped working.
                    raise tag_error_class(
                        Fault(
                            f"Could not {operation_name}: {api_msg} "
                            f"{_auth_error_hint(decision)}"
                        ),
                        classify_tool_error(e, status),
                    )

                # Raise descriptive ToolError carrying the API's own message only.
                # Deliberately NO HTTP status code in the text: see
                # _build_error_message's docstring above, which is the contract.
                # Every branch above that logged a WARNING is a Refusal, so the
                # chat host logs one as well (#729).
                text = _build_error_message(operation_name, e) + _unreadable_answer_hint(e)
                raise tag_error_class(
                    Refusal(text) if expected else Fault(text, reported=True),
                    classify_tool_error(e, status),
                )
            except ToolError as e:
                # Re-raise ToolError directly (already properly formatted).
                #
                # This is a tool rejecting the call in its own code -- a missing
                # required argument, a precondition the API would not have
                # caught, a response shape the tool cannot use. 135 sites across
                # server/tools raise this way, and they are a genuinely
                # different kind of failure from an upstream status, so they get
                # their own label rather than falling into `unknown` with
                # everything else.
                #
                # Only stamp when the error carries no class already: a nested
                # decorator's classification is more specific than this one and
                # must survive.
                if read_error_class(e) is None:
                    tag_error_class(e, ERROR_CLASS_TOOL_REJECTED)
                raise
            except Exception as e:
                # Set Sentry tags so LoggingIntegration event has context
                sentry_sdk.set_tag("operation", operation_name)
                sentry_sdk.set_tag("error_type", "unexpected")
                # logger.error triggers Sentry via LoggingIntegration — no explicit capture needed
                logger.error(f"Unexpected error in {operation_name}: {e}", exc_info=True)

                # User-facing message without internal details (type, traceback, etc.)
                # Full context is already captured in the log/Sentry above
                raise tag_error_class(
                    Fault(
                        f"Could not {operation_name}: {_sanitize_api_error(str(e))}",
                        # Sentry drops the line above for an error of this name (ignore_errors in sentry_config.py).
                        reported=type(e).__name__ != "ValidationError",
                    ),
                    ERROR_CLASS_INTERNAL_ERROR,
                )
        return wrapper
    return decorator
