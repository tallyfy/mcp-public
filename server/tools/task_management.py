"""
Task Management Tools
Tools for managing tasks and task assignments
"""

import logging
from functools import partial
from typing import Any, Dict, List, Optional, Union

from fastmcp.tools import ToolResult

# Every task answer in this module is a `tallyfy.models.Task` from a public SDK
# method, serialized by `_task_content` (tallyfy/mcp#1545). SDK 4.0 types every
# key TaskTransformer sends, so nothing is read raw any more.
from mcp.types import ToolAnnotations
from tallyfy import TaskOwners
from tallyfy.models import Guest
from tallyfy.validation import validate_id

from metrics import track_tool_execution
from tools.form_fields import (
    ALLOWED_FIELD_TYPES,
    FIELD_TYPE_ALIASES,
    _normalize_column_dicts,
    _normalize_option_dicts,
)
from utils.auth_context import TALLYFY_API_BASE_URL, get_authenticated_credentials
from utils.date_utils import (
    API_DATETIME_FORMAT,
    DeadlineFormatError,
    local_deadline_to_utc,
    member_timezone,
    now_local_string,
    organization_timezone,
    parse_api_deadline,
    utc_to_local_string,
)
from utils.fastmcp_errors import (
    CREATED_BUT_UNREAD_ERROR_TYPES,
    Fault,
    Refusal,
    handle_tallyfy_errors,
    name_lookup_miss_class,
    report_failed_part,
    tag_error_class,
)
from utils.fastmcp_types import (
    AssigneeNames,
    LocalDeadline,
    OptionalBool,
    OptionalGuestId,
    OptionalInt,
    OptionalLocalDeadline,
    OptionalProcessId,
    OptionalString,
    OptionalUserId,
    PageCursor,
    PageNumber,
    PageOffset,
    ProcessId,
    ProcessIdOrName,
    TaskId,
    TaskTitle,
    TopSecretFlag,
)
from utils.field_value_encoding import coerce_field_values_safely
from utils.guest_assignment import normalize_guest_emails
from utils.pagination import fetch_single_page
from utils.query_engine import engine_or_classic, member_id
from utils.query_lists import (
    GUEST_TASK_COLUMNS,
    MY_TASK_COLUMNS,
    USER_TASK_COLUMNS,
    ambiguous_name,
    cursor_refused,
    find_groups,
    find_members,
    guest_task_row,
    guest_task_sort,
    is_member,
    member_tasks,
    one_member,
    query_listing,
    task_status_filter,
    tasks_of_guest,
)
from utils.sdk_client import TallyfySDK
from utils.sdk_reads import read_together, required_list
from utils.sdk_serializer import (
    compact_dict_list_field,
    serialize_dataclass,
    serialize_task,
)

_OWNER_BUCKETS = ("users", "guests", "groups")

# Mirrors tallyfy.task_management.creation.TaskCreation.TASK_TYPES. Checked here
# too so the refusal is this tool's ToolError, before any name is resolved,
# rather than the SDK's ValueError after.
_TASK_TYPES = frozenset({"task", "approval", "expiring", "email", "expiring_email"})

_CHOICE_FIELD_TYPES = ("dropdown", "radio", "multiselect")

# The `status` filter on every task LISTING route (me/tasks, users/{id}/tasks,
# runs/{id}/tasks, guests/{code}/tasks) reaches api-v2's Task::scopeStatus through
# TallyfyQueryBuilder::filter. That scope splits the value on commas, ORs the
# parts, and runs `scope{Studly(part)}` for each one. A part with no matching
# scope adds NO condition, so an unknown value returns every task with a 200 and
# nothing said (#1287, api-v2#10361). Pass-through is therefore unsafe here
# (root CLAUDE.md rule 29): only values proven to filter are sent.
#
# Each entry below was read off Task.php on api-v2 master AND production and
# then driven against a live process on 2026-09-28, except `stalled` (below).
# Deliberately absent:
#   delayed   - scopeDelayed is an ORDER BY, not a filter.
#   due-date-passed - the rows of `overdue` and `stalled` together, which are both
#     below. True on production too (read 2026-12-30).
_TASK_STATUS_FILTERS = {
    "all": "every task",
    "active": "every task not completed (includes auto-skipped)",
    "active-visible": "not-started or in-progress only",
    "not-started": "not started",
    "in-progress": "in progress",
    "complete": "completed",
    "overdue": "past its deadline and not completed, unless its process has gone quiet",
    # scopeStalled arrived with api-v2 dbf1e155c (#10450) and moves tasks in a
    # process that has gone quiet out of `overdue`. Accepted by owner decision
    # 2026-09-28 ahead of that commit reaching api-v2 production: staging
    # filters on it (measured: 9 tasks, exactly the 9 missing from `overdue`),
    # while production ignores it and answers every task until it promotes.
    # Read 2026-12-30: that commit is on production now.
    "stalled": "past its deadline in a process that has gone quiet",
    "due-soon": "due within 24 hours",
    "on-time": "not completed and not yet due",
    "has-problem": "carrying an unresolved problem",
    "has-improvement": "carrying an improvement comment",
}

# Spellings a caller reasonably sends, mapped onto the code api-v2 filters on.
# `completed` is THE task status value a read returns, and the one value that
# silently filtered nothing (#1287).
_TASK_STATUS_ALIASES = {
    "completed": "complete",
    "incomplete": "active",
    "in-complete": "active",
    "notstarted": "not-started",
    "inprogress": "in-progress",
    "activevisible": "active-visible",
    "duesoon": "due-soon",
    "ontime": "on-time",
    "hasproblem": "has-problem",
    "hasimprovement": "has-improvement",
}

# scopeAutoSkipped is `where('status', '!=', 'auto-skipped')`, so this filter
# returns every task EXCEPT the auto-skipped ones. Measured live 2026-09-28: a
# process with 19 auto-skipped tasks answered 7 tasks, none of them auto-skipped.
_TASK_STATUS_INVERTED = frozenset({"auto-skipped", "autoskipped"})


def _normalize_task_status_filter(status: Optional[str]) -> Optional[str]:
    """Map a caller's task-status filter onto a value api-v2 actually filters on.

    Returns None when no filter was given, so the caller's default applies.
    Raises ToolError for a value api-v2 would silently ignore or invert,
    because either would return the wrong tasks with a 200 (#1287).
    """
    if status is None or not status.strip():
        return None

    codes: List[str] = []
    for raw in status.split(","):
        part = "-".join(raw.strip().lower().replace("_", " ").split())
        if not part:
            continue
        if part in _TASK_STATUS_INVERTED:
            raise Refusal(
                "status='auto-skipped' cannot be used as a filter: Tallyfy's API "
                "currently returns every task EXCEPT the auto-skipped ones for it. "
                "Use status='all' and read each task's `status` field instead."
            )
        code = _TASK_STATUS_ALIASES.get(part, part)
        if code not in _TASK_STATUS_FILTERS:
            valid = ", ".join(sorted(_TASK_STATUS_FILTERS))
            raise Refusal(
                f"status={raw.strip()!r} is not a task filter Tallyfy's API "
                f"understands, and it would silently return every task. "
                f"Use one of: {valid} (comma-separate to combine)."
            )
        if code not in codes:
            codes.append(code)

    if not codes:
        return None
    if "all" in codes and len(codes) > 1:
        raise Refusal(
            "status='all' cannot be combined with another value: the API drops "
            "'all' and filters on the rest. Send 'all' alone, or only the others."
        )
    return ",".join(codes)


def _refuse_status_on_update(status: Optional[str], complete_tool: str, reopen_tool: str) -> None:
    """Refuse a `status` change on a generic task update.

    api-v2's TaskBuilder::editBasicTaskFields drops `status` from the payload
    and answers 200, and a maintainer confirmed on api-v2#10362 that this is
    intentional: status changes only through the completion endpoints, which
    also advance dependent steps and fire webhooks. So the only honest thing
    this tool can do with a status is refuse it and name the tool that works.
    """
    if status is None or not status.strip():
        return
    raise Refusal(
        f"status cannot be changed by updating a task: Tallyfy ignores it here "
        f"and would report success. To complete the task call {complete_tool}; "
        f"to reopen it call {reopen_tool}. Nothing was updated."
    )


def _validate_task_form_fields(form_fields: Any) -> None:
    """Validate caller-supplied one-off-task `form_fields` before they are POSTed.

    api-v2 `CreateOneOffTaskRequest` enforces `label`, `field_type` and `required`
    on every entry, so checking them here only turns a remote 422 into a local
    message that names the offending index.

    `options` is the one that MUST be checked here, because api-v2 does NOT
    enforce it on this endpoint. The rule reads
    `'form_fields.*.options' => 'required_if:field_type,radio,dropdown,multiselect'`,
    and `required_if` resolves `field_type` at the ROOT of the payload, where no
    such key exists on a task create. The condition therefore never matches and
    the rule never fires. Verified live against production on 2026-08-06: a
    `dropdown` field carrying no options was accepted and the task created, which
    leaves an unanswerable choice field on a real task. The sibling single-field
    endpoint (`CaptureRequestValidator`) does enforce it, because there
    `field_type` genuinely is at the root, which is exactly the asymmetry repo
    rule 16 warns about.

    Only caller-supplied data is validated. Nothing here is read back, merged or
    auto-filled, so this cannot fail on data the caller did not touch (rule 16's
    `_caller_set_X` principle).
    """
    if form_fields is None:
        return
    if not isinstance(form_fields, list):
        raise Refusal("form_fields must be a list of field definition objects.")

    for index, field in enumerate(form_fields):
        if not isinstance(field, dict):
            raise Refusal(
                f"form_fields[{index}] must be an object, got {type(field).__name__}."
            )
        if not field.get("label"):
            raise Refusal(f"form_fields[{index}] must include a non-empty 'label'.")

        field_type = field.get("field_type")
        if not field_type:
            raise Refusal(
                f"form_fields[{index}] must include 'field_type' "
                "(text, textarea, dropdown, radio, multiselect, date, file, table, ...)."
            )

        # Resolve the friendly aliases the template paths already accept, then
        # whitelist. Both come from `tools.form_fields` so this cannot drift from
        # its siblings. api-v2 accepts `email` here, but the client cannot render
        # it, so a field created that way is invisible and broken for the customer
        # (#439). Without this check `email` was creatable on a one-off task while
        # every template path blocked it, which is exactly the rule 16 asymmetry.
        if field_type in FIELD_TYPE_ALIASES:
            field_type = FIELD_TYPE_ALIASES[field_type]
            field["field_type"] = field_type
        if field_type not in ALLOWED_FIELD_TYPES:
            raise Refusal(
                f"form_fields[{index}] has invalid field_type '{field_type}'. "
                f"Allowed values: {', '.join(sorted(ALLOWED_FIELD_TYPES))}"
            )

        if field_type == "table" and not field.get("columns"):
            raise Refusal(
                f"form_fields[{index}] has field_type 'table', which requires a "
                "'columns' list. Without columns the table has nothing to fill in."
            )

        # Presence, not truthiness: `required=False` is a legitimate value and
        # must not be mistaken for a missing key. api-v2 rejects the key's
        # absence, and the SDK's form-field paths silently defaulted it to True
        # before #614, so never guess it.
        if "required" not in field:
            raise Refusal(
                f"form_fields[{index}] must include 'required' (bool): whether the "
                "field is mandatory. Pass required=False for an optional field; "
                "there is no default."
            )

        if field_type in _CHOICE_FIELD_TYPES:
            options = field.get("options") or []
            if not options:
                raise Refusal(
                    f"form_fields[{index}] has field_type '{field_type}', which "
                    "requires a non-empty 'options' list. api-v2 does not enforce "
                    "this on task form fields, so without options the field is "
                    "created but can never be answered."
                )
            for option in options:
                if isinstance(option, dict) and "text" not in option and "label" not in option:
                    raise Refusal(
                        f"Each option for form_fields[{index}] (field_type "
                        f"'{field_type}') must have a 'text' (or 'label') field."
                    )
            if field_type == "radio" and len(options) < 2:
                raise Refusal(
                    f"form_fields[{index}] has field_type 'radio', which requires "
                    "at least 2 options."
                )

        # Same shared normalizers the template/step form-field paths use, so the
        # `label` alias and missing option ids cannot behave differently here.
        _normalize_option_dicts(field.get("options"))
        _normalize_column_dicts(field.get("columns"))


def _task_content(task: Any) -> Dict[str, Any]:
    """Serialize a task the SDK returned, as every tool in this module answers it.

    The one place a task becomes a payload, so the read paths and the write
    paths cannot drift apart about what a task looks like (#784). SDK 4.0's
    ``Task`` types every key TaskTransformer and CompletedTaskTransformer send
    (TaskTransformer.php:37-141, CompletedTaskTransformer.php:13-40), and the
    ``form_fields`` include lands on ``Task.form_fields`` as a list, already
    out of its Fractal ``data`` envelope (tallyfy/sdk#181). Each entry carries
    ``field_value``, which is where the submitted answer lives, NOT ``value``.

    The guest links keep their wire key ``owners.taskUrls``
    (TaskTransformer.php:117-123), where the SDK names the field
    ``task_urls``: ``serialize_dataclass`` writes every SDK field under the key
    api-v2 sends (``utils.sdk_serializer.SDK_WIRE_NAMES``), for every tool.

    The SDK never hands back ``None``: from SDK 4.0 a 2xx answer it cannot read
    raises ``TallyfyUnexpectedResponseError`` (a read or an update: re-read,
    do not retry) or ``TallyfyCreatedButUnreadError`` (a create: do not repeat
    it), and ``handle_tallyfy_errors`` says which to the caller.
    """
    return serialize_task(task)


def _read_task(sdk, org_id: str, run_id: Optional[str], task_id: str,
               with_: Optional[str] = None) -> Any:
    """Read one task through the SDK: the run-scoped route when ``run_id`` is
    given, the one-off route otherwise. A one-off task linked to no process
    answers 404 on the run-scoped route, so the caller picks by what it has."""
    if run_id:
        return sdk.tasks.get_task(org_id, run_id, task_id, with_=with_)
    return sdk.tasks.get_standalone_task(org_id, task_id, with_=with_)


def _get_task_with_form_fields(sdk, org_id: str, run_id: Optional[str],
                               task_id: str) -> Dict[str, Any]:
    """Read a task with its form fields and submitted answers, and KEEP them.

    ``form_fields`` is a Fractal ``$availableIncludes`` on TaskTransformer
    (TaskTransformer.php:14-30), so a plain read returns NO fields and no
    answers. ``with_="form_fields"`` asks for it, and SDK 4.0 keeps it on
    ``Task.form_fields`` (tallyfy/sdk#181). Before that the model had no field
    for it, so this read went raw (measured 2026-08-06: the raw response
    carried the include, the parsed Task did not).

    That is the failure class this repo keeps meeting: the request parameter
    lands, the value never arrives, and nothing errors. Asserting that
    ``with_`` was passed does NOT prove the fields come back, so the tests for
    this assert on the returned payload.
    """
    return _task_content(_read_task(sdk, org_id, run_id, task_id, with_="form_fields"))


def _resolve_forwarded_is_approved(
    task_type: Optional[str], is_approved: Optional[bool]
) -> Optional[bool]:
    """Decide whether `is_approved` should actually be sent to api-v2.

    Shared by `complete_task` and `complete_standalone_task` so the two can't
    drift on this rule (repo CLAUDE.md rule 16). is_approved is only part of an
    APPROVAL task's completion contract. api-v2's Task::complete() ALSO writes
    it for expiring tasks: `is_approved = ($is_approved !== false)`, so
    is_approved=False silently flips an expiring task from ACKNOWLEDGED to
    EXPIRED (a 2xx with data loss) if forwarded. The gate api-v2 uses is the
    task's own task_type, so resolve it and forward is_approved only for a
    genuine approval task.

    Raises:
        ToolError: is_approved=False was requested on an expiring task.
    """
    if is_approved is None:
        return None
    if is_approved is False and task_type is None:
        # SDK 4.0 leaves a task_type api-v2 did not send as None (SDK 3.x said
        # 'task'). Unknown could be expiring, where False is the silent
        # ACKNOWLEDGED-to-EXPIRED flip below, so it is refused, not forwarded
        # (#1545). True is safe either way: api-v2 reads it as acknowledged.
        raise Fault(
            "is_approved=False was not sent: the task came back without its "
            "task_type, so this tool cannot tell an approval task (where False "
            "rejects it) from an expiring one (where False would mark it EXPIRED). "
            "Nothing was changed. Read the task with get_task and try again."
        )
    if is_approved is False and task_type in ("expiring", "expiring_email"):
        raise Refusal(
            "is_approved=False cannot be used on an expiring task: "
            "completing an expiring task records it as ACKNOWLEDGED, and "
            "api-v2 would instead mark it EXPIRED (silent data loss). There "
            "is no way to mark a task expired through this tool. Call "
            "complete_task (or complete_standalone_task) without is_approved "
            "to acknowledge it."
        )
    if task_type is not None and task_type != "approval":
        # task / email (or expiring completed with is_approved=True):
        # is_approved is not part of the completion contract, so drop it
        # rather than send a value the API ignores or misinterprets.
        return None
    return is_approved


# Fields a caller can WRITE through the update tools that the read-back exists
# to recover, either because the SDK model cannot hold them at all, or because
# it holds them in a shape this server does not want to expose.
#
# ⚠️ UPDATED 2026-09-09 after bumping tallyfy 1.3.12 -> 3.0.1. `Task` now
# DECLARES `summary` and `top_secret` (tallyfy/sdk#33), so `update_task` /
# `update_standalone_task`'s own response can echo them directly -- the
# original reason this tuple existed is gone for those two names.
#
# ⚠️ UPDATED 2026-11-04 after bumping tallyfy 3.0.4 -> 3.2.0. The read-back's
# last reason was `original_summary`: until 3.2.0 it was not a declared `Task`
# field, so `@lossless()` put it in `task.extra` and the update response could
# not show it flat, where `get_task` does (rule 16). SDK 3.2.0 declares
# `Task.original_summary` (tallyfy/sdk#181), so the update response now echoes
# all three names itself and this mechanism is dead weight for them.
#
# It is KEPT after the switch to public SDK methods (tallyfy/mcp#1545), on
# purpose, because the update answer does not carry everything the read-back
# adds. Both PUT routes answer through TaskTransformer on a route that binds the
# task (Checklists/TasksController::update, OneOffTasksController::update), so
# isSingleTaskDetailRequest() is true and `summary`, `original_summary`,
# `top_secret` and `shown_at` are all in the PUT answer
# (TaskTransformer.php:91-110, DetectsSingleTaskDetailRequest.php:14-17). The
# `form_fields` include is not: the PUT carries no `?with=`, so Fractal includes
# nothing, and a summary or top_secret write would stop returning the task's
# form fields. Keeping the output identical means keeping one extra GET on
# those two writes.
_FIELDS_THE_SDK_TASK_MODEL_CANNOT_ECHO = ("summary", "top_secret")


def _write_needs_read_back(**written: Any) -> bool:
    """True when the caller wrote a field the update response cannot show them.

    One implementation for `update_task` and `update_standalone_task`, because
    the previous two copies both gated on `summary` alone and both therefore
    left `top_secret` unverifiable (#585). Two copies of a rule is how the two
    tools disagreed about which writes are confirmable; rule 16.

    Keyword-only so the call site names each field it is asking about, which is
    what makes a missed field visible in review rather than positional.
    """
    return any(written.get(name) is not None
               for name in _FIELDS_THE_SDK_TASK_MODEL_CANNOT_ECHO)


def _task_after_write(sdk, org_id: str, run_id: Optional[str],
                      task_id: str) -> Dict[str, Any]:
    """Re-read a task after a write that already succeeded, never fatally.

    This adds ONE thing to `_get_task_with_form_fields` and delegates everything
    else to it: the guard below. It is not a second reader.

    Why it is still here. The update answer already carries `summary`,
    `original_summary` and `top_secret` (SDK 4.0 types all three, and the PUT
    is a single-task detail request). What it does not carry is the
    `form_fields` include, and this read-back adds it; see the comment above
    `_FIELDS_THE_SDK_TASK_MODEL_CANNOT_ECHO`.

    `?with=summary` is NOT needed and is deliberately not sent. Verified live
    2026-08-06 against production, masquerading into a real org: a plain
    `GET .../runs/{run}/tasks/{task}` already returns `summary`, as does the
    same endpoint with `?with=form_fields`, as does `.../tasks/{task}` for a
    one-off task. Both negative controls fired - a wrong bearer token gave 401
    where the real one gave 200, and a bogus 32-hex task id gave 404. So the
    include the READ path already sends is sufficient, and reusing that one call
    keeps the update response shaped exactly like `get_task`'s.

    **The guard is the reason this wrapper exists.** On the read tools a failed
    GET IS the failure and must propagate. Here the PUT has already returned
    2xx, so raising would report a landed change as a failure and invite a retry
    of a write that already happened. A failed re-read therefore degrades to the
    update answer alone, without `form_fields`.
    """
    try:
        return _get_task_with_form_fields(sdk, org_id, run_id, task_id)
    except Exception as exc:  # noqa: BLE001 - degraded read, never fatal
        logger.warning("Post-write read-back failed for task %s: %s", task_id, exc)
        report_failed_part("read a task back after its change", exc)
        return {}


def _fanout_result(tasks: List[Any], parsed_deadline: str, effective_timezone: Optional[str],
                   utc_fallback: bool) -> Dict[str, Any]:
    """The answer to a fan-out create: every task in the new process, counted.

    All its tasks have one deadline, so the answer says once what was stored,
    in the same words as for a single task.

    The API returns only ONE task from a `separate_task_for_each_assignee`
    create (`OneOffTasksController::create` hands a whole collection to
    `respondWithItem`), so the caller cannot see, count or verify the fan-out
    from the response alone. Verified live 2026-08-06: a three-assignee create
    returned a single task while the run held three. SDK 4.0's
    `create_task_for_each_assignee` reads the new process back with its tasks,
    in one call since SDK 4.6.0, and returns all of them, or raises
    `TallyfyCreatedButUnreadError` when they cannot all be read
    (tallyfy/sdk#170). Our own read once took the default page of 10 and
    reported `task_count: 10` for a 12-assignee fan-out.

    The answer carries no "data" key, so `compact_result`
    falls through to its "cannot auto-compact" arm and returns the payload
    whole. A big fan-out would then blow the 25 KB cap and the CLI would hide
    the entire result behind <persisted-output>. Trim the list instead, and
    keep `task_count` at the TRUE total: the count is the answer to "did
    everyone get one?", so it must never shrink with the display list.
    """
    serialized_tasks = [_task_content(task) for task in tasks]
    result = {
        "run_id": tasks[0].run_id,
        "task_count": len(serialized_tasks),
        "deadline": serialized_tasks[0].get("deadline"),
    }
    _format_local_deadline(result, parsed_deadline, effective_timezone, utc_fallback)
    result["tasks"] = serialized_tasks
    return compact_dict_list_field(result, "tasks", item_label="tasks")


def _fanout_unread_note(run_id: Optional[str]) -> str:
    """What a fan-out answer says when its tasks were created and could not
    be read back: the one task shown is not the whole fan-out, and the create
    must not be repeated."""
    where = f"process {run_id}" if run_id else "a new process"
    return (
        f"One task per assignee was created in {where}, but they could not be "
        f"read back, so only this one is shown. Do not create them again; read "
        f"them with get_tasks_for_process."
    )


def _task_fields(sdk, org_id: str, run_id: Optional[str], task_id: str) -> list:
    """
    Read a task's form-field DEFINITIONS, which is the only way to coerce
    `taskdata` values into their per-type shapes.

    The definitions are an OPTIONAL Fractal include, so they have to be asked
    for by name. Verified against the live API on both task surfaces
    (2026-07-24):

        GET .../runs/{run}/tasks/{task}?with=form_fields  ->  data.form_fields.data[]
        GET .../tasks/{task}?with=form_fields             ->  data.form_fields.data[]

    SDK 4.0 parses the include onto `Task.form_fields` as `TaskFormField`s, each
    carrying the `id`, `field_type`, `label` and `options` that
    `coerce_field_values` matches on. A plain read returns NEITHER
    `form_fields` NOR `step` (`TaskTransformer.php:14-30` lists both under
    `$availableIncludes`), so reading them off an already-fetched task object
    silently yields nothing - that was the bug this replaced.

    `?with=step` also works for run tasks, but not for one-off tasks, which have
    no step and yet can carry their own choice fields. `form_fields` is the one
    parameter that covers both.

    `form_fields` is None when the answer did not carry the include. That is a
    failed read, not a task without fields, so it raises; the caller
    (`coerce_field_values_safely`) then sends the values uncoerced.
    """
    task = _read_task(sdk, org_id, run_id, task_id, with_="form_fields")
    return required_list(
        getattr(task, "form_fields", None), f"the form fields of task {task_id}"
    )


def _coerce_taskdata(sdk, org_id: str, run_id: Optional[str], task_id: str,
                     taskdata: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """
    Shape `taskdata` values to their field types before sending.

    Same failure class as the kickoff `prerun` incident, one surface along:
    the keys are right but dropdown/radio/multiselect each want a different
    value shape, so the API answers with a generic "Invalid dropdown choice
    selected." Resolving against the field's own options turns an option id or
    its text into whatever that type requires.

    A read failure here must not block the write - the API stays the authority,
    and un-coerced values behave exactly as they did before this existed. That
    guard lives in `coerce_field_values_safely`, shared with the launch path so
    the two cannot drift (CLAUDE.md rule 16).
    """
    return coerce_field_values_safely(
        taskdata, lambda: _task_fields(sdk, org_id, run_id, task_id)
    )


def _completed_owner_buckets(sdk, org_id: str, run_id: Optional[str], task_id: str,
                             owners: Dict[str, Any]) -> Dict[str, Any]:
    """Fill in any owner bucket the caller left out, so the API keeps it.

    Both task update paths reach the same gate:
    TaskFactory::buildFromRequest and TaskFactory::editBasicTask
    (app/Domain/Task/TaskFactory.php:108-110, the one-off route via
    OneOffTaskService::edit:87) test ``is_array(Arr::get($data, 'owners'))``,
    so omitting `owners` WHOLESALE is safe and stays safe. The danger is the
    PARTIAL shape: once `owners` is present, BaseAssignees::newFromArray
    (app/Domain/Owners/BaseAssignees.php:24) reads each bucket as
    ``$data['users'] ?? []``, so any bucket the caller left out becomes an
    EMPTY SET rather than "leave alone". Task::saveAssignees
    (app/Models/Task.php:2054, :2058, :2060-2063) then detaches every user,
    guest and group in the missing buckets.

    This tool's own documented example, owners={"users":[123],"guests":[]},
    omits `groups` and so silently detached every group from the task.

    The fix is to COMPLETE a partially-supplied `owners`, not to always send
    one. Buckets the caller did supply pass through verbatim, including a
    deliberate empty list (that is a real "unassign everyone here" request).
    Only the absent buckets are read back and re-sent.

    TaskTransformer.php:49-52 emits all three buckets unconditionally, so a
    bucket the READ did not carry (SDK 4.0: ``TaskOwners.<bucket>`` is
    ``None``, or ``Task.owners`` is ``None``) means the read failed, and
    sending [] on a failed read is exactly the wipe this guard exists to
    prevent. Abort instead of guessing.
    """
    missing = [b for b in _OWNER_BUCKETS if b not in owners]
    if not missing:
        return owners

    task = _read_task(sdk, org_id, run_id, task_id)
    current_owners = getattr(task, "owners", None) if task is not None else None
    if current_owners is None:
        raise Fault(
            f"Task {task_id} did not return its current owners, so updating "
            f"only part of 'owners' would detach every assignee in the "
            f"buckets you left out ({', '.join(missing)}). Nothing was sent."
        )

    completed = dict(owners)
    for bucket in missing:
        value = getattr(current_owners, bucket, None)
        if not isinstance(value, list):
            raise Fault(
                f"Task {task_id} did not return its current '{bucket}', so "
                f"updating 'owners' without it would detach everything in "
                f"that bucket. Nothing was sent."
            )
        completed[bucket] = list(value)
    return completed


def _current_owner_buckets(task: Any, task_id: str) -> Dict[str, Any]:
    """The task's current owners as read, every bucket a list, or a refusal.

    TaskTransformer emits all three buckets unconditionally, so a bucket the
    read did not carry (SDK 4.0: ``None``) means the read failed. Re-sending
    it as ``[]``, or leaving it out, detaches everyone in it.
    """
    current_owners = getattr(task, "owners", None) if task is not None else None
    buckets: Dict[str, Any] = {}
    for bucket in _OWNER_BUCKETS:
        value = getattr(current_owners, bucket, None) if current_owners is not None else None
        if not isinstance(value, list):
            raise Fault(
                f"Task {task_id} did not return its current '{bucket}', so this "
                f"change would detach everything in that bucket. Nothing was sent. "
                f"Pass 'owners' with all three of users, guests and groups to set "
                f"them outright."
            )
        buckets[bucket] = list(value)
    return buckets


# ---------------------------------------------------------------------------
# taskdata value shapes
# ---------------------------------------------------------------------------
#
# `taskdata` is a flat dict keyed by the form field's `id` (the API returns the
# capture's timeline_id under that name — CaptureTransformer.php:12), whose
# value is passed STRAIGHT into validation with no unwrapping:
# TaskRequestValidator::validateFormFieldsValues (app/Http/Requests/Tasks/
# TaskRequestValidator.php:31-38) iterates `$taskdata as $captureTimelineId =>
# $values` and hands `$values` to validateFormField.
#
# There is NO {"value": ...} envelope, but the failure mode is NOT uniform —
# verified by live round-trip, not by reading the validator:
#   - text, textarea, date, dropdown, radio, multiselect, assignees_form
#     REJECT a wrapper with a 422 (a dict is not a scalar; a dropdown needs id+text).
#   - `email` ACCEPTS it with a 200 and stores {"value": "..."} VERBATIM. This is
#     silent corruption and is exactly the failure class of the prerun incident.
#   - `file` rejects it too since the new arm landed: a wrapper dict is not a
#     LIST, so it fails `array_is_list` rather than reaching the storage layer
#     that used to 500 on it (Task.php:1654 foreachs the value).
#
# The per-type shapes below are the switch arms of
# app/Http/Requests/Captures/FormValuesValidator.php:20-119. Note that:
#   - text/textarea/date are THREE different rules, not one: text is is_scalar
#     (ints/bools stored as-is), textarea is strictly is_string (12345 -> 422),
#     date must be a parseable string (an epoch int -> 422).
#   - dropdown and radio are deliberately asymmetric: dropdown validates {id,text}
#     as a pair, radio only checks the scalar is one of the option texts.
#   - `email` has no case in the switch, but "unvalidated" does NOT mean
#     "accepts anything" — see the wrapper behaviour above.
#   - `file` GAINED a validator arm (FormValuesValidator.php:124-158, merged
#     2026-07-23) that rejects a non-list with a clean 422 instead of letting
#     the storage layer 500. It requires a LIST whose every entry is an object
#     carrying at least one of `id`, `full_url`, `url`. The rendering key is
#     `filename` (VariableReplacement.php:246 reads `$file->filename`), NOT
#     `name`. Note the arm is on master; state the SHAPE rather than the exact
#     status code, since the two environments can be a deploy apart.
#   - multiselect entries need "selected": true for RENDERING, not validation:
#     VariableReplacement.php:270 skips any entry without it, so the field renders
#     EMPTY wherever it is used as a variable. (`must_all_checked` is NOT the
#     reason — it only fires from MarkTaskCompleteRequest.php:52, never on this path.)
_TASKDATA_SHAPE_HELP = """FORM FIELD VALUES ('taskdata'): dict keyed by the form field's id. Send the value ITSELF:
a {"value":...} wrapper is REJECTED by most types and stored VERBATIM by email
(silent corruption). Never send one.
  text     -> scalar e.g. "Acme Corp"  ·  textarea -> string only (12345 -> 422)
  date     -> "2026-03-01 09:00:00" (epoch int -> 422)  ·  email -> "a@b.com"
  file     -> LIST of objects, never a scalar; the key is "filename", not "name":
              [{"url":"uploads/x.pdf","filename":"x.pdf","source":"url"}]
  dropdown -> {"id":N,"text":"..."} · radio -> bare text · multiselect -> a LIST
              of [{"id":N,"text":"...","selected":true}] ("selected" omitted still
              validates, then renders EMPTY in every variable). You may instead pass
              just the option id or its exact text and this tool resolves it.
  table    -> a list with EXACTLY one entry per configured column
  assignees_form -> {"users":[20059],"guests":["a@b.com"],"groups":["<group_id>"]}"""


def _search_process_by_name(sdk, org_id: str, process_name: str) -> str:
    """
    Resolve a process name to its run_id using the SDK search endpoint.

    Delegates to sdk.searches.search_processes_by_name which calls the Tallyfy
    search API with on="process". Tries an exact case-insensitive match first;
    falls back to a single fuzzy result.

    Args:
        sdk: Active TallyfySDK instance
        org_id: Organization ID
        process_name: Process name or partial name to search for

    Returns:
        run_id of the matching process

    Raises:
        ToolError: If no match found or result is ambiguous. Any other
            TallyfyError (an outage, a 401, an unreadable search answer) is
            re-raised for handle_tallyfy_errors, as in
            template_management._resolve_template_name.
    """
    from tallyfy import TallyfyError
    try:
        result = sdk.search_processes_by_name(org_id, process_name)
        logger.debug("search_processes_by_name(%r) -> %r", process_name, result)
        return result
    except TallyfyError as e:
        error_class = name_lookup_miss_class(e)
        if error_class is None:
            raise
        raise tag_error_class(
            Refusal(
                f"{e} Use get_organization_runs to browse processes or provide the run_id directly."
            ),
            error_class,
        ) from e

logger = logging.getLogger(__name__)

def _members_named(name: str, members: List[Any]) -> List[Any]:
    """The members a name could mean: those with exactly that name, and those whose
    name begins with it as a whole word ("Alex" is Alex Smith, not Alexa Ray).
    An exact name of more than one word means only those with exactly that name."""
    wanted = name.strip().lower()
    exact = [m for m in members if m.name and m.name.lower() == wanted]
    if exact and " " in wanted:
        return exact
    return exact + [m for m in members if m.name and m.name.lower().startswith(f"{wanted} ")]


def _first_names(api_key: str, org_id: str) -> Dict[int, str]:
    """Each member's first name in lower case, by member id.

    "Mary Ann" can be the first name of Mary Ann Lee, and then "Mary" is not.
    """
    with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
        # Not query_users yet: its rows have a first name only since SDK 4.6.0 (#1929).
        users = sdk.users.get_organization_users_list(org_id).data
    return {u.id: (u.first_name or "").lower() for u in users}


def resolve_user_ids(
    api_key: str, org_id: str, user_names: List[str], user_emails: List[str], *, pass_over_disabled: bool = True
) -> List[int]:
    """Resolve user names and emails to user IDs.

    Only the members asked for are read, however many the organization has
    (``find_members``, tallyfy/mcp#1929). A name that is only the beginning of one
    member's name needs the short member list too, which is read once a call
    (``_first_names``).

    Lets TallyfyError and other exceptions propagate so @handle_tallyfy_errors
    on the calling tool can categorize them correctly (issue #228).

    Raises ToolError when a name matches several members (closes #153 ambiguity
    gap, previously silently picked one), unless only one of them is not disabled
    and ``pass_over_disabled`` (``one_member``, #1967). A full name of more than one
    word takes precedence over a first name, so ``user_name="Alex Smith"`` resolves
    uniquely even when multiple "Alex"s exist.

    A first name resolves when no other member's name begins with that whole word,
    apart from the disabled members passed over
    ("Bob" for Bob Smith, whether or not there is a Bobby Ray). Any other whole
    words that begin a name ("Mary Smith" for Mary Smith Jones) raise ToolError
    naming that member, so a task never goes to a person nobody named (#1941).

    ALSO raises ToolError naming every input that matched NOBODY (#1290).
    It used to append only what it found and return, so a caller handing it two
    emails where one belonged to a guest got back one id, no warning, and no way
    to tell a partial resolution from a complete one. On the write path
    (``create_standalone_task``) that is an assignee silently dropped from a task
    somebody is relying on. A guest email is the common case, because a guest is
    never a member, so the message says so.
    """
    if not user_names and not user_emails:
        return []

    with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
        members = find_members(sdk, org_id, emails=user_emails, names=user_names)
    by_email = {m.email.lower(): m for m in members if m.email}

    resolved_ids: List[int] = []
    unresolved: List[str] = []
    first_names: Optional[Dict[int, str]] = None

    for email in user_emails:
        member = by_email.get(email.strip().lower())
        if member is None:
            unresolved.append(email)
        else:
            resolved_ids.append(member_id(member.id))

    for name in user_names:
        named = _members_named(name, members)
        what_next = "Provide a more specific user_name (full name), or pass user_email or user_id directly."
        member = one_member(name, named, what_next, pass_over_disabled=pass_over_disabled)
        if member is None:
            unresolved.append(name)
            continue
        wanted = name.strip().lower()
        if member.name.lower() != wanted:
            if first_names is None:
                first_names = _first_names(api_key, org_id)
            first_name = first_names.get(member_id(member.id))
            if first_name is None:
                # Not the caller's mistake. Sentry gets this text, so it names nobody (#729).
                raise Fault(
                    f"The search found the member with id {member.id}, but the organization's member list lacks "
                    "that member. The first name could not be checked, so nothing was done. "
                    "Pass user_email or user_id directly."
                )
            if first_name != wanted:
                if len(named) > 1:
                    # The disabled member passed over may be the one with this first name.
                    raise ambiguous_name(name, named, what_next)
                raise Refusal(
                    f"No organization member has the full name or first name '{name}', so nothing was done. "
                    f"One member's name begins with it: {member.name} <{member.email}> (id={member.id}). "
                    f"Ask the person if that is who they mean, then pass the full name or the email."
                )
        resolved_ids.append(member_id(member.id))

    if unresolved:
        rendered = ", ".join(repr(v) for v in unresolved)
        raise Refusal(
            f"No organization member matches {rendered}. Nothing was "
            f"assigned. An EMAIL that matches no member usually belongs to a "
            f"GUEST, who is never in the member list: pass it in "
            f"'guest_emails' instead. Use get_organization_users() to browse "
            f"members, or get_organization_guests() to browse guests."
        )

    return resolved_ids


GUEST_WITHOUT_CODE_NOTE = (
    "Only tasks that are assigned to this guest directly and that you may see are listed. "
    "The guest can have others, also when this list is empty."
)


def find_guests(api_key: str, org_id: str, guest_emails: List[str]) -> List[Guest]:
    """The guests of this organization with these emails, each looked up directly.

    ``guest_id``, the code of the guest's own page, is None when the API does not
    give it to the person asking. That guest is found all the same (#1968).

    Other failures (auth, network, server) propagate to @handle_tallyfy_errors.

    A per-guest 404 used to be swallowed "so a missing guest doesn't fail the
    whole batch", which meant a batch of three emails where one was unknown came
    back as two guests with nothing said, and the caller could not tell a partial
    result from a complete one (#1290). It now collects them and raises naming
    every email it could not resolve.

    ⚠️ This is a READ-side resolver and must not be pushed onto a write path.
    Assigning a guest is done by EMAIL, and api-v2 creates the guest on demand
    (``AssignableTrait::saveAssignees`` calls ``Guest::firstOrCreateFromEmail``),
    so requiring an id first would refuse a legitimately new guest. The write
    paths validate the address shape with ``utils.guest_assignment`` and let
    api-v2's ``ValidGuestEmail`` be the authority on the rest.
    """
    if not guest_emails:
        return []

    from tallyfy.models import TallyfyError
    found: List[Guest] = []
    unresolved: List[str] = []
    with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
        for email in guest_emails:
            try:
                guest = sdk.users.get_guest(org_id, email)
            except TallyfyError as e:
                if e.status_code == 404:
                    unresolved.append(email)
                    continue
                raise
            except ValueError:
                # The SDK validates the address before it sends anything:
                # ``get_guest`` calls ``_validate_email``, which re-raises
                # email_validator's ``EmailNotValidError`` as a plain
                # ``ValueError`` (tallyfy/user_management/base.py:45). A
                # ``ValueError`` is not a ``TallyfyError``, so it used to escape
                # this handler entirely, reach ``@handle_tallyfy_errors`` as an
                # unhandled exception, and be reported to Sentry tagged
                # ``error_type=unexpected``: a server fault, for what is
                # correctable caller input (MCP-SERVER-5Z).
                #
                # An address the validator refuses can never match a guest, so it
                # belongs in the same bucket as a 404 and is named in the same
                # refusal. It is NOT swallowed; #1290 banned the silent drop.
                unresolved.append(email)
                continue
            if guest and guest.id:
                found.append(guest)
            else:
                # An answer that holds no guest is just as unresolved as a 404, and
                # it used to fall through the `if` and disappear.
                unresolved.append(email)

    if unresolved:
        rendered = ", ".join(repr(v) for v in unresolved)
        raise Refusal(
            f"No guest of this organization matches {rendered}. Use "
            f"get_organization_guests() to browse guests, or "
            f"get_organization_users() if the address belongs to a member."
        )
    return found


def resolve_group_ids(api_key: str, org_id: str, group_names: List[str]) -> List[str]:
    """Resolve group names to group IDs.

    Lets TallyfyError and other exceptions propagate so @handle_tallyfy_errors
    on the calling tool can categorize them correctly (issue #228).
    """
    if not group_names:
        return []
    with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
        groups = find_groups(sdk, org_id, group_names)
    groups_by_name = {g.name.lower(): g.id for g in groups if g.name}
    wanted = [n.strip().lower() for n in group_names]
    return [groups_by_name[n] for n in wanted if n in groups_by_name]




def _resolve_user_timezone(api_key: str, org_id: str) -> tuple:
    """The timezone the caller's deadline is in: their own, else the organization's.

    The member's comes first because the app shows every deadline in it (owner
    decision 2026-11-11, tallyfy/work-queue#1749). The chat host dates its
    prompt the same way (``host/core/local_timezone.py``), so what the model
    calls "tomorrow at 5pm" is what is stored.

    A read that fails ends the tool, and nothing has been written yet. Until
    tallyfy/mcp#1462 the deadline was then stored as if it were UTC.

    Returns (timezone, utc_fallback) where utc_fallback is True if neither is set.
    """
    with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
        zone = member_timezone(sdk.users.get_current_user_info(org_id)) or organization_timezone(
            sdk, org_id
        )
    return zone, not zone


def _deadline_for_api(deadline: str, effective_timezone: Optional[str]) -> str:
    """Turn a caller's exact LOCAL deadline into the bare UTC string api-v2 stores.

    api-v2 reads every task deadline as UTC and drops any offset (#1385), so
    the conversion has to happen here. The refusal carries the current local
    time so the caller can work out "tomorrow" or "Friday" and retry.
    """
    try:
        return local_deadline_to_utc(deadline, effective_timezone)
    except DeadlineFormatError as e:
        raise Refusal(
            f"Could not use the deadline: {e}. Send an exact local date and time "
            f"as 'YYYY-MM-DD HH:MM', e.g. '2026-10-02 17:00'. Now it is "
            f"{now_local_string(effective_timezone)}."
        )


def _render_deadline(moment, effective_timezone: Optional[str], utc_fallback: bool) -> Optional[str]:
    """A UTC deadline in the caller's local time, or in UTC when none is configured."""
    as_utc = moment.strftime(API_DATETIME_FORMAT)
    if utc_fallback:
        return f"{as_utc} (UTC)"
    return utc_to_local_string(as_utc, effective_timezone)


def _format_local_deadline(result: dict, parsed_deadline: str, effective_timezone: Optional[str], utc_fallback: bool):
    """Add deadline_local, the deadline Tallyfy STORED, to a task write result.

    api-v2 does not always store the deadline it is sent: it runs every task
    deadline through WorkingDayAdjuster with the organization's working_days,
    so a deadline outside working hours is stored at the next working time.
    Measured on staging 2026-09-29 (#1435), org working Monday to Friday 09:00
    to 17:00: a Saturday deadline was stored as Monday 09:00. The response's
    `deadline` is the stored value, so deadline_local is computed from it, and
    deadline_moved says so in words when it differs from `parsed_deadline`,
    the UTC value this server sent.

    When the response carries no readable deadline, deadline_local shows the
    requested time and says that is what it is, rather than claiming a stored
    value this server never saw.
    """
    sent = parse_api_deadline(parsed_deadline)
    if sent is None:
        return
    stored = parse_api_deadline(result.get("deadline"))
    shown = stored or sent
    local = _render_deadline(shown, effective_timezone, utc_fallback)
    if local is None:
        return
    if utc_fallback:
        local = (
            f"{shown.strftime(API_DATETIME_FORMAT)} (UTC, no org/user timezone "
            "configured; update Tallyfy profile settings)"
        )
    if stored is None:
        result["deadline_local"] = (
            f"{local}, as requested; the response did not include the stored "
            "deadline, so read the task back to confirm it"
        )
        return
    result["deadline_local"] = local

    # Compared to the minute: the caller cannot send finer than that through
    # the documented format, and a dropped second is not a move.
    if stored.replace(second=0, microsecond=0) == sent.replace(second=0, microsecond=0):
        return
    note = (
        f"Tallyfy stored this deadline as "
        f"{_render_deadline(stored, effective_timezone, utc_fallback)}, not the "
        f"requested {_render_deadline(sent, effective_timezone, utc_fallback)}."
    )
    if stored > sent:
        note += (
            " Tallyfy moves a deadline that falls outside the organization's "
            "working days or hours to the next working time."
        )
    result["deadline_moved"] = note + " Tell the user the stored time."


def register_task_management_tools(mcp):
    """Register all task management tools with the MCP server"""

    @mcp.tool(
        name="get_my_tasks",
        meta={
            "openai/toolInvocation/invoking": "Fetching your tasks...",
            "openai/toolInvocation/invoked": "Tasks loaded",
        },
        description="""Get tasks assigned to the current user.

USE THIS TOOL when user asks:
- "What are my tasks?"
- "Show me my tasks"
- "What do I need to do?"
- "What's assigned to me?"

This tool returns task data including task IDs, run_ids (process IDs), titles, deadlines, and status.
Use the returned data to answer follow-up questions about "those tasks" without making additional tool calls.
For what else a task holds, such as its text, its form fields or who completed it, use
get_task(task_id=..., run_id=...), or get_standalone_task(task_id=...) when it has no run_id.

IMPORTANT: Tallyfy has no urgency or priority field. No task ever carries
status="overdue" or status="hasproblem"; those are query-side filter values only.
A task's status is one of: not-started, in-progress, auto-skipped, completed.
For problem tasks read the problem field. For overdue tasks pass status="overdue", and
status="stalled" for those in a process that has gone quiet. In a list you already have, a
task is overdue when its deadline has passed and its status is not-started or in-progress.

SCOPE: defaults to ACTIVE tasks only, matching what "what are my tasks?" usually
means. Pass status="all" for every task, or a filter such as "complete",
"not-started", "in-progress" or "overdue". Completed tasks are filtered with
"complete". "auto-skipped" cannot be used as a filter.

PAGINATION: Returns 20 tasks per page. For the next page pass meta.next_cursor as 'cursor', leave 'page_offset' out and keep the other arguments. page=N opens page 1 to 101. A page far down the list takes longer that way, so narrow a long list with 'status'. When an answer has no next_cursor and meta.total_pages shows more pages, use page=2, page=3, etc.
meta.total shows the real count. It and meta.total_pages are null when Tallyfy could not count.""",
        tags={"tasks", "workflow", "read-only", "user"},
        annotations=ToolAnnotations(
            title="Get my tasks",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("get_my_tasks")
    @handle_tallyfy_errors("get my tasks")
    def get_my_tasks(
        page: PageNumber = 1,
        page_offset: PageOffset = 0,
        status: OptionalString = "active",
        cursor: PageCursor = None,
    ) -> ToolResult:
        """
        Get tasks assigned to the current user in the organization.

        Defaults to ACTIVE tasks only, matching what "what are my tasks?" means
        in practice. Pass status="all" to include completed and auto-skipped
        tasks, or a specific filter to narrow to just that one.

        Before tallyfy/sdk#76 (fixed in SDK 2.1.0+, tallyfy/mcp#618) the SDK's
        `get_my_tasks` took only org_id/page/per_page and api-v2's
        `ListUserTasksRequest` filled the always-missing `status` key with
        'active' via `mergeIfMissing`, so this tool could not have offered a
        status parameter even if it wanted to — the default was structural, not
        a choice. `status` is explicit now, so callers who want everything (or
        one specific status) no longer have to detour through
        get_user_tasks(user_id=..., status=...).

        Args:
            page: Page number to fetch (1-based, default: 1).
            status: Task status filter (default: "active"). Pass "all" for
                every task, or a filter such as not-started, in-progress,
                complete or overdue. Unknown values are refused, because the
                API would silently ignore them (#1287).
            cursor: meta.next_cursor of the answer before, in place of page and page_offset.

        Returns:
            Dict with 'data' (list of tasks) and 'meta' (pagination info).
        """
        status = _normalize_task_status_filter(status) or "active"
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            tasks = member_tasks(
                sdk, org_id, member="me", columns=MY_TASK_COLUMNS,
                status=status, sort_by=None, page=page, page_offset=page_offset, cursor=cursor,
            )
            # The classic list stays: it answers when the query engine cannot.
            classic = partial(
                fetch_single_page,
                sdk.tasks.get_my_tasks, org_id,
                page=page, page_offset=page_offset or 0,
                status=status,
                compact_fields=["step", "run", "taskdata"],
            )
            return ToolResult(
                content=engine_or_classic("get_my_tasks", tasks, classic), structured_content=None
            )

    @mcp.tool(
        name="get_user_tasks",
        description="""Get all tasks assigned to a specific organization member (not the current user).

IDENTIFICATION: Provide one of user_id, user_name, or user_email.

CORRECT usage:
- get_user_tasks(user_id=12345): the member's number
- get_user_tasks(user_name="Zurly Venom"): resolves name to ID automatically.
  A name several members share is refused, because the wrong person's tasks look like
  a right answer. The refusal lists the members and says who is disabled
- get_user_tasks(user_email="zurly@example.com"): resolves email to ID automatically

WRONG usage (will fail):
- get_user_tasks(): NO! Must provide at least one identifier

GUEST USERS: This tool is for org members only. For guest tasks, use
get_guest_tasks(guest_email="...") or get_guest_tasks(guest_id="...") instead.

For the current user's tasks, get_my_tasks() is simpler (no user_id needed) and
also accepts status="all"/"complete"/etc.

For what else a task holds, such as its text, its form fields or who completed it, use
get_task(task_id=..., run_id=...), or get_standalone_task(task_id=...) when it has no run_id.

IMPORTANT: Tallyfy has no "urgent" or "priority" field. No task ever carries
status="overdue" or status="hasproblem"; those are query-side filter values only.
A task's status is one of: not-started, in-progress, auto-skipped, completed.
For problem tasks read the problem field. For overdue tasks pass status="overdue", and
status="stalled" for those in a process that has gone quiet. In a list you already have, a
task is overdue when its deadline has passed and its status is not-started or in-progress.

PAGINATION: Returns 20 tasks per page. For the next page pass meta.next_cursor as 'cursor', leave 'page_offset' out and keep the other arguments. page=N opens page 1 to 101. A page far down the list takes longer that way, so narrow a long list with 'status'. When an answer has no next_cursor and meta.total_pages shows more pages, use page=2, page=3, etc.""",
        tags={"tasks", "workflow", "read-only", "user"},
        annotations=ToolAnnotations(
            title="Get user tasks",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("get_user_tasks")
    @handle_tallyfy_errors("get user tasks")
    def get_user_tasks(
        user_id: OptionalUserId = None,
        user_name: OptionalString = None,
        user_email: OptionalString = None,
        sort_by: OptionalString = "newest",
        status: OptionalString = "all",
        page: PageNumber = 1,
        page_offset: PageOffset = 0,
        cursor: PageCursor = None,
    ) -> ToolResult:
        """
        Get tasks assigned to the given user in the organization.

        Args:
            user_id: Numeric user ID (optional — provide this OR user_name OR user_email)
            user_name: User's full name for automatic ID lookup (optional)
            user_email: User's email address for automatic ID lookup (optional)
            sort_by: Sort order for tasks, e.g. "newest" (default: "newest")
            status: Filter by status, e.g. "all", "active", "complete" (default: "all")
            page: Page number to fetch (1-based, default: 1).
            cursor: meta.next_cursor of the answer before, in place of page and page_offset.

        Returns:
            Dict with 'data' (list of tasks) and 'meta' (pagination info).
        """
        if user_id is None and not user_name and not user_email:
            raise Refusal(
                "At least one of 'user_id' (numeric), 'user_name', or 'user_email' must be provided."
            )
        status = _normalize_task_status_filter(status) or "all"

        api_key, org_id = get_authenticated_credentials()

        resolved_user_id = user_id

        if resolved_user_id is None:
            names = [user_name] if user_name else []
            emails = [user_email] if user_email else []
            # resolve_user_ids raises naming anything it could not resolve
            # (#1290), so the old "if not resolved_ids" branch here could no
            # longer fire and was removed rather than left as a guard that
            # cannot run.
            resolved_user_id = resolve_user_ids(api_key, org_id, names, emails, pass_over_disabled=False)[0]

        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            tasks = member_tasks(
                sdk, org_id, member=f"user:{resolved_user_id}", columns=USER_TASK_COLUMNS,
                status=status, sort_by=sort_by, page=page, page_offset=page_offset, cursor=cursor,
            )
            # The classic list stays: it answers when the query engine cannot, for a sort the
            # engine does not have, and with "not found" for a number that is no member's.
            classic = partial(
                fetch_single_page,
                sdk.tasks.get_user_tasks, org_id, resolved_user_id,
                page=page, page_offset=page_offset or 0,
                compact_fields=["step", "run", "taskdata"],
                sort_by=sort_by,
                status=status,
            )

            def tasks_of_a_member() -> Dict[str, Any]:
                # A name or an email was looked up above, and a cursor comes from an answer about
                # this member. So only a number is left to check.
                if tasks is None or not (cursor or user_id is None or is_member(sdk, org_id, user_id)):
                    return classic()
                return tasks()

            return ToolResult(
                content=engine_or_classic("get_user_tasks", tasks_of_a_member, classic), structured_content=None
            )

    @mcp.tool(
        name="get_tasks_for_process",
        description="""Get tasks for a specific process (workflow run).

MANDATORY: You MUST provide either 'process_id', 'run_id', OR 'process_name'. Calling with empty parameters WILL FAIL.

CORRECT usage examples:
- get_tasks_for_process(process_id="c7d8e9f0a1b2c3d4e5f60718293a4b5c") - when you have the process/run ID
- get_tasks_for_process(run_id="c7d8e9f0a1b2c3d4e5f60718293a4b5c") - alias for process_id (consistent with other task tools)
- get_tasks_for_process(process_name="Hiring John Doe") - when you have the process name

WRONG usage (will fail):
- get_tasks_for_process() - NO! Missing required parameter
- get_tasks_for_process(process_id=None) - NO! Must provide a value

If you don't have a process_id/run_id or process_name, use search_for_processes first or extract run_id values from previous get_my_tasks results.

PAGINATION: Returns 20 tasks per page. Use page=2, page=3, etc. for more. meta.total_pages shows total page count.""",
        tags={"tasks", "workflow", "process", "read-only"},
        annotations=ToolAnnotations(
            title="Get tasks for process",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("get_tasks_for_process")
    @handle_tallyfy_errors("get tasks for process")
    def get_tasks_for_process(
        process_id: ProcessIdOrName = None,
        run_id: ProcessIdOrName = None,
        process_name: OptionalString = None,
        status: OptionalString = None,
        sort: OptionalString = None,
        owners: OptionalString = None,
        groups: OptionalString = None,
        page: PageNumber = 1,
        page_offset: PageOffset = 0,
    ) -> ToolResult:
        """
        Get tasks for a given process (run).

        Args:
            process_id: Process (run) ID to get tasks for (provide this OR run_id OR process_name)
            run_id: Alias for process_id, consistent with run_id used in other task tools
            process_name: Process (run) name to get tasks for (alternative to process_id/run_id)
            status: Filter tasks by status, e.g. "complete", "not-started", "overdue" (optional)
            sort: Sort order for tasks (optional)
            owners: Filter by owner IDs (optional)
            groups: Filter by group IDs (optional)
            page: Page number to fetch (1-based, default: 1)

        Returns:
            Dict containing tasks, meta, and process_info
        """
        status = _normalize_task_status_filter(status)
        api_key, org_id = get_authenticated_credentials()

        resolved_process_id = process_id or run_id

        if not resolved_process_id and not process_name:
            raise Refusal("Either process_id (or run_id) or process_name must be provided")

        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            if process_name and not resolved_process_id:
                resolved_process_id = _search_process_by_name(sdk, org_id, process_name)

            def read_process_info():
                """Which process the tasks belong to. Failing to read it never loses the tasks."""
                try:
                    run = sdk.tasks.get_process(org_id, resolved_process_id)
                    return {
                        "id": run.id,
                        "name": run.name,
                        "status": run.status,
                        "increment_id": run.increment_id,
                    }
                except Exception as e:
                    report_failed_part("read the process its tasks belong to", e)
                    return {
                        "id": resolved_process_id,
                        "name": process_name or "Unknown",
                    }

            result, process_info = read_together(
                # Not query_tasks: its rows have no form answers (`taskdata`).
                lambda: fetch_single_page(
                    sdk.tasks.get_tasks_for_process,
                    org_id,
                    page=page, page_offset=page_offset or 0,
                    # `taskdata` holds every submitted form-field answer, so stripping it
                    # made the per-task tracker view show WHO has a task but never WHAT
                    # they answered. `step` stays stripped: it is the template-side step
                    # definition, it is large, and it is not an answer. The 25 KB cap in
                    # fetch_single_page still bounds the page.
                    compact_fields=["step"],
                    process_id=resolved_process_id,
                    status=status,
                    sort=sort,
                    owners=owners,
                    groups=groups,
                ),
                read_process_info,
            )

        result["process_info"] = process_info
        return ToolResult(content=result, structured_content=None)

    @mcp.tool(
        name="create_standalone_task",
        description="""Create a standalone (one-off) task with explicit structured fields.

NOTE: no process is created by default, so the task will not appear in
get_organization_runs. Only the fan-out flag below creates one.

REQUIRED: title, deadline, at least one assignee. If deadline or assignee is
missing, ASK the user before calling.

DEADLINE: exact LOCAL time, 'YYYY-MM-DD HH:MM' (e.g. '2026-10-02 17:00'). Not
natural language, not UTC: the server converts with the user's timezone.

TASK TYPE: task (default) | approval | expiring (auto-completes at deadline) |
'email' (a DRAFT: a human reviews and clicks SEND) |
'expiring_email' (auto-sends at the deadline, then completes itself).
For requests to send automatically, choose 'expiring_email'.

ASSIGNEES: one or more of user_names, user_emails, guest_emails, group_names.

FAN OUT (separate_task_for_each_assignee=True): the SAME thing from SEVERAL people,
tracked per person - "6 people submit timesheets by Friday", a poll, an
attestation. Creates ONE process holding one task per assignee; groups expand to
one task per member. Returns {run_id, task_count, deadline, tasks}. task_count is the TRUE
total; 'tasks' may be TRIMMED, with a '_truncated' marker ("Showing N of M
tasks") - report task_count, never len(tasks). Without this flag you get one
SHARED task and cannot tell people apart.

PROJECT CONTAINER: for one-off project work with no template, start with the
fan-out flag (even for ONE assignee) to mint a process container, then attach
every further task via run_id=<that process id>. run_id also attaches an ad-hoc
task to any existing process that allows ad-hoc tasks; otherwise the API refuses.

form_fields: questions on the task. Each entry needs label, field_type and
required (explicit - no default); dropdown/radio/multiselect also need options
(radio: 2+). date: collect_time=False for no time. Read answers back with
get_task.
  form_fields=[{"label": "Hours worked", "field_type": "text", "required": True}]""",
        tags={"tasks", "workflow", "create", "write"},
        annotations=ToolAnnotations(
            title="Create standalone task",
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=False,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("create_standalone_task")
    @handle_tallyfy_errors("create standalone task")
    def create_standalone_task(
        title: TaskTitle,
        deadline: LocalDeadline,
        description: OptionalString = None,
        task_type: OptionalString = None,
        user_names: AssigneeNames = None,
        user_emails: Optional[Union[str, List[str]]] = None,
        guest_emails: Optional[Union[str, List[str]]] = None,
        group_names: Optional[List[str]] = None,
        max_assignable: OptionalInt = None,
        prevent_guest_comment: OptionalBool = None,
        separate_task_for_each_assignee: OptionalBool = None,
        # OptionalProcessId, not OptionalString: the latter publishes
        # {"type":["string","null"],"description":"Optional string parameter"} with no
        # pattern, and a slot described that way sitting next to ids the model already
        # holds gets filled with the wrong one. That is the #696 failure exactly.
        run_id: OptionalProcessId = None,
        form_fields: Optional[List[Dict[str, Any]]] = None,
    ) -> ToolResult:
        """
        Create a standalone task with explicit structured fields.

        Args:
            title: Task name
            deadline: Exact local deadline, 'YYYY-MM-DD HH:MM' in the user's timezone
            description: Task description/summary (optional). HTML. To reference a form field write <span class="insert-variable-tag" contenteditable="false">{{alias}}</span> using the field's alias; a bare {{alias}} shows as dead text in the editor. Snippets, blueprints and mentions: read tallyfy://variable-markup
            string (task|approval|expiring|email|expiring_email)
            task_type: Task type: string (task|approval|expiring|email|expiring_email)
            user_names: Member full names to assign (optional)
            user_emails: Member email addresses to assign (optional)
            guest_emails: Guest email addresses to assign (optional)
            group_names: Group names to assign (optional)
            max_assignable: Maximum number of assignees (optional)
            prevent_guest_comment: Prevent guests from commenting (optional)
            separate_task_for_each_assignee: Create ONE process holding one task per
                assignee instead of one shared task, so completion is trackable per
                person. Groups are expanded to one task per member (optional)
            run_id: 32-char hex process (run) ID to attach this ad-hoc task to an
                EXISTING process instead of a new container (optional)
            form_fields: Field definitions to put on the task (optional). Each
                entry needs 'label', 'field_type' and 'required'; choice types
                also need 'options'. A 'date' field also takes 'collect_time'
                (bool): True asks for a time as well as the date, False asks
                for the date only. Left out, Tallyfy stores True

        Returns:
            Created Task as a dictionary, or {run_id, task_count, deadline,
            tasks} when separate_task_for_each_assignee is set. Both say the
            stored deadline in deadline_local
        """
        if isinstance(user_names, str):
            user_names = [user_names]
        if isinstance(user_emails, str):
            user_emails = [user_emails]
        # Members went through resolve_user_ids while guests went through
        # nothing at all, so a typo in a guest address reached api-v2 as part of
        # an array and came back as a 422 about the whole bucket (#1290). The
        # shape is checked here, naming the offending value; ValidGuestEmail
        # stays the authority on everything else.
        guest_emails = normalize_guest_emails(guest_emails, "guest_emails")

        api_key, org_id = get_authenticated_credentials()

        effective_timezone, utc_fallback = _resolve_user_timezone(api_key, org_id)

        parsed_deadline = _deadline_for_api(deadline, effective_timezone)

        user_ids = resolve_user_ids(api_key, org_id, user_names or [], user_emails or [])
        group_ids = resolve_group_ids(api_key, org_id, group_names or [])

        if not user_ids and not guest_emails and not group_ids:
            raise Refusal(
                "At least one assignee is required. Provide 'user_names', 'user_emails', 'guest_emails', or 'group_names'."
            )

        owners = TaskOwners(
            users=user_ids or [],
            guests=guest_emails or [],
            groups=group_ids or [],
        )

        resolved_task_type = task_type or "task"
        if resolved_task_type not in _TASK_TYPES:
            raise Refusal(
                f"task_type must be one of: {', '.join(sorted(_TASK_TYPES))}"
            )
        if max_assignable is not None and max_assignable <= 0:
            raise Refusal("max_assignable must be a positive integer")

        _validate_task_form_fields(form_fields)

        # The SDK builds the same body this tool used to POST itself
        # (TaskCreation._one_off_task_body: status not-started,
        # everyone_must_complete False, is_soft_start_date True), and since SDK
        # 4.0 it carries run_id, form_fields and the fan-out flag too.
        create_args: Dict[str, Any] = dict(
            owners=owners,
            description=description.strip() if description else None,
            task_type=resolved_task_type,
            max_assignable=max_assignable,
            prevent_guest_comment=prevent_guest_comment,
            form_fields=form_fields or None,
            run_id=run_id or None,
        )

        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            if separate_task_for_each_assignee:
                try:
                    tasks = sdk.tasks.create_task_for_each_assignee(
                        org_id, title.strip(), parsed_deadline, **create_args
                    )
                except CREATED_BUT_UNREAD_ERROR_TYPES as exc:
                    # The tasks exist and could not be read back. With the one
                    # task the create answered, answer with it and say the rest
                    # exist; with none, re-raise, and the error handler tells
                    # the caller the create was applied and must not be repeated.
                    # Never an empty fan-out, which would invite a second create.
                    # A created_task without its id is a body the SDK parsed
                    # anyway (it does not check for the id there), so it counts
                    # as none.
                    if exc.created_task is None or exc.created_task.id is None:
                        raise
                    logger.warning("Fan-out read-back failed: %s", exc)
                    result = _task_content(exc.created_task)
                    result["_fanout_unread"] = _fanout_unread_note(exc.created_task.run_id)
                    _format_local_deadline(
                        result, parsed_deadline, effective_timezone, utc_fallback
                    )
                    return ToolResult(content=result, structured_content=None)
                return ToolResult(
                    content=_fanout_result(
                        tasks, parsed_deadline, effective_timezone, utc_fallback
                    ),
                    structured_content=None,
                )
            else:
                created = sdk.tasks.create_task(
                    org_id, title.strip(), parsed_deadline, **create_args
                )

        result = _task_content(created)
        _format_local_deadline(result, parsed_deadline, effective_timezone, utc_fallback)

        return ToolResult(content=result, structured_content=None)

    @mcp.tool(
        name="complete_task",
        meta={
            "openai/toolInvocation/invoking": "Completing the task...",
            "openai/toolInvocation/invoked": "Task completed",
        },
        description="""Mark a task as complete.

REQUIRED: 'run_id' (32-char hex process ID) and 'task_id'.

APPROVAL TASKS need is_approved:
  If the task's task_type is "approval", you MUST pass is_approved=True (approve)
  or is_approved=False (reject). api-v2 returns HTTP 422 "The is approved field is
  required" if you omit it on an approval task. The requirement is gated on the
  task's OWN task_type, not on its parent step_type (the two can differ). Read
  task_type first via get_tasks_for_process or get_task (both return it).

    task_type="task"           -> do NOT pass is_approved (regular completion)
    task_type="approval"       -> MUST pass is_approved=True or is_approved=False
    task_type="expiring"       -> do NOT pass is_approved (completing acknowledges it)
    task_type="expiring_email" -> do NOT pass is_approved (completing acknowledges it; this type auto-sends at the deadline)
    task_type="email"          -> do NOT pass is_approved (regular completion; this type is a draft a human reviews and sends)

  is_approved is honored ONLY for approval tasks. On task/email it is ignored. On
  expiring or expiring_email it is NOT ignored: is_approved=False would record the
  task as EXPIRED instead of ACKNOWLEDGED, so this tool refuses is_approved=False on
  an expiring task. There is no way to mark a task expired through this tool.

CORRECT usage:
  complete_task(run_id="...", task_id="...")                    # regular or expiring task
  complete_task(run_id="...", task_id="...", is_approved=True)  # approve an approval task
  complete_task(run_id="...", task_id="...", is_approved=False) # reject an approval task

Get run_id, task_id, and task_type from get_tasks_for_process() or get_my_tasks().

""",
        tags={"tasks", "workflow", "write", "lifecycle"},
        annotations=ToolAnnotations(
            title="Complete task",
            readOnlyHint=False,
            destructiveHint=False,
            # NOT idempotent. Task::complete() (Task.php:1037-1039) returns false when
            # the task is already complete, but TaskService::complete() (TaskService.php:147)
            # DISCARDS that return and still dispatches 'task.completed' (:151). A repeat
            # call therefore re-fires webhooks, assignee emails, watcher digests, the
            # realtime broadcast and an activity-feed row even though status is unchanged.
            idempotentHint=False,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("complete_task")
    @handle_tallyfy_errors("complete task")
    def complete_task(
        run_id: ProcessId,
        task_id: TaskId,
        is_approved: OptionalBool = None,
        override_user: OptionalInt = None,
    ) -> ToolResult:
        """
        Mark a task as complete.

        Args:
            run_id: Process (run) ID the task belongs to (REQUIRED - 32-character hex string)
            task_id: Task ID to complete (REQUIRED - 32-character hex string)
            is_approved: Approval decision, honored ONLY for approval-type tasks
                (True = approve, False = reject). Ignored for task/email tasks. For
                an expiring task, is_approved=False is REFUSED because api-v2 would
                record it as EXPIRED instead of ACKNOWLEDGED; complete expiring tasks
                without is_approved.
            override_user: Optional numeric user ID to record as the completing user

        Returns:
            Updated task object with completed status
        """
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            forwarded_is_approved = is_approved
            if is_approved is not None:
                task = sdk.tasks.get_task(org_id, run_id, task_id)
                task_type = task.task_type
                forwarded_is_approved = _resolve_forwarded_is_approved(task_type, is_approved)
            response = sdk.tasks.complete_task(
                org_id, run_id, task_id,
                is_approved=forwarded_is_approved,
                override_user=override_user,
            )
            return ToolResult(
                content=_task_content(response),
                structured_content=None
            )

    @mcp.tool(
        name="reopen_task",
        description="""Reopen a previously completed task. REQUIRED: 'run_id' (32-char hex process ID), 'task_id', and 'reason' (string explanation for reopening).

⚠️ MANDATORY `reason` PARAMETER:
  - The `reason` parameter is REQUIRED (not optional). Empty/whitespace-only strings raise ToolError.
  - It mirrors the native Tallyfy UI, which requires a reason before reopening.
  - The reason is automatically posted as a comment on the task for audit trail purposes, visible to all task participants and persisted permanently in the run history.
  - Length: keep it concise (1-2 sentences, ideally under 500 characters). Very long reasons are accepted by the API but may be truncated in some UI views.
  - YOU MUST ASK THE USER for the reason before calling this tool. Do NOT invent, assume, or fabricate a reason. That would create a misleading audit trail.

WHY: Reopening a task is a corrective action that affects workflow integrity. The audit comment ensures team members (assignees, owners, observers) understand WHY the task was reopened, preventing confusion ("Was the previous completion wrong? Did requirements change?").

CORRECT usage:
  reopen_task(run_id="abc...", task_id="def...", reason="Incorrect completion, needs review")
  reopen_task(run_id="abc...", task_id="def...", reason="Customer reported issue not addressed; reopening for follow-up.")

WRONG usage (will fail or create a misleading audit):
  reopen_task(run_id="abc...", task_id="def...")                              # MISSING reason → ToolError
  reopen_task(run_id="abc...", task_id="def...", reason="")                   # EMPTY reason → ToolError
  reopen_task(run_id="abc...", task_id="def...", reason="reopening")          # AI-fabricated → misleading audit

 Always ask the user to provide the reason.""",
        tags={"tasks", "workflow", "write", "lifecycle"},
        annotations=ToolAnnotations(
            title="Reopen task",
            readOnlyHint=False,
            destructiveHint=False,
            # NOT idempotent: every call posts the `reason` as a NEW audit comment
            # (sdk.threads.add_task_comment below), so calling twice leaves two
            # comments on the task even though the task status is unchanged.
            idempotentHint=False,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("reopen_task")
    @handle_tallyfy_errors("reopen task")
    def reopen_task(
        run_id: ProcessId,
        task_id: TaskId,
        reason: str,
    ) -> ToolResult:
        """
        Reopen a previously completed task.

        Args:
            run_id: Process (run) ID the task belongs to (REQUIRED - 32-character hex string)
            task_id: Task ID to reopen (REQUIRED - 32-character hex string)
            reason: Why the task is being reopened (REQUIRED). Posted as a comment on the task for audit trail.

        Returns:
            Updated task object with reopened status
        """
        if not reason.strip():
            raise Refusal(
                "reason is required. The native Tallyfy UI requires a reason "
                "before reopening a task. Please provide an explanation."
            )
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            response = sdk.tasks.reopen_task(org_id, run_id, task_id)
            sdk.threads.add_task_comment(
                org_id, task_id, reason.strip()
            )
            return ToolResult(
                content=_task_content(response),
                structured_content=None
            )

    @mcp.tool(
        name="update_task",
        description="""Update task properties including deadline, assignees, title, or form field values.

REQUIRED: 'run_id' (32-char hex process ID) and 'task_id'.
Plus at least ONE optional field to update.

""" + _TASKDATA_SHAPE_HELP + """

CORRECT usage:
  update_task(run_id="abc...", task_id="def...", deadline="2026-03-01 17:00:00")
  update_task(run_id="abc...", task_id="def...", title="New title", summary="Updated description")
  update_task(run_id="abc...", task_id="def...", owners={"users": [123], "guests": [], "groups": []})

'owners' REPLACES the assignee list, it does not add to it. Pass all three
buckets and list everyone who should remain assigned. Any bucket you leave out
is read back off the task and re-sent unchanged, so it is preserved rather than
detached, but an empty list you DO pass means "unassign everyone here".
  update_task(run_id="abc...", task_id="def...", taskdata={"a1b2c3d4e5f6789012345678901234ef": "Acme Corp"})

""",
        tags={"tasks", "workflow", "write", "update"},
        annotations=ToolAnnotations(
            title="Update task",
            readOnlyHint=False,
            # Destructive because every field here REPLACES rather than appends.
            # owners={"users": [], "guests": [], "groups": []} unassigns everyone
            # on a live task, and title, summary, deadline and taskdata each
            # overwrite whatever was stored. None of it is recoverable through
            # this tool. See #1013, the per-tool pass #653 left unfinished.
            destructiveHint=True,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("update_task")
    @handle_tallyfy_errors("update task")
    def update_task(
        run_id: ProcessId,
        task_id: TaskId,
        title: OptionalString = None,
        summary: OptionalString = None,
        deadline: OptionalLocalDeadline = None,
        owners: Optional[Dict[str, Any]] = None,
        taskdata: Optional[Dict[str, Any]] = None,
        status: OptionalString = None,
        position: OptionalInt = None,
        max_assignable: OptionalInt = None,
        top_secret: TopSecretFlag = None,
        prevent_guest_comment: OptionalBool = None,
        started_at: OptionalString = None,
        task_type: OptionalString = None,
        webhook: OptionalString = None,
    ) -> ToolResult:
        """
        Update task properties.

        Args:
            run_id: Process (run) ID the task belongs to (REQUIRED - 32-character hex string)
            task_id: Task ID to update (REQUIRED - 32-character hex string)
            title: New task title
            summary: New task description. HTML. To reference a form field write <span class="insert-variable-tag" contenteditable="false">{{alias}}</span> using the field's alias; a bare {{alias}} shows as dead text in the editor. Snippets, blueprints and mentions: read tallyfy://variable-markup
            deadline: New deadline, exact local time 'YYYY-MM-DD HH:MM' in the
                user's timezone. Converted to UTC here (#1385)
            owners: Assignees dict, e.g. {"users": [123, 456], "guests": ["email@x.com"], "groups": []}.
                Replaces the assignee list rather than adding to it. Any of the three
                buckets you omit is read back off the task and re-sent unchanged, so it
                is preserved; a bucket you pass as [] is cleared as you asked.
            taskdata: Form field values, keyed by form field id. The value is shaped by
                the field's type and is sent verbatim. There is no {"value": ...}
                wrapper: most types reject one with a 422 and email stores it verbatim
                (silent corruption). text/textarea/date/email
                take a bare scalar; file takes a LIST of objects and NEVER a scalar,
                e.g. [{"filename":"x.pdf","url":"uploads/x.pdf","source":"url"}] (the
                key is "filename", not "name"; every entry needs at least one of
                id/full_url/url, and a bare scalar is rejected); radio
                takes the option's text as a bare scalar; dropdown takes {"id","text"}
                with the id as the option's integer id; multiselect a list of
                {"id","text","selected":true}; table a list with one entry per column,
                each entry holding that column's row values; assignees_form
                {"users","guests","groups"}.
            status: Not updatable here. Any value is refused, because Tallyfy
                ignores it on this endpoint and reports success. Complete or
                reopen the task with the dedicated tools instead.
            position: Task position (1-based)
            max_assignable: Maximum number of assignees who must complete the task
            top_secret: Hide the task from every member except its assignees and
                organization admins (api-v2 SecretTaskScope). Reads back on
                get_task / get_standalone_task, so a write is verifiable.
            prevent_guest_comment: Prevent guests from commenting
            started_at: Task start timestamp in "YYYY-MM-DD HH:MM:SS" format
            task_type: Task type (task, approval, expiring, email, expiring_email)
            webhook: Webhook URL to notify on task updates

        Returns:
            Updated task object. When `summary` or `top_secret` was supplied,
            the task is re-read with its form fields, so the response carries
            the STORED values and the task's questions and answers, as
            get_task does (#633, #585). Updates that touch neither issue no
            extra request and are unchanged.
        """
        _refuse_status_on_update(status, "complete_task", "reopen_task")
        if owners is not None and not isinstance(owners, dict):
            raise Refusal(
                "owners must be a dict with 'users', 'guests' and 'groups' keys, "
                'e.g. {"users": [123], "guests": [], "groups": []}'
            )

        api_key, org_id = get_authenticated_credentials()
        # The caller's deadline is LOCAL; api-v2 reads it as UTC (#1385).
        # Resolved only when a deadline was supplied, so other updates issue
        # exactly the requests they did before.
        effective_timezone = utc_fallback = None
        if deadline is not None:
            effective_timezone, utc_fallback = _resolve_user_timezone(api_key, org_id)
            deadline = _deadline_for_api(deadline, effective_timezone)
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            # A partially-supplied `owners` detaches every assignee in the
            # buckets it omits. Complete it before sending; see
            # _completed_owner_buckets for the trace.
            if owners is not None:
                owners = _completed_owner_buckets(sdk, org_id, run_id, task_id, owners)

            taskdata = _coerce_taskdata(sdk, org_id, run_id, task_id, taskdata)

            result = sdk.tasks.update_task(
                org_id, run_id, task_id,
                title=title,
                summary=summary,
                deadline=deadline,
                owners=owners,
                taskdata=taskdata,
                position=position,
                max_assignable=max_assignable,
                top_secret=top_secret,
                prevent_guest_comment=prevent_guest_comment,
                started_at=started_at,
                task_type=task_type,
                webhook=webhook,
            )
            content = _task_content(result)
            # Rule 12: a 2xx does not mean the value landed - read it back. The
            # update answer carries the stored summary and top_secret; the
            # read-back adds the task's form fields, which it does not (see
            # _task_after_write). Gated on the caller having supplied one of
            # them, so every other update issues exactly the requests it did
            # before.
            if _write_needs_read_back(summary=summary, top_secret=top_secret) and content:
                content.update(_task_after_write(sdk, org_id, run_id, task_id))
            if deadline is not None and content:
                _format_local_deadline(content, deadline, effective_timezone, utc_fallback)
            return ToolResult(content=content, structured_content=None)

    @mcp.tool(
        name="get_task",
        description="Get a single task from a process by ID, including any form fields (questions) on it and the answers submitted so far. REQUIRED: 'run_id' (32-char hex process ID) and 'task_id'.",
        tags={"tasks", "workflow", "read-only"},
        annotations=ToolAnnotations(
            title="Get task",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("get_task")
    @handle_tallyfy_errors("get task")
    def get_task(run_id: ProcessId, task_id: TaskId) -> ToolResult:
        """
        Get a single task from a process.

        Args:
            run_id: Process (run) ID the task belongs to (REQUIRED - 32-character hex string)
            task_id: Task ID to retrieve (REQUIRED - 32-character hex string)

        Returns:
            Task object with full details, including `form_fields` when the task
            has any
        """
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            # `form_fields` is a Fractal $availableIncludes on TaskTransformer, so a
            # plain GET returns NO fields and no submitted answers. Without this the
            # assistant can put questions on a task and then never read the replies.
            result = _get_task_with_form_fields(sdk, org_id, run_id, task_id)
            return ToolResult(content=result, structured_content=None)

    @mcp.tool(
        name="get_standalone_task",
        description="Get a standalone (one-off) task by ID, including any form fields (questions) on it and the answers submitted so far. REQUIRED: 'task_id'.",
        tags={"tasks", "workflow", "read-only", "standalone"},
        annotations=ToolAnnotations(
            title="Get standalone task",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("get_standalone_task")
    @handle_tallyfy_errors("get standalone task")
    def get_standalone_task(task_id: TaskId) -> ToolResult:
        """
        Get a standalone (one-off) task.

        Args:
            task_id: Standalone task ID (REQUIRED - 32-character hex string)

        Returns:
            Task object with full details, including `form_fields` when the task
            has any
        """
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            # Sibling of get_task (repo rule 16). A fan-out task is BOTH a run task
            # and a one-off task, so both read tools must surface the answers or the
            # one the agent happens to pick decides whether it can see them.
            result = _get_task_with_form_fields(sdk, org_id, None, task_id)
            return ToolResult(content=result, structured_content=None)

    @mcp.tool(
        name="update_standalone_task",
        description="""Update a standalone (one-off) task that was created via create_standalone_task.

Use THIS tool (not update_task) when the task has no run_id or was created as a one-off task.
Use update_task instead when the task belongs to a workflow process run.

REQUIRED: 'task_id' plus at least ONE field to update.



Field variables in HTML: read tallyfy://variable-markup.""" + _TASKDATA_SHAPE_HELP + """

CORRECT usage:
  update_standalone_task(task_id="abc...", deadline="2026-06-01 17:00:00")
  update_standalone_task(task_id="abc...", title="New title", summary="Updated description")
  update_standalone_task(task_id="abc...", owners={"users": [123], "guests": [], "groups": []})
  update_standalone_task(task_id="abc...", taskdata={"a1b2c3d4e5f6789012345678901234ef": "new value"})
  update_standalone_task(task_id="abc...", taskdata={"a1b2c3d4e5f6789012345678901234ef": {"id": 2, "text": "Approved"}})

 Do NOT pass a run_id: standalone tasks don't use one.""",
        tags={"tasks", "workflow", "write", "standalone", "update"},
        annotations=ToolAnnotations(
            title="Update standalone task",
            readOnlyHint=False,
            # destructiveHint (#1020, per #653's rule): the one-off twin of update_task. owners replaces the assignee list so a
            # bucket passed as [] unassigns everyone, and title, summary, deadline
            # and taskdata each overwrite the stored value.
            destructiveHint=True,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("update_standalone_task")
    @handle_tallyfy_errors("update standalone task")
    def update_standalone_task(
        task_id: TaskId,
        title: OptionalString = None,
        summary: OptionalString = None,
        deadline: OptionalLocalDeadline = None,
        owners: Optional[Dict[str, Any]] = None,
        taskdata: Optional[Dict[str, Any]] = None,
        status: OptionalString = None,
        max_assignable: OptionalInt = None,
        top_secret: TopSecretFlag = None,
        prevent_guest_comment: OptionalBool = None,
        started_at: OptionalString = None,
        task_type: OptionalString = None,
        webhook: OptionalString = None,
    ) -> ToolResult:
        """
        Update a standalone (one-off) task.

        Args:
            task_id: Standalone task ID (REQUIRED - 32-character hex string)
            title: New task title
            summary: New task description. HTML. To reference a form field write <span class="insert-variable-tag" contenteditable="false">{{alias}}</span> using the field's alias; a bare {{alias}} shows as dead text in the editor. Snippets, blueprints and mentions: read tallyfy://variable-markup
            deadline: New deadline, exact local time 'YYYY-MM-DD HH:MM' in the
                user's timezone. Converted to UTC here (#1385)
            owners: Assignees dict, e.g. {"users": [123, 456], "guests": ["email@x.com"], "groups": []}.
                Replaces the assignee list rather than adding to it. Any of the three
                buckets you omit is read back off the task and re-sent unchanged, so it
                is preserved; a bucket you pass as [] is cleared as you asked.
            taskdata: Form field values, keyed by form field id. The value is shaped by
                the field's type and is sent verbatim. There is no {"value": ...}
                wrapper: most types reject one with a 422 and email stores it verbatim
                (silent corruption). text/textarea/date/email
                take a bare scalar; file takes a LIST of objects and NEVER a scalar,
                e.g. [{"filename":"x.pdf","url":"uploads/x.pdf","source":"url"}] (the
                key is "filename", not "name"; every entry needs at least one of
                id/full_url/url, and a bare scalar is rejected); radio
                takes the option's text as a bare scalar; dropdown takes {"id","text"}
                with the id as the option's integer id; multiselect a list of
                {"id","text","selected":true}; table a list with one entry per column,
                each entry holding that column's row values; assignees_form
                {"users","guests","groups"}.
            status: Not updatable here. Any value is refused, because Tallyfy
                ignores it on this endpoint and reports success. Complete or
                reopen the task with the dedicated tools instead.
            max_assignable: Maximum number of assignees who must complete the task
            top_secret: Hide the task from every member except its assignees and
                organization admins (api-v2 SecretTaskScope). Reads back on
                get_task / get_standalone_task, so a write is verifiable.
            prevent_guest_comment: Prevent guests from commenting
            started_at: Task start timestamp in "YYYY-MM-DD HH:MM:SS" format
            task_type: Task type (task, approval, expiring, email, expiring_email)
            webhook: Webhook URL to notify on task updates

        Returns:
            Updated task object. Same read-back as `update_task`, covering both
            `summary` and `top_secret`, on the one-off endpoint (#633, #585).
        """
        _refuse_status_on_update(
            status, "complete_standalone_task", "reopen_standalone_task"
        )
        if owners is not None and not isinstance(owners, dict):
            raise Refusal(
                "owners must be a dict with 'users', 'guests' and 'groups' keys, "
                'e.g. {"users": [123], "guests": [], "groups": []}'
            )

        api_key, org_id = get_authenticated_credentials()
        # The caller's deadline is LOCAL; api-v2 reads it as UTC (#1385).
        # Resolved only when a deadline was supplied, so other updates issue
        # exactly the requests they did before.
        effective_timezone = utc_fallback = None
        if deadline is not None:
            effective_timezone, utc_fallback = _resolve_user_timezone(api_key, org_id)
            deadline = _deadline_for_api(deadline, effective_timezone)
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            current_task = sdk.tasks.get_standalone_task(org_id, task_id)
            current_data = serialize_dataclass(current_task)

            # Same partial-bucket hazard as update_task: OneOffTaskService::edit
            # routes through TaskFactory::editBasicTask, which hits the identical
            # is_array('owners') gate, so a partially-supplied owners detaches
            # every assignee in the buckets it omits. A CALLER-supplied dict is
            # completed from a fresh read; with none, the current owners are
            # re-sent from the read above, bucket by bucket.
            if owners is not None:
                owners = _completed_owner_buckets(sdk, org_id, None, task_id, owners)
            else:
                # UpdateOneOffTaskRequest makes `owners` required, so the current
                # owners are re-sent, and every bucket must be one that was READ.
                # The serialized copy cannot say: it drops [] and None alike, and
                # from SDK 4.0 an unread bucket is None, not [] (#1545). An absent
                # bucket in the PUT is an empty set to api-v2, which detaches
                # everyone in it, so an unread one refuses instead.
                owners = _current_owner_buckets(current_task, task_id)

            # current_task cannot serve here: it was read without `?with=`, so
            # it carries no form-field definitions. This re-reads with the
            # include.
            taskdata = _coerce_taskdata(sdk, org_id, None, task_id, taskdata)

            result = sdk.tasks.update_standalone_task(
                org_id, task_id,
                title=title if title is not None else current_data.get('title'),
                summary=summary,
                deadline=deadline if deadline is not None else current_data.get('deadline'),
                owners=owners,
                taskdata=taskdata,
                max_assignable=max_assignable,
                top_secret=top_secret,
                prevent_guest_comment=prevent_guest_comment,
                started_at=started_at,
                task_type=task_type,
                webhook=webhook,
            )
            content = _task_content(result)
            # Sibling of update_task (rule 16). Same read-back, on the one-off
            # ENDPOINT, because the run-scoped path 404s for a task that belongs
            # to no run.
            if _write_needs_read_back(summary=summary, top_secret=top_secret) and content:
                content.update(_task_after_write(sdk, org_id, None, task_id))
            if deadline is not None and content:
                _format_local_deadline(content, deadline, effective_timezone, utc_fallback)
            return ToolResult(content=content, structured_content=None)

    @mcp.tool(
        name="complete_standalone_task",
        description="""Mark a standalone (one-off) task as complete. REQUIRED: 'task_id'.

Use THIS tool (not complete_task) for a task created via create_standalone_task:
one that has no run_id you already know. It works whether or not the task turns out
to be linked to a process or a hidden container run (from
separate_task_for_each_assignee fan-out creation): it looks the task up first and
routes the request correctly either way, so you never need to resolve run_id
yourself.

APPROVAL TASKS need is_approved, same rule as complete_task:
  task_type="approval" -> MUST pass is_approved=True or is_approved=False
  any other task_type  -> do NOT pass is_approved (ignored)
  is_approved=False is REFUSED on an expiring task (would record it as EXPIRED
  instead of ACKNOWLEDGED).

CORRECT usage:
  complete_standalone_task(task_id="...")                    # regular task
  complete_standalone_task(task_id="...", is_approved=True)  # approve an approval task
""",
        tags={"tasks", "standalone", "workflow", "write", "lifecycle"},
        annotations=ToolAnnotations(
            title="Complete a standalone task",
            readOnlyHint=False,
            destructiveHint=False,
            # NOT idempotent — same reasoning as complete_task: TaskService::complete()
            # / OneOffTaskService::markTaskComplete() re-fire webhooks/notifications on
            # a repeat call even though status is unchanged.
            idempotentHint=False,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("complete_standalone_task")
    @handle_tallyfy_errors("complete standalone task")
    def complete_standalone_task(
        task_id: TaskId,
        is_approved: OptionalBool = None,
        override_user: OptionalInt = None,
    ) -> ToolResult:
        """
        Mark a standalone (one-off) task as complete.

        Args:
            task_id: Standalone task ID to complete (REQUIRED - 32-character hex string)
            is_approved: Approval decision, honored ONLY for approval-type tasks
                (True = approve, False = reject). Ignored for task/email tasks. For
                an expiring task, is_approved=False is REFUSED because api-v2 would
                record it as EXPIRED instead of ACKNOWLEDGED; complete expiring tasks
                without is_approved.
            override_user: Optional numeric user ID to record as the completing user

        Returns:
            Updated task object with completed status
        """
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            task = sdk.tasks.get_standalone_task(org_id, task_id)
            run_id = task.run_id
            task_type = task.task_type
            forwarded_is_approved = _resolve_forwarded_is_approved(task_type, is_approved)

            if run_id:
                # Linked to a real process, or a hidden shell run from fan-out
                # creation (#747) — the org-scoped completed-tasks endpoint
                # resolves Task::whereNull('run_id') and would 404. Dispatch to
                # the run-scoped pair the caller would otherwise have had to
                # know run_id to reach.
                response = sdk.tasks.complete_task(
                    org_id, run_id, task_id,
                    is_approved=forwarded_is_approved,
                    override_user=override_user,
                )
                return ToolResult(
                    content=_task_content(response),
                    structured_content=None
                )

            result = sdk.tasks.complete_standalone_task(
                org_id, task_id,
                is_approved=forwarded_is_approved,
                override_user=override_user,
            )
            return ToolResult(
                content=_task_content(result),
                structured_content=None
            )

    @mcp.tool(
        name="reopen_standalone_task",
        description="""Reopen a previously completed standalone (one-off) task. REQUIRED: 'task_id' and 'reason' (string explanation for reopening).

Use THIS tool (not reopen_task) for a task created via create_standalone_task:
one that has no run_id you already know. Same dispatch behavior as
complete_standalone_task: it looks the task up first and routes correctly whether
or not it turns out to be linked to a process or a hidden container run.

⚠️ MANDATORY `reason` PARAMETER:
  - The `reason` parameter is REQUIRED (not optional). Empty/whitespace-only strings raise ToolError.
  - It mirrors the native Tallyfy UI, which requires a reason before reopening.
  - The reason is automatically posted as a comment on the task for audit trail purposes.
  - YOU MUST ASK THE USER for the reason before calling this tool. Do NOT invent, assume, or fabricate a reason.

CORRECT usage:
  reopen_standalone_task(task_id="def...", reason="Incorrect completion, needs review")

WRONG usage (will fail or create a misleading audit):
  reopen_standalone_task(task_id="def...")            # MISSING reason -> ToolError
  reopen_standalone_task(task_id="def...", reason="") # EMPTY reason -> ToolError
""",
        tags={"tasks", "standalone", "workflow", "write", "lifecycle"},
        annotations=ToolAnnotations(
            title="Reopen a standalone task",
            readOnlyHint=False,
            destructiveHint=False,
            # NOT idempotent: every call posts `reason` as a NEW audit comment,
            # same as reopen_task.
            idempotentHint=False,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("reopen_standalone_task")
    @handle_tallyfy_errors("reopen standalone task")
    def reopen_standalone_task(task_id: TaskId, reason: str) -> ToolResult:
        """
        Reopen a previously completed standalone (one-off) task.

        Args:
            task_id: Standalone task ID to reopen (REQUIRED - 32-character hex string)
            reason: Why the task is being reopened (REQUIRED). Posted as a comment on the task for audit trail.

        Returns:
            Updated task object with reopened status
        """
        if not reason.strip():
            raise Refusal(
                "reason is required. The native Tallyfy UI requires a reason "
                "before reopening a task. Please provide an explanation."
            )
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            task = sdk.tasks.get_standalone_task(org_id, task_id)
            run_id = task.run_id

            if run_id:
                response = sdk.tasks.reopen_task(org_id, run_id, task_id)
                sdk.threads.add_task_comment(org_id, task_id, reason.strip())
                return ToolResult(
                    content=_task_content(response),
                    structured_content=None
                )

            result = sdk.tasks.reopen_standalone_task(org_id, task_id)
            sdk.threads.add_task_comment(org_id, task_id, reason.strip())
            return ToolResult(
                content=_task_content(result),
                structured_content=None
            )

    @mcp.tool(
        name="delete_standalone_task",
        description="""Permanently delete a standalone (one-off) task. REQUIRED: 'task_id'.

This cannot be undone. The task, its form fields and their answers are removed,
and Tallyfy has no restore for a deleted task. Confirm with the user before
calling it. Use it to clean up a task made with create_standalone_task, for
example one created for testing.

A task inside a process is NOT deleted this way, and neither is a one-off task
linked to a process (any task with a run_id, including the tasks
separate_task_for_each_assignee creates). The tool reads the task first and
refuses those before anything is deleted.

Tallyfy can refuse the delete with a permission error when the caller is
neither an administrator nor the member who created the task.

CORRECT usage:
  delete_standalone_task(task_id="...")
""",
        tags={"tasks", "standalone", "write", "delete"},
        annotations=ToolAnnotations(
            title="Delete a standalone task",
            readOnlyHint=False,
            destructiveHint=True,
            # A repeat call finds nothing to delete and answers not found, so
            # it changes nothing further, the same as delete_tag.
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("delete_standalone_task")
    @handle_tallyfy_errors("delete standalone task")
    def delete_standalone_task(task_id: TaskId) -> ToolResult:
        """
        Permanently delete a standalone (one-off) task (tallyfy/mcp#1090).

        api-v2 has two DELETE routes for a one-off task. The bare
        ``DELETE organizations/{org}/tasks/{id}`` is
        OneOffTasksController::destroy, documented "Archive One-Off Task":
        OneOffTaskService::destroy archives the task and ``PUT .../restore``
        brings it back. ``DELETE .../tasks/{id}/delete`` is
        OneOffTasksController::delete, documented "Delete a Task. Cannot be
        undone": OneOffTasksRepository::delete force-deletes the task, its
        form fields and their answers. The SDK's
        ``tasks.delete_standalone_task`` is an alias of
        ``archive_standalone_task`` and calls the archive route; this tool
        calls ``tasks.permanently_delete_standalone_task``, which calls the
        permanent one (tallyfy/sdk#149).

        The archive route refuses a task with a run_id ("Cannot delete linked
        tasks.") and the permanent route checks nothing of the kind, so the
        refusal is made here, before any write.

        Args:
            task_id: Standalone task ID (REQUIRED - 32-character hex string)

        Returns:
            {"deleted": True, "task_id": task_id}
        """
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            task = sdk.tasks.get_standalone_task(org_id, task_id)
            run_id = task.run_id
            if run_id:
                raise Refusal(
                    f"Task {task_id} belongs to process {run_id}, so it was not "
                    "deleted. delete_standalone_task deletes only a standalone "
                    "task that is not part of a process."
                )
            sdk.tasks.permanently_delete_standalone_task(org_id, task_id)
            return ToolResult(
                content={"deleted": True, "task_id": task_id},
                structured_content=None
            )

    @mcp.tool(
        name="complete_kickoff_form",
        description="Complete a process kickoff form to mark it as submitted. REQUIRED: 'run_id' (32-char hex process ID).",
        tags={"tasks", "kickoff", "write"},
        annotations=ToolAnnotations(
            title="Complete kickoff form",
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("complete_kickoff_form")
    @handle_tallyfy_errors("complete kickoff form")
    def complete_kickoff_form(run_id: ProcessId) -> ToolResult:
        """
        Complete a process kickoff form.

        Args:
            run_id: Process (run) ID (REQUIRED - 32-character hex string)

        Returns:
            Updated process object
        """
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            result = sdk.tasks.complete_kickoff_form(org_id, run_id)
            return ToolResult(
                content=serialize_dataclass(result) if result else {},
                structured_content=None
            )

    @mcp.tool(
        name="get_guest_tasks",
        description="""Get all tasks assigned to a specific guest (external user).

IDENTIFICATION: Provide guest_id or guest_email.

CORRECT usage:
- get_guest_tasks(guest_id="MITxZa1z2f5d81bb53f1da7c7fa95a2cfec5cbc2"): the guest_id of get_guest, not the number a guest list gives as 'id'
- get_guest_tasks(guest_email="guest@example.com"): looks the guest up first

Tallyfy keeps the guest_id of some guests back. By email you still get their tasks, but only those assigned to them directly that you may see. The answer's 'note' says so. status=stalled is refused for them.

WRONG usage (will fail):
- get_guest_tasks(): NO! Must provide at least one identifier

For org member tasks, use get_user_tasks() instead.
For the current user's ACTIVE tasks, use get_my_tasks() (no identifier needed).

IMPORTANT: Tallyfy has no "urgent" or "priority" field. No task ever carries
status="overdue" or status="hasproblem"; those are query-side filter values only.
A task's status is one of: not-started, in-progress, auto-skipped, completed.
For problem tasks read the problem field. For overdue tasks pass status="overdue", and
status="stalled" for those in a process that has gone quiet. In a list you already have, a
task is overdue when its deadline has passed and its status is not-started or in-progress.

Each task's 'description' is a short plain text preview.
With status=stalled a task has the HTML 'summary' in its place.
For its form fields and full text use get_task(task_id=..., run_id=...).

PAGINATION: Returns 20 tasks per page. For the next page pass meta.next_cursor as 'cursor', leave 'page_offset' out and keep the other arguments. It is one quick step however long the list is, and the last page has none. meta.total_pages shows total page count, or null when Tallyfy could not count. page=N opens any page. A page far down the list takes longer that way, so narrow a long list with 'status'. status=stalled gives no cursor: use page=2, page=3, etc. there.""",
        tags={"tasks", "workflow", "read-only", "guests"},
        annotations=ToolAnnotations(
            title="Get guest tasks",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("get_guest_tasks")
    @handle_tallyfy_errors("get guest tasks")
    def get_guest_tasks(
        guest_id: OptionalGuestId = None,
        guest_email: OptionalString = None,
        sort_by: OptionalString = "newest",
        status: OptionalString = "all",
        page: PageNumber = 1,
        page_offset: PageOffset = 0,
        cursor: PageCursor = None,
    ) -> ToolResult:
        """
        Get tasks assigned to the given guest in the organization.

        Args:
            guest_id: Unique guest identifier string (optional — provide this OR guest_email)
            guest_email: Guest's email address for automatic ID lookup (optional)
            sort_by: "newest" (default), "completed_newest", "deadline", "problems",
                "delayed", "position", "started_at", "status" or "title". A
                leading "-" gives descending order. Any other value gives the
                newest first. With "stalled" in status use only these values,
                and "-delayed" gives the order of "delayed".
            status: Filter by status, e.g. "all", "active", "complete" (default: "all")
            page: Page number to fetch (1-based, default: 1).
            cursor: meta.next_cursor of the answer before, in place of page and page_offset.

        Returns:
            Dict with 'data' (list of tasks) and 'meta' (pagination info), and a
            'note' for a guest whose code the API does not give.
        """
        if guest_id is None and not guest_email:
            raise Refusal(
                "At least one of 'guest_id' or 'guest_email' must be provided."
            )
        if guest_id is not None:
            # The SDK makes the same check later, and its ValueError would count as a bug of ours (#2052).
            try:
                validate_id(guest_id, "guest_id")
            except ValueError as error:
                raise Refusal(f"{error} It is the guest_id that get_guest gives. For a mail address use guest_email.")
        status = _normalize_task_status_filter(status) or "all"

        api_key, org_id = get_authenticated_credentials()

        guest: Optional[Guest] = None
        if guest_id is None:
            # find_guests raises naming every email it could not resolve
            # (#1290), so the old "if not resolved_ids" branch was unreachable.
            guest = find_guests(api_key, org_id, [guest_email])[0]
            guest_id = guest.guest_id

        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            if "stalled" in status.split(","):
                # The old list has page numbers and gives no cursor.
                if cursor:
                    raise cursor_refused()
                if guest_id is None:
                    raise Refusal(
                        f"status=stalled is not available for the guest '{guest_email}'. It is read from the "
                        "guest's own page, and Tallyfy does not open that page for you. Use another status."
                    )
                # Not query_guest_tasks: an API without the "stalled" state refuses the
                # query, and this tool has no fallback.
                content = fetch_single_page(
                    sdk.users.get_guest_tasks, org_id, guest_id,
                    page=page, page_offset=page_offset or 0,
                    compact_fields=["step", "run", "taskdata"],
                    sort_by=sort_by,
                    status=status,
                )
            else:
                query = partial(sdk.query_guest_tasks, org_id, guest_id)
                filter_ = task_status_filter(status)
                if guest and guest_id is None:
                    # No code for the guest's own page, so the organization's tasks assigned to them.
                    query = partial(sdk.query_tasks, org_id)
                    filter_ = tasks_of_guest(guest.id, filter_)
                content = query_listing(
                    query,
                    columns=GUEST_TASK_COLUMNS,
                    row=guest_task_row,
                    sort=guest_task_sort(sort_by),
                    filter_=filter_,
                    page=page, page_offset=page_offset, cursor=cursor, whose=guest_id or "",
                    note=GUEST_WITHOUT_CODE_NOTE if guest_id is None else None,
                )
            return ToolResult(content=content, structured_content=None)