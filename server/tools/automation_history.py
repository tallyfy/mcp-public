"""
Automation History tools (tallyfy/mcp#1437)

``explain_step_visibility`` answers "why is this step shown, or hidden, in my
running process?" from what Tallyfy RECORDED, not from a reading of the
template as it is today.

Where each fact comes from, all measured on staging 2026-09-29:

* **The rules.** ``GET runs/{run}?with=checklist`` returns ``$run->checklist``,
  the template VERSION row the process launched from (``Run::checklist()`` is
  ``belongsTo(Checklist)->withTrashed()``), with its ``automated_actions``. A
  plain ``GET checklists/{id}`` resolves the id as a timeline and answers with
  the CURRENT version, so it would describe rules this process never ran. On a
  staging run launched before a rule was added, the run include carried one
  automation and the template read carried two.
* **The checks.** api-v2's ``AutomationExecutionActivity`` writes one activity
  feed row per rule evaluation: ``type`` ``execution`` and ``verb`` ``executed``
  or ``execution_fail``. ``audit_state`` holds the automation id, its alias,
  each condition with the value it expects and ``isMet``, and the actions it
  took keyed by task id. The feed is asked for those rows only
  (``type=execution``, tallyfy/api-v2#10997); an API that refuses the filter is
  asked for the whole feed, and the rows are picked out here (tallyfy/mcp#1936).
  Its default sort is newest first, so a page cap drops the OLDEST checks. The
  tool reports the latest check of each rule among the rows it read, and when
  the rule last fired if that check did not fire. A rule last checked before
  those rows looks like one never checked, so the answer says when the cap was
  hit, and claims no more than those rows show (tallyfy/mcp#1932).
* **Checks after a firing.** With tallyfy/api-v2#10434 a show or hide rule that
  fired is checked again when an answer changes. When it no longer holds, the
  row's ``audit_state`` says what was undone (``reversed``) or left as it was
  (``kept``, with the reason), keyed by task id as ``actions`` is.
* **Checks the reader does not get.** The feed leaves out a check that names a
  top secret task the reader may not see (``hideTopSecretTasksTheMemberMayNotSee``
  in ``ActivityFeedRepository``), and does not say so. So a rule without a check
  is never called unchecked: the answer says no check was found that this
  account may see, in the same words whether or not one was left out. A check
  that fired names the tasks it changed, and one that did not fire names none of
  them. So for a rule that acts on a step with no task here, a check that did not
  fire does not show that it never fired, and the answer uses the same words.
* **The steps.** ``POST tasks/query`` with ``process eq <run>`` lists the
  hidden tasks too (``status: auto-skipped``), and only the tasks the caller may
  see. A row names its step by alias, and an automation names its target by step
  id, so ``match_tasks_to_steps`` turns one into the other. Both stay the same
  across the versions of a template. It read ``GET runs/{run}/tasks``, which
  carries the step id and every form answer, until tallyfy/mcp#1929.

Two things the record does NOT hold, and the tool says so rather than guessing:

* the value a condition actually read, only the value it expected and whether
  it was met. For a kick-off field the answer as it reads NOW is reported
  beside it, labelled as such;
* the automatic hide at launch. ``ApplyRulesWithPrerunConditions`` hides every
  step a show action targets when the process is created, on Pro plans and
  trials, and writes no row for it. So a hidden step with a show rule is
  explained from the launched version's show rules.

``find_open_tasks_for_step`` (tallyfy/mcp#1438) answers the question that comes
after an assignee rule changes: which processes already running still hold that
step open, who has it now, and could an old rule still move it. Read on api-v2
``origin/master`` 86687df3 and ``origin/production`` 0e89c240 on 2026-10-06:

* ``template eq`` on ``POST runs/query`` filters on ``runs.blueprint_timeline``,
  as ``GET runs?checklist_id=`` did until tallyfy/mcp#1929, so it returns
  processes launched from EVERY version of the template.
* A step's id and its alias stay the same across versions, and a task keeps the
  alias of its step, so ``step eq <alias>`` on ``POST tasks/query`` finds the
  step's task in a process of any version. The tasks come in a second read,
  100 processes a call, because a process row does not hold them.
* Launching freezes the version (``core.run_starting``), so a rule edited today
  lives in a new version and never reaches a running process.
* ``Task\\ApplyRules`` and ``ApplyRulesWithPrerunConditions`` skip an automation
  that already executed in the process (``automation_executions``), so a rule
  fires at most once per process. One that has not fired can still fire on a
  later completion and, if the task is still open, set its assignees
  (``BaseAction::applyAssignmentActionOnTarget``).
* The feed filter ``type=execution&verb=executed`` exists on api-v2 master since
  c2727ed4 (#11092) and on production too (read at 31926bf0 on 2026-12-23).
  Where it does not, the API answers 422 and the tool falls back to paging the
  whole feed. Either read stops when the call's time budget runs
  out, and that process is then reported as not checked (tallyfy/mcp#1520).
* The feed leaves out a check that names a top secret task the caller may not
  see, unless the caller is an administrator. So for anyone else a rule with no
  executed row may have fired, and the answer says only that no such check was
  found (tallyfy/mcp#2005).
"""

import logging
import time
from datetime import datetime, timezone
from functools import partial
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from fastmcp.exceptions import ToolError
from fastmcp.tools import ToolResult
from mcp.types import ToolAnnotations
from tallyfy import TallyfyError, TallyfyUnexpectedResponseError
from tallyfy.models import TaskQueryRow

from metrics import track_tool_execution
from utils.auth_context import TALLYFY_API_BASE_URL, get_authenticated_credentials
from utils.fastmcp_errors import (
    Fault,
    Refusal,
    _is_login_problem_403,
    handle_tallyfy_errors,
    report_failed_part,
)
from utils.fastmcp_types import (
    GenericDict,
    OptionalTaskId,
    ProcessId,
    StepId,
    TemplateId,
)
from utils.query_engine import all_of, exact_count, member_id
from utils.query_lists import all_rows, assignees_by_kind, rows_by_id, where
from utils.response_sanitizer import sanitize_for_user_text
from utils.sdk_client import TallyfySDK
from utils.sdk_reads import required_list
from utils.sdk_serializer import (
    _largest_prefix_that_fits,
    compact_dict_list_field,
    model_document,
)

logger = logging.getLogger(__name__)

# Measured on staging 2026-09-29: a per_page=100 read of a 122-row run feed
# answered 100 rows and total_pages 2.
PAGE_SIZE = 100

# Bounds on how much one call reads: 2,000 feed rows and 1,000 tasks. Where the
# feed is asked for rule checks only, those are 2,000 rule checks. The feed
# is newest first, so hitting its cap loses the oldest checks. An answer says
# when either cap was hit. A task past the task cap that the caller asks about
# is read by itself (``read_asked_task``).
MAX_FEED_PAGES = 20
MAX_TASK_PAGES = 10

HIDDEN_STATUS = "auto-skipped"

NO_EVALUATION = "no evaluation recorded"
EVALUATIONS_RECORDED = "evaluations recorded"

# Where a check was looked for and not found. The feed does not say that it left out a check
# this account may not see, and a read that stopped at MAX_FEED_PAGES did not reach the rest.
THIS_ACCOUNT_MAY_SEE = "that this account may see"
IN_THE_ENTRIES_READ = "in the entries that were read"

# When a rule last fired, where only a later check shows that it did.
BEFORE_ITS_LATEST_CHECK = "before its latest check"

# Why a check did not show or hide a step (``BaseAction::KEPT_*``).
_KEPT_BECAUSE = {
    "work_started": "work on it has started",
    "other_automation": "another automation still shows or hides it",
}
# The third reason is about a deadline, and the same check can show or hide the step.
_KEPT_DEADLINE = "deadline_set_by_hand"

# What undoing a show or a hide did to the step.
_UNDONE_BY = {"undo show": "hid the step again", "undo hide": "showed the step again"}

# How the record names a condition's subject, in the words a person uses.
_SUBJECT_KINDS = {
    "task": "step",
    "step": "step",
    "prerun": "kick-off field",
    "capture": "step form field",
    "field": "step form field",
}

# Field types whose answer is picked from a list, so an expected value that no
# option can satisfy can never match.
_CHOICE_FIELD_TYPES = frozenset({"dropdown", "radio", "multiselect"})

# Operations that compare the WHOLE answer against the statement, so the
# statement has to be a whole option. Raw names as the template stores them,
# and the spellings api-v2's ProcessRuleLog writes into the record.
_EQUALITY_OPERATIONS = frozenset({
    "equals", "not_equals", "equals_any",
    "is", "is not", "is any of",
})

# Operations api-v2 matches by SUBSTRING: SimpleValueCapture::contains and
# MultiValueCapture::contains call stripos, so "IT equipment" matches the option
# "There is IT equipment and/or software ...". A statement fails here only when
# it is inside no option at all (tallyfy/mcp#1493). ProcessRuleLog writes
# not_contains as "does not contain". is_empty and is_not_empty carry no
# statement, and the numeric operations compare a number, so neither set has them.
_SUBSTRING_OPERATIONS = frozenset({"contains", "not_contains", "does not contain"})

# A step condition's statement is a time clause ("any_time", "on-time",
# "early_24", "late_24"), not a value to show next to the step name.
_TIME_CLAUSES = frozenset({"any_time", "on-time", "on_time", "early_24", "late_24"})

LIMITS = [
    "The record keeps each condition's expected value and whether it was met, "
    "not the value that was read at the time.",
    "Hiding a step at launch because a show rule targets it writes no record.",
]

MAY_MISS_A_FIRING = (
    "Tallyfy leaves out a check that names a task this account may not see, and does not say so. A "
    "rule that acts on a step with no task listed here may have fired in such a check."
)

TASKS_NOT_LISTED = (
    "Tallyfy listed none of this process's tasks for this account, so its steps are not counted, "
    "and a rule may show a step by its step id or leave its name out. An account can be allowed "
    "to open a process and not to list its tasks, such as a Tallyfy support user who is not an "
    "administrator of the organization, on a process with a read limit. A process that has no "
    "task looks the same."
)


# ---------------------------------------------------------------------------
# Small readers
# ---------------------------------------------------------------------------

def _first(value: Any) -> Any:
    """Activity feed columns arrive as one-element lists (``verb: ["executed"]``)."""
    if isinstance(value, list):
        return value[0] if value else None
    return value


def _iso(timestamp: Any) -> Optional[str]:
    """Feed rows say ``2026-09-29 21:00:21`` in UTC; runs say ``...T21:00:16Z``."""
    if not isinstance(timestamp, str) or not timestamp:
        return None
    text = timestamp.strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S.%fZ"):
        try:
            parsed = datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        return parsed.strftime("%Y-%m-%dT%H:%M:%SZ")
    return text


def _readable_time(iso_timestamp: Optional[str]) -> str:
    if not iso_timestamp:
        return "an unrecorded time"
    return iso_timestamp.replace("T", " ").replace("Z", " UTC")


def _clean_name(name: Any) -> Any:
    """Process names built from a name format carry U+FEFF between the parts."""
    if not isinstance(name, str):
        return name
    return " ".join(name.replace("\ufeff", " ").split())


def _unwrap(value: Any) -> Any:
    """A Fractal include arrives as ``{"data": ...}``."""
    if isinstance(value, dict) and "data" in value and len(value) <= 2:
        return value.get("data")
    return value


def _answer_text(value: Any) -> Any:
    """A kick-off answer as a person would read it, or None when it is not simple."""
    if value is None or value == "" or value == []:
        return None
    if isinstance(value, list):
        texts = [
            item.get("text") if isinstance(item, dict) else item
            for item in value
        ]
        texts = [t for t in texts if isinstance(t, (str, int, float)) and t != ""]
        return texts or None
    if isinstance(value, dict):
        text = value.get("text")
        return text if isinstance(text, (str, int, float)) else None
    if isinstance(value, (str, int, float, bool)):
        text = str(value)
        return text if len(text) <= 200 else text[:200] + "..."
    return None


# ---------------------------------------------------------------------------
# API reads
# ---------------------------------------------------------------------------

def read_run_with_version(sdk, org_id: str, process_id: str) -> Dict[str, Any]:
    """The process, with the template version it launched from as ``checklist``.

    ``checklist.steps`` rather than ``checklist``: the nested include carries each
    step's title and its form fields, so a rule on a step form field can be named
    and its expected value checked against that field's options. Measured on
    staging 2026-09-29 for a 33-step template: 0.5 s against 0.35 s.

    Read through ``tasks.get_process`` and turned into plain dicts of the SDK's
    typed fields (``model_document``), so the logic below reads the same keys it
    read off api-v2's body (tallyfy/mcp#1545).
    """
    try:
        process = sdk.tasks.get_process(org_id, process_id, with_="checklist.steps")
    except TallyfyError as exc:
        if getattr(exc, "status_code", None) == 404:
            raise Refusal(
                f"No process with id {process_id} was found in this organization. "
                "A process id is the 32-character id of a running process, not a "
                "template id or a task id."
            )
        raise
    run = model_document(process)
    if not isinstance(run, dict) or not run.get("id"):
        raise Fault(f"No process with id {process_id} was found in this organization.")
    version = run.get("checklist")
    if isinstance(version, dict):
        # A retired version comes back without its steps, so None reads as []
        # here and build_explanation says so in its limits.
        steps = version.get("steps")
        version["steps"] = steps if isinstance(steps, list) else []
        run["checklist"] = version
    else:
        run["checklist"] = None
    return run


class OutOfTime(Exception):
    """The call's time budget ran out before the next page of a read.

    Raised rather than returned, so a caller cannot mistake a read the clock
    cut short for one that reached the end or the page cap.
    """


def _read_pages(fetch: Callable[[int], Any], what: str, max_pages: int,
                deadline: Optional[float] = None) -> Tuple[List[dict], bool]:
    """Every row of a paginated read, and whether the read was complete.

    ``fetch(page)`` is one public SDK call for that page, asking for
    ``PAGE_SIZE`` rows, that returns a page object with ``data`` (models) and
    ``meta`` (``PaginationMeta``). Each row comes back as ``model_document``.

    A page without ``meta.total_pages`` cannot say whether another follows, so
    it raises ``TallyfyUnexpectedResponseError`` (``upstream_error``) rather
    than being read as the last page; until SDK 4.0 such a page ended the read
    and called it complete (tallyfy/mcp#1545). ``get_activity_feed`` already
    refuses one itself.

    With ``deadline`` (a ``time.monotonic()`` value), no page is requested once
    it has passed; ``OutOfTime`` is raised instead (tallyfy/mcp#1520).
    """
    rows: List[dict] = []
    page = 1
    while True:
        if deadline is not None and time.monotonic() >= deadline:
            raise OutOfTime(what)
        result = fetch(page)
        rows.extend(r for r in (model_document(item) for item in result.data) if isinstance(r, dict))
        meta = result.meta
        total_pages = getattr(meta, "total_pages", None)
        if not isinstance(total_pages, int):
            raise TallyfyUnexpectedResponseError(
                f"Page {page} of {what} came back without a page count, so whether "
                f"more pages exist cannot be told."
            )
        if page >= total_pages:
            return rows, True
        if page >= max_pages:
            return rows, False
        page += 1


def read_run_tasks(sdk, org_id: str, run: Dict[str, Any]) -> Tuple[List[dict], bool]:
    """Every task in the run the caller may see, hidden ones included, and
    whether all were read. ``match_tasks_to_steps`` adds each one's ``step_id``."""
    conditions = [where("process", "eq", run["id"])]
    if run.get("archived_at"):
        # An archived process lists its tasks only when archived ones are asked for.
        conditions.append(where("archived", "eq", True))
    rows, complete = all_rows(
        partial(sdk.query_tasks, org_id),
        max_pages=MAX_TASK_PAGES,
        columns=["title", "status", "step", "is_oneoff_task"],
        sort=[{"column": "position", "dir": "asc"}],
        filter_=all_of(conditions),
    )
    return [
        {
            "id": row.id,
            "title": row.title,
            "status": row.status,
            # A one-off task can carry an alias of its own, which is no step's.
            "step_alias": None if row.is_oneoff_task else row.step,
            "step_id": None,
        }
        for row in rows
    ], complete


def _task_refused(task_id: str, process_id: str) -> ToolError:
    """For a task that is not in the whole list, and for one that api-v2 will not give alone.
    Neither says whether the task is in another process or hidden from this account."""
    return Refusal(
        f"Task {task_id} could not be read. It is not in process {process_id}, or this account "
        "may not see it. get_tasks_for_process lists the tasks in a process."
    )


def read_asked_task(sdk, org_id: str, process_id: str, task_id: str) -> dict:
    """One task by itself, as ``read_run_tasks`` returns it and with its ``step_id``.

    For a task the caller asks about that the list does not show, though it can
    still be in the process: the list stopped at its cap, or it holds nothing.
    api-v2 lets a Tallyfy support user open any process and read a task in it
    (``RunAccess``). It lists the tasks of a process with a read limit only for
    administrators, its owner, the person who started it, the people the limit
    names and anyone with a task in it that is not hidden (``TaskVisibility``).
    """
    try:
        task = sdk.tasks.get_task(org_id, process_id, task_id)
    except TallyfyError as exc:
        status = getattr(exc, "status_code", None)
        if status not in (403, 404) or (status == 403 and _is_login_problem_403(exc)):
            raise
        raise _task_refused(task_id, process_id)
    return {
        "id": task.id,
        "title": task.title,
        "status": task.status,
        "step_alias": None if task.is_oneoff_task else task.alias,
        "step_id": None if task.is_oneoff_task else task.step_id,
    }


#: Tasks read one at a time to learn their step, per call of explain_step_visibility.
MAX_SINGLE_TASK_READS = 10


def match_tasks_to_steps(sdk, org_id: str, run: Dict[str, Any], tasks: List[dict],
                         task_id: Optional[str]) -> int:
    """Put each task's ``step_id`` on it, and count the steps in the answer that match no task.

    The aliases come from the launched version's steps. A retired version comes
    back without them, so they come from the template as it is now, in one more
    read. That does not have a step deleted since then, and a caller who may
    not read the template gets no step at all. Reading one task by itself gives
    its step id, so tasks are then read that way, the one the caller asked
    about first, until every step in the answer is found.
    """
    version = run.get("checklist") or {}
    missing = _steps_in_the_answer(version, task_id)
    steps = version.get("steps") or []
    if missing and not steps:
        steps = _steps_of_current_version(sdk, org_id, run)
    step_ids = {s["alias"]: s.get("id") for s in steps if s.get("alias")}
    missing -= set(step_ids.values())
    for task in tasks:
        # read_asked_task already gave its task the step id.
        task["step_id"] = task["step_id"] or step_ids.get(task["step_alias"])
    missing -= {task["step_id"] for task in tasks}

    unknown = [t for t in tasks if t["step_alias"] and not t["step_id"]]
    unknown.sort(key=lambda t: t["id"] != task_id)
    for task in unknown[:MAX_SINGLE_TASK_READS]:
        if missing or task["id"] == task_id:
            task["step_id"] = sdk.tasks.get_task(org_id, run["id"], task["id"]).step_id
            missing.discard(task["step_id"])
    # When every task's step is known, a step still missing has no task in this process.
    return len(missing) if any(not t["step_id"] for t in unknown) else 0


def _steps_in_the_answer(version: Dict[str, Any], task_id: Optional[str]) -> Set[str]:
    """The ids of the steps the rules act on. The answer about one task also names the
    steps in the conditions of a rule that was never checked, so then those too."""
    rules = [rule for rule in version.get("automated_actions") or [] if isinstance(rule, dict)]
    steps = {
        action.get("target_step_id")
        for rule in rules for action in rule.get("then_actions") or [] if isinstance(action, dict)
    }
    if task_id:
        steps |= {
            condition.get("conditionable_id")
            for rule in rules for condition in rule.get("conditions") or []
            if isinstance(condition, dict)
            and str(condition.get("conditionable_type") or "").lower() == "step"
        }
    return {step for step in steps if step}


def _steps_of_current_version(sdk, org_id: str, run: Dict[str, Any]) -> List[dict]:
    """The steps of the template as it is now, or none when the caller may not
    read it or it is deleted. The rules are still explained without them."""
    try:
        template = sdk.templates.get_template(org_id, template_id=run.get("checklist_id"), with_="steps")
    except TallyfyError as exc:
        if getattr(exc, "status_code", None) not in (403, 404):
            raise
        logger.info("Could not read the current steps of template %s: %s", run.get("checklist_id"), exc)
        return []
    steps = (model_document(template) or {}).get("steps") if template is not None else None
    return [s for s in steps or [] if isinstance(s, dict)]


def _read_feed(sdk, org_id: str, process_id: str, deadline: Optional[float] = None,
               **filters: Any) -> Tuple[List[dict], bool]:
    """The run's activity feed, newest first, and whether all of it was read.

    ``filters`` go to ``get_activity_feed``. The feed's own total is not passed
    on: with tallyfy/api-v2#11920 the API counts only a few pages past the page
    asked for, so it is not the number of entries. With ``deadline``, raises
    ``OutOfTime`` rather than read a page after it.
    """
    return _read_pages(
        lambda page: sdk.activity_feeds.get_activity_feed(
            org_id, entity_type="run", entity_id=process_id, page=page, per_page=PAGE_SIZE, **filters,
        ),
        f"the activity feed of process {process_id}",
        MAX_FEED_PAGES,
        deadline,
    )


def read_automation_checks(sdk, org_id: str, process_id: str) -> Tuple[List[dict], bool]:
    """The run's rule checks, and whether all of them were read.

    The feed is asked for rule checks only. When the API refuses that with a
    4xx, the whole feed is read instead, so the answer, or the error, is the one
    that read gives. A 429 refuses the pace and not the filter, so it is raised.
    """
    try:
        rows, complete = _read_feed(sdk, org_id, process_id, type_="execution")
    except TallyfyError as exc:
        status = getattr(exc, "status_code", None) or 0
        if not 400 <= status < 500 or status == 429:
            raise
        logger.info("The rule checks of process %s were refused, reading its whole feed: %s", process_id, exc)
        rows, complete = _read_feed(sdk, org_id, process_id)
    checks = [
        r for r in rows
        if _first(r.get("type")) == "execution"
        and isinstance(r.get("audit_state"), dict)
        and r["audit_state"].get("automation_id")
        and r.get("auditable_id") in (None, process_id)
    ]
    return checks, complete


# ---------------------------------------------------------------------------
# Building the answer
# ---------------------------------------------------------------------------

def latest_checks(checks: List[dict]) -> Dict[str, Dict[str, Any]]:
    """The newest evaluation of each automation, how often each was checked, and the
    newest one in which it fired."""
    ordered = sorted(
        checks,
        key=lambda r: (_iso(r.get("created_at")) or "", r.get("id") or 0),
    )
    latest: Dict[str, Dict[str, Any]] = {}
    for row in ordered:
        automation_id = row["audit_state"]["automation_id"]
        entry = latest.setdefault(automation_id, {"row": row, "count": 0, "fired": None})
        entry["row"] = row
        entry["count"] += 1
        if _executed(row):
            entry["fired"] = row
    return latest


def _executed(row: Dict[str, Any]) -> bool:
    return _first(row.get("verb")) == "executed"


class _Version:
    """The launched template version, indexed for lookups."""

    def __init__(self, run: Dict[str, Any], tasks: List[dict]):
        self.document = run.get("checklist") or {}
        automations = self.document.get("automated_actions") or []
        self.automations = [a for a in automations if isinstance(a, dict) and a.get("id")]
        self.by_id = {a["id"]: a for a in self.automations}
        prerun = _unwrap(self.document.get("prerun")) or []
        self.fields = {f["id"]: f for f in prerun if isinstance(f, dict) and f.get("id")}
        answers = run.get("prerun")
        self.answers = answers if isinstance(answers, dict) else {}
        steps = [s for s in self.document.get("steps") or [] if isinstance(s, dict)]
        self.step_titles = {s["id"]: s.get("title") for s in steps if s.get("id")}
        self.captures = {
            c["id"]: c
            for s in steps
            for c in (_unwrap(s.get("captures")) or [])
            if isinstance(c, dict) and c.get("id")
        }
        self.tasks = tasks
        self.task_by_step = {}
        for task in tasks:
            step_id = task.get("step_id")
            if step_id and step_id not in self.task_by_step:
                self.task_by_step[step_id] = task
        self.task_by_id = {t.get("id"): t for t in tasks if t.get("id")}

    def step_title(self, step_id: str) -> Optional[str]:
        task = self.task_by_step.get(step_id)
        if task and task.get("title"):
            return task.get("title")
        return self.step_titles.get(step_id)

    def field(self, kind: str, field_id: Any) -> Optional[Dict[str, Any]]:
        if kind == "prerun":
            return self.fields.get(field_id)
        if kind in ("capture", "field"):
            return self.captures.get(field_id)
        return None

    def targets(self, automation: Dict[str, Any]) -> List[Dict[str, Any]]:
        out = []
        for action in automation.get("then_actions") or []:
            if not isinstance(action, dict):
                continue
            target = action.get("target_step_id")
            entry: Dict[str, Any] = {
                "action": action.get("action_verb") or action.get("action_type"),
            }
            # The task id, not the step id, because it is what a follow-up call
            # for one step takes. A step with no task in this process keeps its
            # step id so the target is still identified.
            task = self.task_by_step.get(target)
            if task and task.get("id"):
                entry["task_id"] = task["id"]
            elif target:
                entry["step_id"] = target
            title = self.step_title(target) if target else None
            if title:
                entry["step_title"] = title
            out.append(entry)
        return out

    def verbs_on_step(self, automation: Dict[str, Any], step_id: str) -> List[str]:
        return [
            a.get("action_verb") or a.get("action_type")
            for a in automation.get("then_actions") or []
            if isinstance(a, dict) and a.get("target_step_id") == step_id
        ]

    def field_for(self, automation_id: str, kind: str, statement: Any, label: Any) -> Optional[Dict[str, Any]]:
        """The field a logged condition was about, when the version names exactly one.

        The record names a field by its LABEL, so it is matched back to the
        version's condition by kind, expected value and label together. Anything
        less than one clear match yields None and nothing is added.
        """
        automation = self.by_id.get(automation_id) or {}
        candidates = []
        for condition in automation.get("conditions") or []:
            if not isinstance(condition, dict):
                continue
            if (condition.get("conditionable_type") or "").lower() != kind:
                continue
            if condition.get("statement") != statement:
                continue
            field = self.field(kind, condition.get("conditionable_id"))
            if field and (label is None or field.get("label") == label):
                candidates.append(field)
        unique = {f["id"]: f for f in candidates}
        return next(iter(unique.values())) if len(unique) == 1 else None


def _option_texts(field: Dict[str, Any]) -> List[str]:
    return [
        str(o.get("text")) for o in field.get("options") or []
        if isinstance(o, dict) and o.get("text") not in (None, "")
    ]


def _is_substring_operation(operation: Any) -> bool:
    return str(operation or "").lower() in _SUBSTRING_OPERATIONS


def _missing_options(field: Dict[str, Any], operation: Any, statement: Any) -> List[str]:
    """Expected values no option of a choice field can satisfy.

    An equality operation needs the value to be a whole option. contains and
    not_contains need it inside at least one option, as api-v2's stripos does.
    Both compare ignoring case and the spaces around the value.
    """
    if (field.get("field_type") or "") not in _CHOICE_FIELD_TYPES:
        return []
    op = str(operation or "").lower()
    if op not in _EQUALITY_OPERATIONS and op not in _SUBSTRING_OPERATIONS:
        return []
    options = {t.strip().lower() for t in _option_texts(field)}
    if not options:
        return []
    substring = op in _SUBSTRING_OPERATIONS

    def offered(text: str) -> bool:
        if substring:
            return any(text in option for option in options)
        return text in options

    expected = statement if isinstance(statement, list) else [statement]
    return [
        str(e) for e in expected
        if isinstance(e, (str, int, float)) and str(e).strip()
        and not offered(str(e).strip().lower())
    ]


def _describe_logged_condition(rule: Dict[str, Any], automation_id: str, version: _Version) -> Dict[str, Any]:
    kind = str(rule.get("type") or "").lower()
    subject = rule.get("task_title") if kind in ("task", "step") else rule.get("field_label")
    condition: Dict[str, Any] = {
        "subject": subject,
        "subject_type": _SUBJECT_KINDS.get(kind, kind or None),
        "operation": rule.get("operation"),
    }
    statement = rule.get("statement")
    if statement is not None and not (kind in ("task", "step") and statement in _TIME_CLAUSES):
        condition["expected"] = statement
    elif kind in ("task", "step") and statement in _TIME_CLAUSES and statement != "any_time":
        condition["timing"] = statement
    if rule.get("logic"):
        condition["logic"] = rule.get("logic")
    met = rule.get("isMet")
    condition["met"] = met if isinstance(met, bool) else None

    if kind in ("capture", "field") and rule.get("task_title"):
        condition["on_step"] = rule.get("task_title")
    if kind in ("prerun", "capture", "field"):
        field = version.field_for(automation_id, "field" if kind == "field" else kind,
                                  statement, rule.get("field_label"))
        if field:
            if kind == "prerun":
                answer = _answer_text(version.answers.get(field["id"]))
                if answer is not None:
                    condition["current_answer"] = answer
            if _missing_options(field, rule.get("operation"), statement):
                condition["expected_value_is_not_an_option"] = True
                condition["field_options"] = _option_texts(field)[:15]
    return condition


def _describe_template_condition(condition: Dict[str, Any], version: _Version) -> Dict[str, Any]:
    """A condition read from the launched version, for a rule with no recorded check."""
    kind = str(condition.get("conditionable_type") or "").lower()
    target = condition.get("conditionable_id")
    field = version.field(kind, target)
    if kind == "step":
        subject = version.step_title(target)
    else:
        subject = (field or {}).get("label")
    described: Dict[str, Any] = {
        "subject_type": _SUBJECT_KINDS.get(kind, kind or None),
        "operation": condition.get("operation"),
    }
    if subject:
        described = {"subject": subject, **described}
    statement = condition.get("statement")
    if statement is not None and not (kind == "step" and statement in _TIME_CLAUSES):
        described["expected"] = statement
    if condition.get("logic"):
        described["logic"] = condition.get("logic")
    if field and _missing_options(field, condition.get("operation"), statement):
        described["expected_value_is_not_an_option"] = True
        described["field_options"] = _option_texts(field)[:15]
    return described


def _tasks_named(row: Dict[str, Any], key: str, version: _Version,
                 details: Callable[[Dict[str, Any]], Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The tasks under one key of the record: ``actions``, ``reversed`` or ``kept``."""
    named = row["audit_state"].get(key)
    if not isinstance(named, dict):
        return []
    out = []
    for task_id, recorded in named.items():
        if not isinstance(recorded, dict):
            continue
        entry: Dict[str, Any] = {"task_id": task_id, **details(recorded)}
        title = recorded.get("title") or (version.task_by_id.get(task_id) or {}).get("title")
        if title:
            entry["task_title"] = title
        out.append(entry)
    return out


def _actions_of(recorded: Dict[str, Any]) -> Dict[str, Any]:
    return {"actions": recorded.get("actions") or []}


def _reason_of(recorded: Dict[str, Any]) -> Dict[str, Any]:
    reason: Any = recorded.get("reason")
    return {"because": _KEPT_BECAUSE.get(reason, reason)}


def _first_logic_dropped(conditions: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """``logic`` joins a condition to the one BEFORE it, so the first has none.

    api-v2 stores a value on every condition and the engine ignores the
    first one's, so showing it would describe a join that does not exist.
    """
    if conditions:
        conditions[0].pop("logic", None)
    return conditions


def _latest_check(entry: Dict[str, Any], automation_id: str, version: _Version) -> Dict[str, Any]:
    row = entry["row"]
    check = {
        "checked_at": _iso(row.get("created_at")),
        "outcome": "executed" if _executed(row) else "did not execute",
        "conditions": _first_logic_dropped([
            _describe_logged_condition(rule, automation_id, version)
            for rule in row["audit_state"].get("rules") or []
            if isinstance(rule, dict)
        ]),
        "actions_taken": _tasks_named(row, "actions", version, _actions_of),
        "times_checked": entry["count"],
    }
    if entry["count"] > 1 or not _executed(row):
        # Not said of a rule's first check, whose answer stays as it was before tallyfy/mcp#1932. That
        # one can leave a step as it was too, when work on the step has started.
        undone = _tasks_named(row, "reversed", version, _actions_of)
        kept = [
            task for task in _tasks_named(row, "kept", version, _reason_of)
            if task["because"] != _KEPT_DEADLINE
        ]
        if undone:
            check["actions_undone"] = undone
        if kept:
            check["left_as_it_was"] = kept
    return check


def _no_evaluation(rules: List[dict], feed_complete: bool) -> str:
    """What to say when no check of ``rules`` was found. With no rule there is none to find."""
    if not rules:
        return NO_EVALUATION
    return f"no evaluation {_where_looked(feed_complete)}"


def _where_looked(feed_complete: bool) -> str:
    return THIS_ACCOUNT_MAY_SEE if feed_complete else IN_THE_ENTRIES_READ


def _rule_entry(automation: Dict[str, Any], entry: Optional[Dict[str, Any]], version: _Version,
                feed_complete: bool) -> Dict[str, Any]:
    automation_id = automation["id"]
    name = automation.get("automated_alias")
    if not name and entry:
        name = entry["row"]["audit_state"].get("alias")
    result: Dict[str, Any] = {
        "automation_id": automation_id,
        "name": name,
        "targets": version.targets(automation),
    }
    if not entry:
        result["latest_check"] = _no_evaluation([automation], feed_complete)
        conditions = sorted(
            (c for c in automation.get("conditions") or [] if isinstance(c, dict)),
            key=lambda c: c.get("position") or 0,
        )
        result["conditions_in_template"] = _first_logic_dropped([
            _describe_template_condition(c, version) for c in conditions
        ])
    else:
        check = result["latest_check"] = _latest_check(entry, automation_id, version)
        if not _executed(entry["row"]):
            if entry["fired"]:
                result["last_fired_at"] = _iso(entry["fired"].get("created_at"))
            elif "actions_undone" in check or "left_as_it_was" in check:
                # Only a rule that fired has something to undo or to leave.
                result["last_fired_at"] = BEFORE_ITS_LATEST_CHECK
    return result


def _quoted(value: Any) -> str:
    if isinstance(value, list):
        return ", ".join(f'"{v}"' for v in value)
    return f'"{value}"'


def _condition_phrase(condition: Dict[str, Any]) -> str:
    subject = condition.get("subject") or f"a {condition.get('subject_type') or 'condition'}"
    phrase = f"{_quoted(subject)} {condition.get('operation') or ''}".rstrip()
    if "expected" in condition:
        phrase += f" {_quoted(condition['expected'])}"
    return phrase


def _sentence(text: str) -> str:
    """End a sentence once, even when it closes on a quoted full stop."""
    return text if text.rstrip('"').endswith((".", "?", "!")) else text + "."


def _unmet_sentences(rule: Dict[str, Any], latest: str, never_fired: bool) -> List[str]:
    check = rule["latest_check"]
    unmet = [c for c in check["conditions"] if c.get("met") is False]
    if not unmet:
        return [f"{_quoted(rule['name'])} did not fire at {latest}."]
    noun = "this condition was" if len(unmet) == 1 else "these conditions were"
    start = (
        f"has not fired. At {latest}" if never_fired else f"did not fire at {latest}, where"
    )
    out = [_sentence(
        f"{_quoted(rule['name'])} {start} {noun} "
        "not met: " + "; ".join(_condition_phrase(c) for c in unmet)
    )]
    for condition in unmet:
        if condition.get("expected_value_is_not_an_option"):
            relation = (
                "containing" if _is_substring_operation(condition.get("operation")) else "with"
            )
            out.append(_sentence(
                f"The field {_quoted(condition.get('subject'))} has no option {relation} "
                f"the text {_quoted(condition.get('expected'))}"
            ))
        if "current_answer" in condition:
            out.append(_sentence(
                f"Its answer now reads {_quoted(condition['current_answer'])}"
            ))
    return out


def _fired(rule: Dict[str, Any]) -> Optional[str]:
    """When a rule last fired, as "at <time>", or None when no check shows that it did."""
    check = rule["latest_check"]
    if isinstance(check, dict) and check["outcome"] == "executed":
        return f"at {_readable_time(check['checked_at'])}"
    earlier = rule.get("last_fired_at")
    if earlier == BEFORE_ITS_LATEST_CHECK:
        return earlier
    return f"at {_readable_time(earlier)}" if earlier else None


def _explains(rule: Dict[str, Any]) -> bool:
    """Whether a firing of this rule can be why the step is shown or hidden now: its latest check
    fired, or left the step as it was. Any other check after a firing gave up what the rule did."""
    check = rule["latest_check"]
    return isinstance(check, dict) and (
        check["outcome"] == "executed" or "left_this_step_as_it_was" in check
    )


def _hid_again_at(rule: Dict[str, Any]) -> str:
    """When the latest check undid this rule's show and hid the step again, or "" when it did not."""
    check = rule["latest_check"]
    hid = isinstance(check, dict) and "undo show" in check.get("actions_undone_on_this_step", [])
    return check["checked_at"] or "" if hid else ""


def _checked_later(rule: Dict[str, Any]) -> bool:
    """Whether a check after a firing has something to say about this step."""
    check = rule["latest_check"]
    return "last_fired_at" in rule or (isinstance(check, dict) and "left_this_step_as_it_was" in check)


def _may_miss_a_firing(automation: Dict[str, Any], version: _Version) -> bool:
    """Whether Tallyfy can have left out a check in which this rule fired, while it gives the
    others: one of the rule's steps has no task here, so it may be a task this account may not see.
    """
    return any("step_id" in target for target in version.targets(automation))


def _rule_sentences(rule: Dict[str, Any], label: str, feed_complete: bool, all_seen: bool,
                    firing_said: bool = False) -> List[str]:
    """What the checks that were found say about one show or hide rule, in time order."""
    check = rule["latest_check"]
    if not isinstance(check, dict):
        return [f"No check of {label} was found {_where_looked(feed_complete)}."]
    fired = _fired(rule)
    out = [f"{label} fired {fired}."] if fired and not firing_said else []
    if check["outcome"] != "executed":
        latest = "its latest check" if all_seen else f"the latest check {THIS_ACCOUNT_MAY_SEE}"
        out += _unmet_sentences(
            rule, f"{latest} ({_readable_time(check['checked_at'])})",
            never_fired=feed_complete and all_seen and not fired,
        )
    out += [
        f"Tallyfy then {_UNDONE_BY.get(verb, verb)}, because the rule no longer applied."
        for verb in check.get("actions_undone_on_this_step") or []
    ]
    if "left_this_step_as_it_was" in check:
        out.append(
            f"Tallyfy then did not show or hide the step, because {check['left_this_step_as_it_was']}."
        )
    return out


def _task_reason(task: Dict[str, Any], hidden: bool, show_rules: List[Dict[str, Any]],
                 hide_rules: List[Dict[str, Any]], any_check: bool,
                 feed_complete: bool, may_miss: Set[str]) -> Optional[str]:
    """One plain paragraph built only from the version's rules and the record.

    None when neither explains the step. It says "recorded" only of rules that were all checked
    in a feed read to its end. Otherwise it says where the checks were looked for. ``may_miss``
    holds the ids of the rules of which a firing may have been left out.
    """
    def all_seen(rule):
        return rule["automation_id"] not in may_miss

    title = _quoted(task.get("title") or "This step")
    where = _where_looked(feed_complete)
    all_found = feed_complete and all(
        isinstance(r["latest_check"], dict) and all_seen(r) for r in show_rules or hide_rules
    )

    def names(rules):
        return " and ".join(_quoted(r["name"]) for r in rules)

    def hide_label(rule):
        return f"The hide rule {_quoted(rule['name'])}"

    parts: List[str] = []
    if hidden:
        fired_hides = [r for r in hide_rules if _fired(r)]
        if show_rules:
            one = len(show_rules) == 1
            parts.append(
                f"{title} is hidden. Tallyfy hid it when the process launched, because "
                f"the show {'rule' if one else 'rules'} {names(show_rules)} "
                f"{'targets' if one else 'target'} it, and a step stays hidden until one "
                "of its show rules fires."
            )
            for rule in show_rules:
                parts.extend(_rule_sentences(rule, _quoted(rule["name"]), feed_complete, all_seen(rule)))
        elif fired_hides:
            parts.append(f"{title} is hidden.")
        elif any_check and all_found:
            parts.append(f"{title} is hidden, and no recorded rule check hid it.")
        elif any_check or hide_rules:
            parts.append(f"{title} is hidden, and no rule check {where} hid it.")
        for rule in fired_hides:
            parts.extend(_rule_sentences(rule, hide_label(rule), feed_complete, all_seen(rule)))
    else:
        # When the end of a show rule hid the step, an older check does not explain why it shows.
        hidden_again = max(map(_hid_again_at, show_rules), default="")
        causes = [
            r for r in show_rules if _explains(r) and (r["latest_check"]["checked_at"] or "") >= hidden_again
        ]
        ended = [r for r in show_rules if _fired(r) and r not in causes]
        unfired = [r for r in hide_rules if not _fired(r)]
        later = [r for r in show_rules + hide_rules if _checked_later(r) or r in ended]
        if causes:
            parts.append(
                f"{title} is showing because "
                + " and ".join(
                    f"the show rule {_quoted(r['name'])} fired {_fired(r)}" for r in causes
                )
                + "."
            )
        elif ended:
            parts.append(f"{title} is showing.")
        elif show_rules:
            firing = "a recorded firing" if all_found else f"a firing {where}"
            parts.append(f"{title} is showing, and no show rule that targets it has {firing}.")
        elif unfired:
            one = len(unfired) == 1
            verb = "has" if one else "have"
            parts.append(
                f"{title} is showing. No show rule targets it, and the hide "
                f"{'rule' if one else 'rules'} {names(unfired)} "
                f"{f'{verb} not fired' if all_found else f'{verb} no firing {where}'}."
            )
        elif later:
            parts.append(f"{title} is showing. No show rule targets it.")
        for rule in later:
            label = _quoted(rule["name"]) if rule in show_rules else hide_label(rule)
            parts.extend(
                _rule_sentences(rule, label, feed_complete, all_seen(rule), firing_said=rule in causes)
            )
    # An older check can only matter when a show or hide rule targets the step, and alone this
    # sentence would explain nothing.
    if parts and (show_rules or hide_rules) and not feed_complete:
        parts.append(
            f"Only the newest {PAGE_SIZE * MAX_FEED_PAGES} entries were read, so an older check "
            "may be missing here, even one in which a rule fired."
        )
    return " ".join(parts) if parts else None


def _compact_for_whole_process(entries: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Shrink the per-rule entries for the whole-process answer.

    A kick-off answer is a fact about the process, so it is lifted out of the
    conditions and reported once per field instead of once per rule that reads
    it; the option lists stay behind the flag. Measured on the staging copy of
    the purchase request: 32 checked rules came to 27 KB with both inline,
    which the 25 KB cap cut to 27 of 32.
    """
    answers: Dict[str, Any] = {}
    for entry in entries:
        check = entry["latest_check"]
        if not isinstance(check, dict):
            continue
        for condition in check["conditions"]:
            answer = condition.pop("current_answer", None)
            if answer is not None and condition.get("subject"):
                answers.setdefault(condition["subject"], answer)
            condition.pop("field_options", None)
        if not check.get("actions_taken"):
            check.pop("actions_taken", None)
    return answers


def _verbs_on_task(named: List[Dict[str, Any]], task_id: str) -> List[str]:
    return [verb for entry in named if entry["task_id"] == task_id for verb in entry["actions"]]


def build_explanation(run: Dict[str, Any], tasks: List[dict], checks: List[dict],
                      *, feed_complete: bool = True, tasks_complete: bool = True,
                      tasks_listed: bool = True, targets_gone: int = 0,
                      task_id: Optional[str] = None) -> Dict[str, Any]:
    """Assemble the answer. Pure, so the unit tests drive it with recorded bodies.

    ``tasks_listed`` is False when the list of the process's tasks came back
    empty. ``tasks`` can still hold the one asked about then.
    """
    version = _Version(run, tasks)
    latest = latest_checks(checks)
    document = version.document

    result: Dict[str, Any] = {
        "process": {
            "id": run.get("id"),
            "name": _clean_name(run.get("name")),
            "status": run.get("status"),
            "launched_at": run.get("started_at") or run.get("created_at"),
        },
        "launched_from": {
            "template_id": document.get("id") or run.get("checklist_id"),
            "title": document.get("title") or run.get("checklist_title"),
            "version_last_edited": document.get("last_updated"),
            "note": (
                "Every rule below comes from this template version, the one the process "
                "launched from. The template may have changed since."
            ),
        },
        "limits": list(LIMITS),
    }
    if document.get("archived_at"):
        result["launched_from"]["version_retired_at"] = document.get("archived_at")
        result["launched_from"]["note"] = (
            "Every rule below comes from the template version this process launched "
            "from. That version has since been replaced by a newer one or archived, so "
            "the template as it reads today can have different rules."
        )
    if document.get("archived_at") and not document.get("steps"):
        result["limits"].append(
            "Tallyfy no longer returns the steps of a retired template version, so a "
            "condition on a step form field of this version is shown without its label."
        )
    if not document:
        result["limits"].append(
            "The template version this process launched from could not be read, so no "
            "rule is described."
        )
    if not feed_complete:
        result["limits"].append(
            "The search for this process's rule checks stopped after the newest "
            f"{PAGE_SIZE * MAX_FEED_PAGES} entries, and there are more. Older rule checks are not "
            "counted, so a rule shown here without a check may have been checked earlier."
        )
    if not tasks_complete:
        result["limits"].append(
            f"Only the first {PAGE_SIZE * MAX_TASK_PAGES} tasks of this process were listed."
        )
    if not tasks_listed:
        result["limits"].append(TASKS_NOT_LISTED)
    if targets_gone:
        result["limits"].append(
            f"{targets_gone} of the steps these rules name could not be matched to a task, so a "
            "rule shows each one by its step id or leaves its name out."
        )
    if version.automations and not checks and feed_complete:
        result["limits"].append(
            f"No rule check {THIS_ACCOUNT_MAY_SEE} was found for this process. Tallyfy checks "
            "rules, and hides show-rule steps at launch, only on Pro plans and trials."
        )
    elif version.automations and not checks:
        result["limits"].append(
            f"None of the newest {PAGE_SIZE * MAX_FEED_PAGES} entries is a rule check of this "
            "process. Older entries were not read, and a rule check may be among them."
        )

    may_miss = {a["id"] for a in version.automations if _may_miss_a_firing(a, version)}

    def say_what_may_miss(rules):
        if any(a["id"] in may_miss and a["id"] in latest for a in rules):
            result["limits"].append(MAY_MISS_A_FIRING)

    if task_id:
        task = version.task_by_id.get(task_id)
        if task is None:
            raise _task_refused(task_id, run["id"])
        step_id = task.get("step_id")
        hidden = task.get("status") == HIDDEN_STATUS
        targeting = [a for a in version.automations if version.verbs_on_step(a, step_id)]
        say_what_may_miss(targeting)
        rules = []
        for automation in targeting:
            entry = _rule_entry(automation, latest.get(automation["id"]), version, feed_complete)
            entry.pop("targets", None)
            entry["acts_on_this_step"] = version.verbs_on_step(automation, step_id)
            check = entry["latest_check"]
            if isinstance(check, dict):
                check["actions_taken_on_this_step"] = _verbs_on_task(check.pop("actions_taken"), task_id)
                undone = _verbs_on_task(check.pop("actions_undone", []), task_id)
                if undone:
                    check["actions_undone_on_this_step"] = undone
                for kept in check.pop("left_as_it_was", []):
                    if kept["task_id"] == task_id:
                        check["left_this_step_as_it_was"] = kept["because"]
            rules.append(entry)
        show_rules = [r for r in rules if "show" in r["acts_on_this_step"]]
        hide_rules = [r for r in rules if "hide" in r["acts_on_this_step"]]
        any_check = any(isinstance(r["latest_check"], dict) for r in rules)

        result["task"] = {
            "id": task.get("id"),
            "title": task.get("title"),
            "step_id": step_id,
            "status": task.get("status"),
            "hidden": hidden,
        }
        result["evaluation"] = (
            EVALUATIONS_RECORDED if any_check else _no_evaluation(targeting, feed_complete)
        )
        result["rules_targeting_this_step"] = rules
        if show_rules:
            result["hidden_at_launch"] = {
                "applies": True,
                "because": (
                    "A show rule targets this step. On Pro plans and trials Tallyfy hides "
                    "every such step when the process launches and shows it only when one "
                    "of its show rules fires. That hide is not recorded."
                ),
                "show_rules": [r["name"] for r in show_rules],
            }
        result["reason"] = (
            _task_reason(task, hidden, show_rules, hide_rules, any_check, feed_complete, may_miss)
            if rules else None
        )
        return sanitize_for_user_text(result)

    say_what_may_miss(version.automations)
    checked = [a for a in version.automations if a["id"] in latest]
    unchecked = [a for a in version.automations if a["id"] not in latest]
    entries = [_rule_entry(a, latest[a["id"]], version, feed_complete) for a in checked]
    # Newest check first, the order the feed itself uses, so that when the 25 KB
    # cap trims the list it is the oldest checks that go.
    entries.sort(
        key=lambda e: (e["latest_check"]["checked_at"] or "", e["name"] or ""), reverse=True
    )
    answers_now = _compact_for_whole_process(entries)
    result["summary"] = {
        "rules_in_launched_version": len(version.automations),
        "rules_checked": len(checked),
        "rules_that_fired_at_latest_check": sum(
            1 for e in entries if e["latest_check"]["outcome"] == "executed"
        ),
        # Unknown and not 0 when Tallyfy listed no task.
        "hidden_steps": (
            sum(1 for t in tasks if t.get("status") == HIDDEN_STATUS) if tasks_listed else None
        ),
        "steps": len(tasks) if tasks_listed else None,
    }
    result["evaluation"] = (
        EVALUATIONS_RECORDED if entries else _no_evaluation(version.automations, feed_complete)
    )
    result["rules_never_checked"] = [a.get("automated_alias") for a in unchecked]
    if unchecked and entries and feed_complete:
        result["limits"].append(
            f"'rules_never_checked' names the rules without a check {THIS_ACCOUNT_MAY_SEE}."
        )
    if answers_now:
        result["kickoff_answers_now"] = answers_now
    result["rule_checks"] = entries
    return compact_dict_list_field(
        sanitize_for_user_text(result), "rule_checks", item_label="rule checks"
    )


# ---------------------------------------------------------------------------
# Open tasks for one step across the running processes (tallyfy/mcp#1438)
# ---------------------------------------------------------------------------

#: Process statuses still in motion. A ``problem`` or ``issue`` process is
#: running with a problem or an issue reported.
STATUSES_IN_MOTION = ("active", "problem", "issue")

#: Up to 1,000 processes, the newest first. The result says when this cap was hit.
MAX_RUN_PAGES = 10

OPEN_TASK_STATUSES = frozenset({"not-started", "in-progress"})
COMPLETED_STATUS = "completed"
ASSIGNMENT_ACTION_TYPE = "assignment"

#: The chat host gives a tool call 45 seconds (``DEFAULT_MCP_CLIENT_TIMEOUT``).
#: The rule checks and the name lookups each cost a request, so they stop when
#: this many seconds have passed since the call began; what was not checked is
#: marked as not checked, never as safe. Measured on staging 2026-10-06: one
#: process's rules took 0.4 s and its filtered feed 0.4 s; the whole feed of
#: one process took 1.1 s per 100 rows.
OPTIONAL_READS_BUDGET_SECONDS = 18.0

MAX_NAME_LOOKUPS = 25

#: Open tasks listed per call; ``offset`` reaches the rest (tallyfy/mcp#1520).
#: Each process on a page costs up to two reads for its rule check, so a page
#: is sized for the time budget as well as the 25,000 byte result cap. The
#: recorded staging task with an old rule and its warning encodes to about
#: 1,500 bytes, so ten fit with room; a page that still does not fit is cut
#: further, and the next offset says where the next call starts.
OPEN_TASKS_PAGE_SIZE = 10

_VERB_EFFECT = {
    "assign_only": "replace the assignees with",
    "assign": "add",
    "clear_assignees": "remove everyone from it",
}


def read_template_with_steps(sdk, org_id: str, template_id: str) -> Dict[str, Any]:
    """The template's current version, with its steps and rules.

    ``steps`` was asked for, so a read without them refuses (``required_list``)
    rather than reporting that the step is not on the template (tallyfy/mcp#1545).
    """
    try:
        found = sdk.templates.get_template(org_id, template_id=template_id, with_="steps")
    except TallyfyError as exc:
        if getattr(exc, "status_code", None) == 404:
            raise Refusal(
                f"No template with id {template_id} was found in this organization. "
                "A template id is the 32-character id of a template, not a process id "
                "or a step id."
            )
        raise
    template = model_document(found) if found is not None else None
    if not isinstance(template, dict) or not template.get("id"):
        raise Fault(f"No template with id {template_id} was found in this organization.")
    steps = required_list(template.get("steps"), f"the steps of template {template_id}")
    template["steps"] = [s for s in steps if isinstance(s, dict)]
    return template


def read_processes_in_motion(sdk, org_id: str, template_id: str,
                             step_alias: str) -> Tuple[List[dict], bool, Optional[int]]:
    """Running processes launched from any version of the template, each with its
    ``tasks`` for one step.

    Also whether every running process was read, and how many there are, None
    when api-v2 could not count them. A row whose template or status does not
    match what was asked for is dropped here, so a filter api-v2 stopped
    honouring cannot widen the answer.
    """
    query_runs = partial(sdk.query_runs, org_id)
    in_motion = all_of([
        where("template", "eq", template_id),
        where("status", "in", list(STATUSES_IN_MOTION)),
    ])
    rows, complete = all_rows(
        query_runs,
        max_pages=MAX_RUN_PAGES,
        columns=["name", "template", "status"],
        sort=[{"column": "started_at", "dir": "desc"}],
        filter_=in_motion,
    )
    processes = {
        row.id: {"id": row.id, "name": row.name, "status": row.status, "tasks": []}
        for row in rows
        if row.status in STATUSES_IN_MOTION
        and row.template is not None and row.template.id == template_id
    }
    for task in rows_by_id(
        partial(sdk.query_tasks, org_id),
        processes,
        column="process",
        also=[where("step", "eq", step_alias)],
        columns=["title", "status", "process", "deadline", "assignees"],
    ):
        process = processes.get(task.process.id) if task.process is not None else None
        if process is not None:
            process["tasks"].append(_open_task_fields(task))
    if complete:
        total: Optional[int] = len(processes)
    else:
        total = exact_count(query_runs(columns=[], page_size=1, count="exact", filter_=in_motion).meta)
    return list(processes.values()), complete, total


def _open_task_fields(task: TaskQueryRow) -> Dict[str, Any]:
    owners = assignees_by_kind(task)
    return {
        "id": task.id,
        "title": task.title,
        "status": task.status,
        "deadline": task.deadline,
        "owners": {
            "users": [member_id(u.id) for u in owners["users"]],
            "guests": [g.label for g in owners["guests"]],
            "groups": [g.id for g in owners["groups"]],
        },
    }


def read_launched_version(sdk, org_id: str, process_id: str) -> Dict[str, Any]:
    """The template version one process launched from."""
    run = sdk.tasks.get_process(org_id, process_id, with_="checklist")
    version = model_document(run.checklist) if run.checklist is not None else None
    if not isinstance(version, dict):
        raise TallyfyUnexpectedResponseError("A process came back without the version it launched from")
    return version


def _executed_automation_ids(rows: List[dict], process_id: str) -> Set[str]:
    return {
        r["audit_state"]["automation_id"]
        for r in rows
        if _first(r.get("type")) == "execution"
        and _first(r.get("verb")) == "executed"
        and isinstance(r.get("audit_state"), dict)
        and r["audit_state"].get("automation_id")
        and r.get("auditable_id") in (None, process_id)
    }


def read_executed_automations(sdk, org_id: str, process_id: str,
                              state: Dict[str, Any],
                              deadline: Optional[float] = None) -> Tuple[Set[str], bool]:
    """Ids of the automations that have executed in the process, and whether all were read.

    Asks for the executed rows only. Where api-v2 refuses that filter with a
    422, it pages the whole feed instead and stops asking for the rest of this
    call. The verb and type are checked here either way.

    Both reads stop at ``deadline`` and raise ``OutOfTime``. The whole-feed
    read is the one that needs it: a process with a long feed costs up to 20
    pages, about 1.1 seconds each on staging (tallyfy/mcp#1520).
    """
    if state.get("feed_filter", True):
        try:
            rows, complete = _read_feed(
                sdk, org_id, process_id, deadline, type_="execution", verb="executed"
            )
            return _executed_automation_ids(rows, process_id), complete
        except TallyfyError as exc:
            if getattr(exc, "status_code", None) != 422:
                raise
            state["feed_filter"] = False
    rows, complete = _read_feed(sdk, org_id, process_id, deadline)
    return _executed_automation_ids(rows, process_id), complete


def _gets_every_check(sdk, org_id: str, failed: List[TallyfyError]) -> bool:
    """Whether the feed holds every rule check for this account, which only an administrator's does.

    No when the role could not be read, because the answer then claims less. The error goes into ``failed``.
    """
    try:
        role = sdk.users.get_current_user_info(org_id).role
        if not role:
            raise TallyfyUnexpectedResponseError("The caller's own record came back without a role")
        return role == "admin"
    except TallyfyError as exc:
        logger.info("Could not read the caller's role in %s: %s", org_id, exc)
        failed.append(exc)
        return False


def _buckets(raw: Any) -> Dict[str, list]:
    raw = raw if isinstance(raw, dict) else {}
    return {
        key: [v for v in raw.get(key) or [] if v not in (None, "")]
        for key in ("users", "guests", "groups")
    }


def _assignment_rules_for_step(document: Dict[str, Any], step_id: str) -> List[Dict[str, Any]]:
    """Each rule in a version whose assignment actions target the step."""
    rules = []
    for automation in document.get("automated_actions") or []:
        if not isinstance(automation, dict) or not automation.get("id"):
            continue
        actions = [
            a for a in automation.get("then_actions") or []
            if isinstance(a, dict)
            and a.get("action_type") == ASSIGNMENT_ACTION_TYPE
            and a.get("target_step_id") == step_id
        ]
        if actions:
            rules.append({"automation": automation, "actions": actions})
    return rules


def _user_id(key: Any) -> Optional[int]:
    """A member id as ``users.get_user`` takes it: an int, or None for anything else.

    Owner buckets carry ints (``BaseAssignees::users()``), but an automation's
    stored assignees can carry the same id as a string, and SDK 4.0's
    ``get_user`` refuses anything but an int with a ValueError.
    """
    if isinstance(key, bool):
        return None
    if isinstance(key, int):
        return key
    if isinstance(key, str) and key.strip().isdigit():
        return int(key.strip())
    return None


class _Names:
    """Best-effort names for user and group ids, read once each and capped.

    ``complete`` is False whenever an id was not named: the lookup cap or the
    time budget ran out, or a lookup failed (a 403 for a standard member, a 404
    for a removed user, any other error, an id the SDK refuses before sending,
    or a body with no record). A failed
    lookup used to be skipped with ``complete`` left True, so the result said
    nothing while showing a bare id (tallyfy/mcp#1515).
    """

    def __init__(self):
        self.users: Dict[Any, Dict[str, Any]] = {}
        self.groups: Dict[Any, Dict[str, Any]] = {}
        self.complete = True
        self.failed: List[TallyfyError] = []

    def collect(self, buckets: Dict[str, list], wanted_users: Set[Any], wanted_groups: Set[Any]):
        wanted_users.update(u for u in buckets["users"] if isinstance(u, (int, str)))
        wanted_groups.update(g for g in buckets["groups"] if isinstance(g, str))

    def read(self, sdk, org_id: str, user_ids: Set[Any], group_ids: Set[Any], deadline: float):
        lookups = [("users", u) for u in sorted(user_ids, key=str)] + [
            ("groups", g) for g in sorted(group_ids)
        ]
        for count, (kind, key) in enumerate(lookups):
            if count >= MAX_NAME_LOOKUPS or time.monotonic() >= deadline:
                self.complete = False
                return
            try:
                if kind == "users":
                    user_id = _user_id(key)
                    if user_id is None:
                        # Not a member id at all, so there is nothing to ask for.
                        self.complete = False
                        continue
                    record = sdk.users.get_user(org_id, user_id)
                else:
                    record = sdk.groups.get_group(org_id, key)
            except (TallyfyError, ValueError) as exc:
                # ValueError: the SDK refused the id before sending it
                # (validate_id on a group id). Still only "not named".
                logger.info("Could not read the name of %s %s: %s", kind, key, exc)
                if isinstance(exc, TallyfyError):
                    self.failed.append(exc)
                self.complete = False
                continue
            if kind == "users":
                name = record.full_name or " ".join(
                    p for p in (record.first_name, record.last_name) if p
                )
                entry = {"name": name or None, "email": record.email}
                self.users[key] = {k: v for k, v in entry.items() if v}
            else:
                if record.name:
                    self.groups[key] = {"name": record.name}

    def people(self, buckets: Dict[str, list]) -> Dict[str, list]:
        return {
            "users": [{"id": u, **self.users.get(u, {})} for u in buckets["users"]],
            "guests": list(buckets["guests"]),
            "groups": [{"id": g, **self.groups.get(g, {})} for g in buckets["groups"]],
        }

    def phrase(self, buckets: Dict[str, list]) -> str:
        names = [
            (self.users.get(u) or {}).get("name") or (self.users.get(u) or {}).get("email") or f"user {u}"
            for u in buckets["users"]
        ]
        names += list(buckets["guests"])
        names += [(self.groups.get(g) or {}).get("name") or f"group {g}" for g in buckets["groups"]]
        return ", ".join(names) if names else "nobody"


def _field_reference(action: Dict[str, Any], document: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The form field an assignment reads its people from, when it reads one."""
    field_id = action.get("actionable_id")
    if not field_id:
        return None
    kind = str(action.get("actionable_type") or "").lower()
    reference: Dict[str, Any] = {
        "field_id": field_id,
        "field_type": _SUBJECT_KINDS.get(kind, kind or None),
    }
    label = None
    if kind == "prerun":
        for field in _unwrap(document.get("prerun")) or []:
            if isinstance(field, dict) and field.get("id") == field_id:
                label = field.get("label")
    else:
        for step in document.get("steps") or []:
            for capture in _unwrap(step.get("captures") if isinstance(step, dict) else None) or []:
                if isinstance(capture, dict) and capture.get("id") == field_id:
                    label = capture.get("label")
    if label:
        reference["label"] = label
    return reference


def _describe_rule(rule: Dict[str, Any], document: Dict[str, Any],
                   steps_fallback: Optional[List[dict]] = None) -> Dict[str, Any]:
    """One rule's assignment actions and conditions, in the words a person uses.

    A launched version read through ``runs/{run}?with=checklist`` carries no
    steps, so a condition on a step would have no name. Step ids are timeline
    ids and stay the same across versions, so ``steps_fallback`` (the current
    template's steps) names them instead.
    """
    automation = rule["automation"]
    actions = []
    for action in rule["actions"]:
        entry: Dict[str, Any] = {
            "action": action.get("action_verb"),
            "assignees": _buckets(action.get("assignees")),
        }
        reference = _field_reference(action, document)
        if reference:
            entry["from_field"] = reference
        actions.append(entry)
    described: Dict[str, Any] = {
        "automation_id": automation["id"],
        "name": automation.get("automated_alias"),
        "actions": actions,
    }
    conditions = [c for c in automation.get("conditions") or [] if isinstance(c, dict)]
    if conditions:
        steps = document.get("steps") or steps_fallback or []
        version = _Version({"checklist": {**document, "steps": steps}}, [])
        described["conditions"] = _first_logic_dropped([
            _describe_template_condition(c, version)
            for c in sorted(conditions, key=lambda c: c.get("position") or 0)
        ])
    return described


def _render_rule(rule: Dict[str, Any], names: "_Names") -> Dict[str, Any]:
    """A described rule with its people named. Leaves the input untouched."""
    rendered = dict(rule)
    rendered["actions"] = [
        {**action, "assignees": names.people(action["assignees"])} for action in rule["actions"]
    ]
    return rendered


def _rule_effects(rules: List[Dict[str, Any]], names: "_Names") -> List[str]:
    effects = []
    for rule in rules:
        for action in rule["actions"]:
            effect = _VERB_EFFECT.get(action.get("action"))
            if not effect:
                continue
            if action.get("action") == "clear_assignees":
                effects.append(effect)
            elif action.get("from_field"):
                label = action["from_field"].get("label") or "a form field"
                effects.append(f"{effect} the people named in {_quoted(label)}")
            else:
                effects.append(f"{effect} {names.phrase(action['assignees'])}")
    return effects


def _rule_warning(names: List[str], effects: List[str], may_have_fired: bool) -> str:
    one = len(names) == 1
    rules = (
        f"{'rule' if one else 'rules'} {' and '.join(_quoted(n) for n in names)} from the "
        "template version this process launched with"
    )
    if may_have_fired:
        found = (
            f"No check {THIS_ACCOUNT_MAY_SEE} shows that the {rules} fired here, so "
            f"{'it' if one else 'each'} may or may not have fired already. If "
            f"{'it' if one else 'one'} has not, and it fires"
        )
    else:
        found = (
            f"The {rules} {'has' if one else 'have'} not fired here yet. If "
            f"{'it fires' if one else 'one fires'}"
        )
    return (
        f"{found} later while this task is open, it will {' or '.join(effects)}, which can undo "
        "a change made now."
    )


def _open_tasks_in_order(processes: List[dict]) -> List[Tuple[dict, dict]]:
    """Every open task for the step, as ``(process, task)``, in a fixed order.

    Sorted by process name, then process id and task id, so two calls list the
    tasks in the same order. api-v2's own order is not relied on. An offset taken
    from one page starts the next page where it left off as long as nothing
    changed in between. A task finished or started ahead of that offset moves the
    tasks behind it, so one may be missing or listed twice. ``summary.open_tasks``
    then differs from the page before, unless as many were started as finished
    (tallyfy/mcp#1523).
    """
    pairs = [
        (process, task)
        for process in processes
        for task in process["tasks"]
        if task.get("status") in OPEN_TASK_STATUSES
    ]
    return sorted(pairs, key=lambda pair: (
        str(_clean_name(pair[0].get("name")) or "").casefold(),
        str(pair[0].get("id")),
        str(pair[1].get("id")),
    ))


def _page_of(pairs: List[Tuple[dict, dict]], offset: int) -> List[Tuple[dict, dict]]:
    return pairs[offset:offset + OPEN_TASKS_PAGE_SIZE]


# Why a process was not checked for old assignment rules: what its tasks say, and what "limits"
# says, in the order the answer gives them.
OUT_OF_TIME = "out of time"
REFUSED = "refused"
READ_FAILED = "read failed"
_NOT_CHECKED_WARNING = (
    "Not checked, because {why}, so whether a rule from the version this process launched with "
    "can still reassign this task is not known."
)
_NOT_CHECKED = {
    OUT_OF_TIME: (
        _NOT_CHECKED_WARNING.format(why="this call ran out of time"),
        "The time for this call ran out before every open task's process was checked for old "
        "assignment rules; those tasks say not checked.",
    ),
    REFUSED: (
        _NOT_CHECKED_WARNING.format(
            why="Tallyfy did not let this account read this process's rules or its rule checks"
        ) + " Asking again gives the same answer.",
        "Tallyfy did not let this account read the rules or the rule checks of some processes "
        "listed; those tasks say not checked, and asking again gives the same answer.",
    ),
    READ_FAILED: (
        _NOT_CHECKED_WARNING.format(why="this process's rules or its rule checks could not be read"),
        "The rules or the rule checks of some processes listed could not be read; those tasks "
        "say not checked.",
    ),
}


def _why_not_read(process_id: str, exc: TallyfyError) -> str:
    logger.info("Could not read the rules of %s: %s", process_id, exc)
    refused = getattr(exc, "status_code", None) == 403 and not _is_login_problem_403(exc)
    return REFUSED if refused else READ_FAILED


def _open_task_entry(process: Dict[str, Any], task: Dict[str, Any],
                     check: Dict[str, Any], names: _Names) -> Dict[str, Any]:
    entry: Dict[str, Any] = {
        "process_id": process["id"],
        "process_name": _clean_name(process.get("name")),
        "process_status": process.get("status"),
        "task_id": task.get("id"),
        "task_title": task.get("title"),
        "task_status": task.get("status"),
        "current_assignees": names.people(_buckets(task.get("owners"))),
    }
    if task.get("deadline"):
        entry["deadline"] = task.get("deadline")
    if "not_checked" in check:
        entry["may_be_reassigned_by_old_rule"] = None
        entry["warning"], _limit = _NOT_CHECKED[check["not_checked"]]
        return entry
    entry["launched_from_older_version"] = check["older_version"]
    pending = check["pending"]
    entry["old_assignment_rules"] = [_render_rule(r, names) for r in pending]
    entry["may_be_reassigned_by_old_rule"] = bool(pending)
    if pending:
        entry["warning"] = _rule_warning(
            [r.get("name") or r["automation_id"] for r in pending],
            _rule_effects(pending, names) or ["change the assignees"],
            check["may_have_fired"],
        )
    if check.get("feed_incomplete"):
        entry["rule_check_note"] = (
            "Only the newest part of this process's activity was read, so a rule "
            f"{'listed here' if check['may_have_fired'] else 'shown as not fired'} may have "
            "fired earlier."
        )
    return entry


def build_open_tasks_answer(template: Dict[str, Any], step_id: str, processes: List[dict], *,
                            processes_complete: bool, processes_total: Optional[int],
                            rule_checks: Dict[str, Dict[str, Any]], names: _Names,
                            offset: int = 0) -> Dict[str, Any]:
    """Assemble the answer for one page of open tasks, starting at ``offset``.

    ``rule_checks`` holds what was found for each process on the page, or, under
    ``not_checked``, why nothing was.

    The counts in ``summary`` cover every process read, except
    ``open_tasks_returned`` and the two of old rules,
    ``open_tasks_an_old_rule_may_reassign`` and
    ``open_tasks_not_checked_for_old_rules``: these cover only the tasks this
    call returns, since only their processes are checked. ``open_tasks`` holds at
    most ``OPEN_TASKS_PAGE_SIZE`` tasks, fewer when they do not fit the 25,000
    byte result cap; ``summary.next_offset`` and a line in ``limits`` say where
    the next call starts (tallyfy/mcp#1520). Before that the list was cut to fit
    with no way to reach the rest.
    """
    step = next((s for s in template["steps"] if s.get("id") == step_id), {})
    rules_now = [
        _render_rule(_describe_rule(rule, template), names)
        for rule in _assignment_rules_for_step(template, step_id)
    ]

    completed = 0
    not_open = 0
    for process in processes:
        tasks = process["tasks"]
        if any(t.get("status") in OPEN_TASK_STATUSES for t in tasks):
            continue
        if tasks and all(t.get("status") == COMPLETED_STATUS for t in tasks):
            completed += 1
        else:
            not_open += 1

    pairs = _open_tasks_in_order(processes)
    total = len(pairs)
    page = _page_of(pairs, offset)
    entries = [
        _open_task_entry(process, task, rule_checks[process["id"]], names) for process, task in page
    ]

    def assemble(count: int) -> Dict[str, Any]:
        shown = entries[:count]
        summary: Dict[str, Any] = {
            "processes_in_motion": processes_total,
            "processes_read": len(processes),
            "open_tasks": total,
            "open_tasks_returned": len(shown),
            "offset": offset,
            "processes_with_this_task_completed": completed,
            "processes_where_this_step_is_not_open": not_open,
            "open_tasks_an_old_rule_may_reassign": sum(
                1 for e in shown if e["may_be_reassigned_by_old_rule"] is True),
            "open_tasks_not_checked_for_old_rules": sum(
                1 for e in shown if e["may_be_reassigned_by_old_rule"] is None),
        }
        limits: List[str] = []
        if offset + len(shown) < total:
            summary["next_offset"] = offset + len(shown)
            limits.append(
                f"Open tasks {offset + 1} to {offset + len(shown)} of {total} are listed. "
                f"The rest are not in this result: call again with offset="
                f"{offset + len(shown)} for the next ones."
            )
        if not processes_complete:
            limits.append(
                f"Only the newest {PAGE_SIZE * MAX_RUN_PAGES} running processes were read"
                + (", and there are more." if processes_total is None else f", of {processes_total}.")
            )
        reasons = {rule_checks[process["id"]].get("not_checked") for process, _task in page[:count]}
        limits += [limit for reason, (_warning, limit) in _NOT_CHECKED.items() if reason in reasons]
        if not names.complete:
            limits.append(
                "Some people are shown by id only, because not every name was read."
            )
        result: Dict[str, Any] = {
            "template": {"id": template.get("id"), "title": template.get("title")},
            "step": {"id": step_id, "title": step.get("title"), "position": step.get("position")},
            "assignment_rules_now": rules_now,
            "summary": summary,
            "open_tasks": shown,
        }
        if limits:
            result["limits"] = limits
        return sanitize_for_user_text(result)

    if not entries:
        return assemble(0)
    # The one binary search the other list trims use (rule 16 in the repo
    # CLAUDE.md). It counts the next-offset line in every trial.
    return assemble(_largest_prefix_that_fits(len(entries), assemble))


def find_open_tasks(sdk, org_id: str, template_id: str, step_id: str,
                    started: float, offset: int = 0) -> Dict[str, Any]:
    """The reads behind ``find_open_tasks_for_step``, in order of importance.

    Only the processes holding a task on the requested page are checked for old
    rules, so a later page gets the same time budget as the first.
    """
    deadline = started + OPTIONAL_READS_BUDGET_SECONDS
    template = read_template_with_steps(sdk, org_id, template_id)
    step = next((s for s in template["steps"] if s.get("id") == step_id), None)
    if step is None:
        raise Refusal(
            f"Step {step_id} is not a step of the template {_quoted(template.get('title'))}. "
            "get_template_steps lists its steps and their ids."
        )
    if not step.get("alias"):
        # Without it no task can be found, which would read as "nothing is open".
        raise TallyfyUnexpectedResponseError(f"Step {step_id} came back without its alias")
    processes, complete, total = read_processes_in_motion(sdk, org_id, template_id, step["alias"])

    pairs = _open_tasks_in_order(processes)
    if offset and offset >= len(pairs):
        raise Refusal(
            f"offset={offset} is past the end: this step has {len(pairs)} open tasks "
            f"now, so the largest offset is {max(len(pairs) - 1, 0)}. offset=0 lists "
            "them from the start."
        )
    page = _page_of(pairs, offset)
    page_processes: List[dict] = []
    for process, _task in page:
        if all(p["id"] != process["id"] for p in page_processes):
            page_processes.append(process)

    # A process keeps this reason until it is read, also when the loop never reaches it.
    rule_checks: Dict[str, Dict[str, Any]] = {
        process["id"]: {"not_checked": OUT_OF_TIME} for process in page_processes
    }
    state: Dict[str, Any] = {}
    failed: List[TallyfyError] = []
    gets_every_check: Optional[bool] = None  # read once, when the first answer depends on it
    for process in page_processes:
        if time.monotonic() >= deadline:
            break
        try:
            version = read_launched_version(sdk, org_id, process["id"])
        except TallyfyError as exc:
            rule_checks[process["id"]] = {"not_checked": _why_not_read(process["id"], exc)}
            failed.append(exc)
            continue
        rules = _assignment_rules_for_step(version, step_id)
        executed: Set[str] = set()
        feed_complete = True
        if rules:
            try:
                executed, feed_complete = read_executed_automations(
                    sdk, org_id, process["id"], state, deadline
                )
            except OutOfTime:
                # A feed cut short by the clock cannot say which rules have not
                # fired, so this process is left not checked, like the ones the
                # loop never reaches (tallyfy/mcp#1520).
                break
            except TallyfyError as exc:
                rule_checks[process["id"]] = {"not_checked": _why_not_read(process["id"], exc)}
                failed.append(exc)
                continue
        older = bool(version.get("archived_at")) or (
            bool(version.get("last_updated")) and bool(template.get("last_updated"))
            and version.get("last_updated") != template.get("last_updated")
        )
        pending = [
            _describe_rule(rule, version, template["steps"]) for rule in rules
            if rule["automation"]["id"] not in executed
        ]
        if pending and gets_every_check is None:
            gets_every_check = _gets_every_check(sdk, org_id, failed)
        rule_checks[process["id"]] = {
            "older_version": older,
            "pending": pending,
            "may_have_fired": bool(pending) and not gets_every_check,
            "feed_incomplete": bool(rules) and not feed_complete,
        }

    names = _Names()
    wanted_users: Set[Any] = set()
    wanted_groups: Set[Any] = set()
    for rule in _assignment_rules_for_step(template, step_id):
        for action in rule["actions"]:
            names.collect(_buckets(action.get("assignees")), wanted_users, wanted_groups)
    for _process, task in page:
        names.collect(_buckets(task.get("owners")), wanted_users, wanted_groups)
    for check in rule_checks.values():
        for rule in check.get("pending", []):
            for action in rule["actions"]:
                names.collect(action["assignees"], wanted_users, wanted_groups)
    names.read(sdk, org_id, wanted_users, wanted_groups, deadline)
    report_failed_part("read every rule and name for find_open_tasks_for_step", *failed, *names.failed)

    return build_open_tasks_answer(
        template, step_id, processes,
        processes_complete=complete, processes_total=total,
        rule_checks=rule_checks, names=names, offset=offset,
    )


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

def register_automation_history_tools(mcp):
    """Register the tools that read what Tallyfy recorded about a process's rules."""

    @mcp.tool(
        name="explain_step_visibility",
        description=(
            "Explains why a step in a running process is shown or hidden, from the "
            "record Tallyfy keeps each time it checks an automation rule for that "
            "process. REQUIRED: 'process_id' (32-character hex). OPTIONAL: 'task_id', "
            "one task in that process, which narrows the answer to that step.\n\n"
            "The rules come from the template version the process launched from, "
            "which can differ from the template as it is today; 'launched_from' names "
            "that version. For each rule it returns the latest check: when it "
            "ran, whether it executed, each condition with the value the rule expects "
            "and whether it was met, and the actions it took, undid or left alone. "
            "'last_fired_at' says when a rule fired whose latest check did not.\n\n"
            "With 'task_id' the result also holds the task's status, every rule whose "
            "actions target that step, and 'reason', one paragraph built only from "
            "those rules and records. A step that a show rule targets is hidden when "
            "the process launches and appears only when one of its show rules fires; "
            "that hide leaves no record, so 'hidden_at_launch' states it from the "
            "template version. When no rule targets the step, 'evaluation' reads "
            "'no evaluation recorded' and 'reason' is null.\n\n"
            "Tallyfy leaves out a check about a task the account may not see, so 'no evaluation "
            "that this account may see' does not mean that no rule was checked. 'limits' says what "
            "else was not read.\n\n"
            "The record holds the expected value and met or not, never the value "
            "actually read. For a kick-off field, 'current_answer' is the answer as it "
            "reads now, which may have changed since the check, and "
            "'expected_value_is_not_an_option' marks a rule that expects text the "
            "field does not offer. Without 'task_id' the result lists every checked "
            "rule in time order plus 'rules_never_checked'. Read-only: it changes "
            "nothing."
        ),
        tags=["automation", "history", "visibility", "process", "read-only"],
        annotations=ToolAnnotations(
            title="Explain why a step is shown or hidden",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None,
    )
    @track_tool_execution("explain_step_visibility")
    @handle_tallyfy_errors("explain step visibility")
    def explain_step_visibility(
        process_id: ProcessId,
        task_id: OptionalTaskId = None,
    ) -> GenericDict:
        """
        Explain why a step in a running process is shown or hidden.

        Args:
            process_id: The running process (run) to explain, 32-character hex.
            task_id: Optional task in that process, to narrow the answer to one step.

        Returns:
            launched_from, the latest check of each rule, and for a task its status,
            the rules targeting its step, hidden_at_launch, evaluation and reason.
        """
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            run = read_run_with_version(sdk, org_id, process_id)
            tasks, tasks_complete = read_run_tasks(sdk, org_id, run)
            tasks_listed = bool(tasks)
            whole_list = tasks_listed and tasks_complete
            if task_id and not whole_list and all(t["id"] != task_id for t in tasks):
                tasks.append(read_asked_task(sdk, org_id, process_id, task_id))
            targets_gone = match_tasks_to_steps(sdk, org_id, run, tasks, task_id)
            checks, complete = read_automation_checks(sdk, org_id, process_id)
        result = build_explanation(
            run,
            tasks,
            checks,
            feed_complete=complete,
            tasks_complete=tasks_complete,
            tasks_listed=tasks_listed,
            targets_gone=targets_gone,
            task_id=task_id or None,
        )
        return ToolResult(content=result, structured_content=None)

    @mcp.tool(
        name="find_open_tasks_for_step",
        description=(
            "Lists the open tasks for one step of a template across every process still "
            "running from it, whichever version of the template each launched from, with each "
            "task's current assignees. REQUIRED: 'template_id' and 'step_id' (both "
            "32-character hex; the step id as get_template_steps returns it). OPTIONAL: "
            "'offset', the number of open tasks to skip, 0 by default.\n\n"
            "A task is open when it is not started or in progress, and a process counts as "
            "running when it is active or has a problem or an issue reported. Processes where the task is "
            "completed, hidden, or missing from the version they launched from are counted in "
            "'summary' and not listed.\n\n"
            "Each process runs the automation rules of the template version it launched from, "
            "so a rule changed on the template today never reaches it. Tallyfy fires a rule at "
            "most once per process: one that has fired cannot fire again, and one that has not "
            "can still fire on a later completion and set the assignees again. For each open "
            "task, 'old_assignment_rules' lists the assignment rules of its launched version "
            "that target this step and have not fired there, and "
            "'may_be_reassigned_by_old_rule' is true when there is one, false when there is "
            "none, and null when it was not checked, because time ran out or the process's rules "
            "could not be read; 'warning' says it in a "
            "sentence. Only an administrator gets every rule check, so for others a listed rule "
            "may have fired already. 'assignment_rules_now' holds the template's current "
            "assignment rules for the step, with the people they name.\n\n"
            f"At most {OPEN_TASKS_PAGE_SIZE} open tasks are listed per call, ordered by "
            "process name. "
            "'summary.open_tasks' counts all of them and 'summary.open_tasks_returned' the "
            "ones listed; when more remain, 'summary.next_offset' is the 'offset' that lists "
            "the next ones, and 'limits' says so.\n\n"
            "An unknown template id is an error, and a template with no running processes "
            "returns an empty 'open_tasks'. Read-only: it changes nothing. update_task with "
            "'owners' is what changes a task's assignees."
        ),
        tags=["automation", "history", "process", "task", "assignment", "read-only"],
        annotations=ToolAnnotations(
            title="Find the open tasks for a step in running processes",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None,
    )
    @track_tool_execution("find_open_tasks_for_step")
    @handle_tallyfy_errors("find open tasks for step")
    def find_open_tasks_for_step(
        template_id: TemplateId,
        step_id: StepId,
        offset: int = 0,
    ) -> GenericDict:
        """
        List the open tasks for one template step across the processes still running.

        Args:
            template_id: The template, 32-character hex. Covers every version of it.
            step_id: One step of that template, 32-character hex.
            offset: How many open tasks to skip, 0 or more. A result that does
                not hold every open task gives the next value as
                summary.next_offset (tallyfy/mcp#1520).

        Returns:
            template, step, assignment_rules_now, summary (with open_tasks,
            open_tasks_returned, offset and, when more remain, next_offset),
            open_tasks (each with its process, current assignees,
            old_assignment_rules, may_be_reassigned_by_old_rule and warning) and,
            when a cap was hit or the list was cut, limits.
        """
        if offset < 0:
            raise Refusal(f"offset must be 0 or more, got {offset}.")
        started = time.monotonic()
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            result = find_open_tasks(sdk, org_id, template_id, step_id, started, offset)
        return ToolResult(content=result, structured_content=None)
