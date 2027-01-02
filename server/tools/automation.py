"""
Automation Tools
Tools for managing template automation rules and analysis
"""

import json
import logging
import time
from typing import Annotated, Callable

from fastmcp.tools import ToolResult
from mcp.types import ToolAnnotations
from pydantic import Field
from tallyfy import TallyfyError

from metrics import track_tool_execution
from template_testing.checks import PLAN_STATE_ACTIVE, PLAN_STATE_INACTIVE
from template_testing.document import NotATemplateDocument
from template_testing.engine import (
    UnknownAnswerLabel,
    run_scenario,
    test_template_document,
)
from template_testing.mermaid import render_mermaid, steps_to_mark
from template_testing.references import orphaned_reference_ids
from template_testing.walk import DEFAULT_MAX_ASSIGNMENTS
from tools.template_mapping_validation import (
    ACTIONABLE_ID_ALIASES,
    ACTIONABLE_TYPE_MAP,
    ASSIGNMENT_ACTIONABLE_TYPES,
    _actionable_type_of,
    _has_assignees,
    escalation_problems,
    is_member_id,
    required_field_of,
)
from utils.auth_context import TALLYFY_API_BASE_URL, get_authenticated_credentials
from utils.authoring_payloads import (
    AutomationRuleCreateData,
    AutomationRuleUpdateData,
    documented_payload,
)
from utils.fastmcp_errors import (
    Fault,
    Refusal,
    handle_tallyfy_errors,
    report_failed_part,
    step_not_in_template,
)
from utils.fastmcp_types import (
    AutomationId,
    GenericDict,
    StepId,
    TemplateId,
)
from utils.sdk_client import TallyfySDK
from utils.sdk_reads import read_together, required_list
from utils.sdk_serializer import (
    MAX_RESULT_BYTES,
    _encoded_len,
    compact_dict_list_field,
    model_document,
    serialize_dataclass,
)
from utils.template_outline import outline_automation_read

logger = logging.getLogger(__name__)

# How many paths a call may walk for each independent group of automations. The
# default is also the most: with no upper bound, a call with 10**12 built every
# combination of the answers in memory and took the shared server down for every
# organization (tallyfy/mcp#1700). No description here, because one would replace
# the docstring's `Args:` entry.
MaxAssignments = Annotated[int, Field(ge=1, le=DEFAULT_MAX_ASSIGNMENTS)]

# How many seconds after a call began the walk of its template winds down and reports what
# it has. The chat waits 45 seconds for a tool, and on 2026-12-26 the production server took
# about 30 for all the work one call may do (tallyfy/mcp#1982). Nothing here cuts
# the read short, so after a slow one the walk still gets a little time: most templates need
# far less, and a report that tried one path only looks like a list of faults.
MOST_SECONDS = 20.0
LEAST_SECONDS_TO_WALK = 2.0


def _time_to_walk(began: float) -> Callable[[], bool]:
    """Says when a walk that starts now is out of time, in a call that ``began`` then."""
    end = max(began + MOST_SECONDS, time.monotonic() + LEAST_SECONDS_TO_WALK)
    return lambda: time.monotonic() >= end


def _bounded_automation_read(
    result, list_key: str, item_label: str, *, outline=None, offset: int = 0,
    offset_param: str = "offset",
):
    """Keep an automation read under the response ceiling, and say when it does not fit.

    ``analyze_template_automations`` and ``suggest_automation_consolidation``
    returned their lists with no size control, so a template with enough rules
    went over the ceiling and the client cut it with nothing saying so
    (tallyfy/mcp#986, reproduced on staging: 60 rules answered 42,551 bytes).
    A result that fits comes back unchanged and unmarked.

    **analyze pages (#1668).** It passes ``outline=outline_automation_read``
    and ``offset_param="rule_offset"``. Cutting its rule list was a dead end:
    on the 247-step, 69-rule fixture the map of every step title took 15,248
    bytes, 11 rules fitted beside it, and the other 58 could not be reached.
    Now each part holds as many whole rules as fit, a step map cut to the
    steps those rules name, and the redundant groups those rules head, and
    ``_truncated`` names the next ``rule_offset``. This replaced the
    ``secondary`` second trim of ``redundant_groups``: a group now rides with
    its first rule, so no part carries every group. KNOWN BOUNDARY, the one
    every caller of the shared search has: a part holds at least one rule, so
    ONE rule whose groups are over the ceiling on their own (well over a
    hundred identical rules with long aliases) comes back over it, still
    marked, and the next part is still reachable.

    **suggest trims.** It passes no outline, so the shared trimmer cuts the
    priority-sorted ``suggestions`` with ``_truncated: "Showing N of M
    suggestions"`` and leaves the summary's true totals alone.

    This sits at module level on purpose. A tool body that names
    ``compact_dict_list_field`` joins the template-read sweep in
    ``test_tool_descriptions.py``, whose required tokens are about template
    steps. These reads carry their own guard,
    ``TestAutomationReadsAreBounded``.
    """
    return compact_dict_list_field(
        result, list_key, item_label=item_label,
        outline=outline, offset=offset, offset_param=offset_param,
    )


def register_automation_tools(mcp):
    """Register all automation tools with the MCP server"""

    # Map user-friendly conditionable_type values to the API's PascalCase enum.
    # API validates: 'required|in:Capture,Prerun,Step' (case-sensitive PascalCase).
    # LLMs often guess shorthand names, causing 422 errors (MCP-3X).
    _CONDITIONABLE_TYPE_MAP = {
        # Step variants — API expects "Step"
        "step": "Step",
        "steps": "Step",
        "bluprint_step": "Step",
        "bluprint\\step": "Step",
        "checklist_step": "Step",
        "task": "Step",
        "task_step": "Step",
        # Form field / capture variants — API expects "Capture"
        "field": "Capture",
        "capture": "Capture",
        "form_field": "Capture",
        "bluprint\\capture": "Capture",
        "form": "Capture",
        "input": "Capture",
        # Kickoff / prerun variants — API expects "Prerun"
        "prerun": "Prerun",
        "kickoff": "Prerun",
        "kickoff_field": "Prerun",
        "pre_run": "Prerun",
    }

    # Map common LLM-guessed operation values to API-expected values.
    # API validates step operations: completed, reopened, approved, rejected,
    # acknowledged, expired, not_assigned.
    # API validates field operations: contains, not_contains, equals, not_equals,
    # equals_any, greater_than, less_than, is_empty, is_not_empty.
    _OPERATION_MAP = {
        "is": "completed",
        "complete": "completed",
        "is_complete": "completed",
        "is_completed": "completed",
        "done": "completed",
        "finished": "completed",
        "reopen": "reopened",
        "is_reopened": "reopened",
        "approve": "approved",
        "is_approved": "approved",
        "reject": "rejected",
        "is_rejected": "rejected",
        "acknowledge": "acknowledged",
        "is_acknowledged": "acknowledged",
        "expire": "expired",
        "is_expired": "expired",
        "unassigned": "not_assigned",
        "is_not_assigned": "not_assigned",
        "equal": "equals",
        "is_equal": "equals",
        "not_equal": "not_equals",
        "does_not_equal": "not_equals",
        "contain": "contains",
        "does_not_contain": "not_contains",
        "empty": "is_empty",
        "not_empty": "is_not_empty",
    }

    # Step-condition operations. For these, `statement` is a TIME CLAUSE, not a
    # value to compare against — the operation alone names the event.
    _STEP_OPERATIONS = {
        "completed", "reopened", "approved", "rejected",
        "acknowledged", "expired", "not_assigned",
    }

    # The four time clauses api-v2 switches on. StepCondition::timeClauseFulfilled()
    # returns false for anything it does not recognise — INCLUDING null — so a step
    # condition with no statement is permanently unsatisfiable and its automation
    # silently never fires (mcp#571, api-v2#9636). The web UI writes the 'any_time'
    # sentinel into every step condition it creates; we emit the same thing so an
    # API-built automation behaves identically to a hand-built one.
    _STEP_STATEMENT_ANY_TIME = "any_time"
    _STEP_TIME_CLAUSES = {"any_time", "on-time", "early_24", "late_24"}

    # Pure spelling variants only. Deliberately NOT mapped: bare "early"/"late",
    # which could mean either the 24-hour clause or simply before/after the
    # deadline — an ambiguity we pass through rather than guess at.
    _STEP_TIME_CLAUSE_ALIASES = {
        "on_time": "on-time",
        "ontime": "on-time",
        "early-24": "early_24",
        "early24": "early_24",
        "late-24": "late_24",
        "late24": "late_24",
    }

    # What an LLM sends when it means "no time restriction" — usually by echoing
    # the operation into the statement slot.
    _STEP_ANY_TIME_SYNONYMS = {
        "", "any", "anytime", "always", "complete", "completed",
        "done", "true", "yes", "none", "null",
    }

    # Map LLM-guessed action_type to API-expected values.
    # API validates: DoableAction::$actions_types, which are the keys of
    # _ACTION_VERBS_BY_TYPE below.
    _ACTION_TYPE_MAP = {
        "escalate": "escalation",
        "raise_escalation": "escalation",
        "assign": "assignment",
        "assignee": "assignment",
        "assign_user": "assignment",
        "add_assignee": "assignment",
        "reassign": "assignment",
        "show": "visibility",
        "hide": "visibility",
        "show_hide": "visibility",
        "reopen_step": "status",
        "set_deadline": "deadline",
        "emit_webhook": "webhook",
        "send_webhook": "webhook",
        "required": "field_requirement",
        "make_required": "field_requirement",
        "field_required": "field_requirement",
        "set_required": "field_requirement",
        "set_not_required": "field_requirement",
    }

    # Shorthands an LLM reaches for that Tallyfy has no action for. These were
    # briefly mapped to "status", whose only verb is `reopen` (DoableAction.php
    # $actions_verbs has no complete verb), so _INFERABLE_VERBS below turned a
    # request to COMPLETE a step into one that REOPENED it. Removing the mapping
    # stopped the wrong action but left a bare 422 that names no cause, which is
    # how the kickoff contract bug stayed undiagnosed for seven months. Say why.
    _UNSUPPORTED_ACTION_TYPES = {
        "complete": (
            "Tallyfy automations cannot complete a step. The only status action "
            "is 'reopen' (action_type='status'). To make a step finish on its own, "
            "look at the step's own settings rather than an automation rule."
        ),
        "complete_step": (
            "Tallyfy automations cannot complete a step. The only status action "
            "is 'reopen' (action_type='status'). To make a step finish on its own, "
            "look at the step's own settings rather than an automation rule."
        ),
    }

    # Map LLM-guessed action_verb to API-expected values.
    # API validates: DoableAction::$actions_verbs, which are the values of
    # _ACTION_VERBS_BY_TYPE below.
    _ACTION_VERB_MAP = {
        "escalate": "raise_escalation",
        "escalation": "raise_escalation",
        "add_assignee": "assign",
        "add_assignees": "assign",
        "reassign": "assign",
        "remove_assignee": "unassign",
        "remove_assignees": "unassign",
        "clear": "clear_assignees",
        "webhook": "emit_webhook",
        "send_webhook": "emit_webhook",
        "set_deadline": "deadline",
        "require": "set_required",
        "required": "set_required",
        "make_required": "set_required",
        "optional": "set_not_required",
        "make_optional": "set_not_required",
        "not_required": "set_not_required",
    }

    # action_type constrains action_verb — the two are NOT independent. Mirrors
    # DoableActionValidator::acceptedActionVerbs()
    # (app/Http/Requests/Checklists/AutomatedActions/DoableActionValidator.php:71-85).
    # A pair outside this map is rejected by the API with
    # "The action verb only accepts ...", so catch it locally with a better message.
    _ACTION_VERBS_BY_TYPE = {
        "visibility": ["show", "hide"],
        "deadline": ["deadline"],
        "status": ["reopen"],
        "assignment": ["assign", "assign_only", "clear_assignees", "unassign"],
        "webhook": ["emit_webhook"],
        "escalation": ["raise_escalation"],
        "field_requirement": ["set_required", "set_not_required"],
    }

    # Types with exactly one legal verb — safe to infer when the caller omits it.
    _INFERABLE_VERBS = {
        t: v[0] for t, v in _ACTION_VERBS_BY_TYPE.items() if len(v) == 1
    }

    # 'then_actions.*.deadline.unit'   => in:minutes,hours,days,weeks,months
    # 'then_actions.*.deadline.option' => in:before,from
    # 'then_actions.*.deadline.value'  => integer
    # Each is required_with the deadline object, so a partial deadline 422s.
    _DEADLINE_UNITS = ["minutes", "hours", "days", "weeks", "months"]
    _DEADLINE_OPTIONS = ["before", "from"]

    # 'conditions.*.logic' => in:and,or  (per-condition, NOT a top-level field)
    _CONDITION_LOGIC_VALUES = ["and", "or"]

    # ------------------------------------------------------------------
    # Field-referenced assignees (mcp#1056)
    # ------------------------------------------------------------------
    # "Assign this step to whoever was picked in that form field" is carried by
    # `actionable_id` + `actionable_type` ON THE ACTION, never inside `assignees`.
    # AutomatedActionRequest.php:41-42 -- each is `required_with` the other, and
    # actionable_type is `in:Capture,Prerun,Step`. At run time
    # BaseAction::applyAssignmentActionOnTarget() reads the field's stored value
    # and only falls back to a static `assignees` when the field is empty.
    #
    # Measured against the REAL staging API on 2026-09-02, throwaway template,
    # positive control (a static user id) 201 and negative control (an assignment
    # with neither assignees nor actionable) HTTP 500 on the same run:
    #   Prerun  -> kickoff assignees_form field, no `assignees` key at all   201
    #   Capture -> step    assignees_form field                              201
    #   Prerun  -> text field carrying field_validation ["email"]            201
    #   Prerun  -> plain text field                     422 "should be ... type"
    #   Step    -> any step, with action_type assignment                     422
    #   actionable_id with no actionable_type                        422 required_with
    # The vocabulary is SHARED with template_mapping_validation.py rather than
    # copied here. That validator runs BEFORE this build chain, and a copy is
    # exactly how the first cut of mcp#1056 diverged: this module folded six
    # aliases and the validator checked the literal key, so a mapping written
    # with `from_field` was reported as having no assignees.
    _ACTIONABLE_TYPE_MAP = ACTIONABLE_TYPE_MAP
    _ASSIGNMENT_ACTIONABLE_TYPES = ASSIGNMENT_ACTIONABLE_TYPES

    # Keys a model reaches for when it means "assign from this field". None is an
    # api-v2 key; all fold onto actionable_id. The TYPE is never guessed from an
    # id -- a 32-hex id alone cannot say whether it is a kickoff field or a step
    # field, and resolving that silently is how a rule gets built against the
    # wrong object (rule 17: never resolve an ambiguity silently).
    _ACTIONABLE_ID_ALIASES = ACTIONABLE_ID_ALIASES

    def _is_object_id(value) -> bool:
        """True for a Tallyfy object id: 32 hex characters, no hyphens.

        A user id is an INTEGER, so a 32-hex string in a user-id position is
        never a user. That is the whole discriminator this module needs, and it
        is why a field id can be caught here rather than at the API.
        """
        return (
            isinstance(value, str)
            and len(value) == 32
            and all(c in "0123456789abcdefABCDEF" for c in value)
        )

    _FIELD_REF_HINT = (
        "To assign a step to whoever was chosen in a form field, do NOT put the "
        "field id where a user id goes. Put it on the action itself: "
        '"actionable_id": "<field id>" plus "actionable_type": "kickoff" for a '
        'kickoff field or "field" for a form field on a step, and leave '
        '"assignees" out. The field must be an assignee-picker (assignees_form) '
        "or a text field validated as an email."
    )

    def _as_user_id(value, where: str) -> int:
        """Coerce one entry of an assignee `users` bucket, or say why it cannot be.

        api-v2 folds this bucket with int(), so anything int() refuses used to
        escape as an uncaught ValueError and reach the caller as an opaque
        `internal_error` (mcp#1056). Both failure shapes now name their fix.
        """
        if _is_object_id(value):
            raise Refusal(
                f"{where} carries {value!r}, which is a 32-character Tallyfy "
                f"object id, not a user id. User ids are integers. "
                f"{_FIELD_REF_HINT}"
            )
        if isinstance(value, bool):
            raise Refusal(f"{where} must be an integer user id - got {value!r}.")
        try:
            return int(value)
        except (TypeError, ValueError):
            raise Refusal(
                f"{where} must be an integer user id - got {value!r}. Use "
                f'"guests" for an email address, "groups" for a group id.'
            )

    def _as_recipient_id(value) -> int:
        """Coerce one member id in an escalation's `assignees.users`.

        The same int() fold as _as_user_id, because an escalation keeps its
        recipients in the assignment action's storage (tallyfy/api-v2#11737).
        Which values pass is is_member_id, shared with validate_template_mapping
        so the two refuse the same entries. The hints differ from an
        assignment's: an escalation cannot read people from a field and cannot
        go to a guest, and a group id is 32-hex too, so that is the likely
        mix-up when a 32-hex id lands here.
        """
        if is_member_id(value):
            return int(value)
        hint = (
            'A group id goes in "groups"; a member id is an integer from '
            "get_organization_users. An escalation cannot go to a guest."
        )
        if _is_object_id(value):
            raise Refusal(
                f"assignees.users carries {value!r}, which is a 32-character "
                f"Tallyfy object id, not a member id. {hint}"
            )
        raise Refusal(
            f"assignees.users must hold integer member ids - got {value!r}. {hint}"
        )

    def _normalize_actionable(act: dict) -> None:
        """Resolve the field-reference pair, and refuse a half-written one."""
        for alias in _ACTIONABLE_ID_ALIASES:
            value = act.pop(alias, None)
            if value is not None and not act.get("actionable_id"):
                act["actionable_id"] = value

        raw_type = act.get("actionable_type")
        if raw_type:
            resolved = _ACTIONABLE_TYPE_MAP.get(str(raw_type).strip().lower())
            if resolved:
                act["actionable_type"] = resolved

        has_id = bool(act.get("actionable_id"))
        has_type = bool(act.get("actionable_type"))
        if has_id != has_type:
            missing = "actionable_type" if has_id else "actionable_id"
            raise Refusal(
                f"actionable_id and actionable_type must be sent together; "
                f"{missing} is missing. actionable_type is \"kickoff\" for a "
                f'kickoff field, "field" for a form field on a step, or "step" '
                f"for a step (deadline actions only)."
            )

        if not has_id:
            return

        if not _is_object_id(act["actionable_id"]):
            raise Refusal(
                f"actionable_id must be a 32-character hex id with no hyphens - "
                f"got {act['actionable_id']!r}."
            )
        if act["actionable_type"] not in ("Capture", "Prerun", "Step"):
            raise Refusal(
                f"actionable_type must be \"kickoff\", \"field\" or \"step\" - "
                f"got {raw_type!r}."
            )
        if (
            act.get("action_type") == "assignment"
            and act["actionable_type"] not in _ASSIGNMENT_ACTIONABLE_TYPES
        ):
            raise Refusal(
                "an assignment action cannot take its assignees from a step; "
                'actionable_type must be "kickoff" or "field" and must name an '
                "assignee-picker (assignees_form) field, or a text field "
                "validated as an email."
            )

    def _normalize_field_requirement(act: dict) -> None:
        """Put the field under target_field_id, the one key api-v2 reads for this action.

        A stored rule that is sent back names it in actionable_id (required_field_of).
        api-v2 writes that key itself, so it is not sent.
        """
        if act.get("action_type") != "field_requirement":
            return
        field_id, kind = required_field_of(act), _actionable_type_of(act)
        for key in ("actionable_id", "actionable_type", *_ACTIONABLE_ID_ALIASES):
            act.pop(key, None)
        if kind not in (None, "Capture") or not _is_object_id(field_id):
            raise Refusal(
                "a field_requirement action needs target_field_id: the 32-character hex "
                "id of a form field on the step in target_step_id, never of a kickoff "
                f"field or a step - got {field_id!r}."
            )
        act["target_field_id"] = field_id

    def _validate_assignment(act: dict) -> None:
        """An assignment must say WHO, either statically or from a field.

        Neither is HTTP 500 `Undefined array key "assignees"`, not a 422:
        DoableActionValidator::doAssigneesHaveErrorMessage() indexes the key
        without checking it exists. Measured live on staging for both `assign`
        and `unassign`; `clear_assignees` is exempt in that same method and
        really does return 201 with nothing.
        """
        if act.get("action_type") != "assignment":
            return
        if act.get("action_verb") == "clear_assignees":
            return
        if act.get("actionable_id"):
            return
        # _has_assignees is the transcription of
        # DoableActionValidator::doAssigneesHaveErrorMessage(), imported rather
        # than copied so the build tool and the validator cannot disagree.
        if _has_assignees(act):
            return
        raise Refusal(
            "an assignment action must say who to assign. Either "
            '"assignees": {"users": [<int>], "guests": ["<email>"], '
            '"groups": ["<id>"]} with at least one entry, or a field reference '
            f"- {_FIELD_REF_HINT}"
        )

    def _validate_escalation(act: dict) -> None:
        """An escalation needs members or groups, no guests, and its comment text.

        api-v2 answers each gap with a 422 (tallyfy/api-v2#11737, AC 7). The
        check is escalation_problems, shared with validate_template_mapping so
        the validator and this build tool cannot disagree (tallyfy/mcp#1740).
        """
        if act.get("action_type") != "escalation":
            return
        problems = escalation_problems(act)
        if problems:
            raise Refusal(
                "an escalation action " + "; it ".join(problems) + ". Send "
                '"assignees": {"users": [<member id>], "groups": ["<group id>"]} '
                'with at least one entry, and "comment_content": "<the text>".'
            )

    def _validate_action_pair(act: dict) -> None:
        """Reject an action_type/action_verb pair the API would refuse."""
        at = act.get("action_type")
        av = act.get("action_verb")

        accepted = _ACTION_VERBS_BY_TYPE.get(at)
        if accepted is None:
            raise Refusal(
                f"action_type must be one of "
                f"{', '.join(sorted(_ACTION_VERBS_BY_TYPE))} - got {at!r}."
            )

        if av in accepted:
            return

        message = (
            f"action_verb {av!r} is not valid for action_type {at!r}. "
            f"{at!r} accepts: {', '.join(accepted)}."
        )
        # If the verb is legal but under a different type, name that type —
        # e.g. reopen belongs to 'status', never to 'visibility'.
        owner = next(
            (t for t, verbs in _ACTION_VERBS_BY_TYPE.items() if av in verbs), None
        )
        if owner:
            message += f" The verb {av!r} belongs to action_type '{owner}'."
        raise Refusal(message)

    def _validate_deadline(act: dict) -> None:
        """A deadline action needs a COMPLETE {value, option, unit} object."""
        if act.get("action_type") != "deadline":
            return
        dl = act.get("deadline")
        if not isinstance(dl, dict):
            raise Refusal(
                'A deadline action requires a complete deadline object: '
                '{"value": <int>, "unit": "minutes|hours|days|weeks|months", '
                '"option": "before|from"}. All three keys are required together.'
            )
        missing = [k for k in ("value", "unit", "option") if dl.get(k) in (None, "")]
        if missing:
            raise Refusal(
                f"deadline is missing required key(s): {', '.join(missing)}. "
                'All of value, unit and option must be sent together, e.g. '
                '{"value": 3, "unit": "days", "option": "from"}.'
            )
        if not isinstance(dl["value"], int) or isinstance(dl["value"], bool):
            raise Refusal(f"deadline.value must be an integer - got {dl['value']!r}.")
        if dl["unit"] not in _DEADLINE_UNITS:
            raise Refusal(
                f"deadline.unit must be one of {', '.join(_DEADLINE_UNITS)} "
                f"- got {dl['unit']!r}."
            )
        if dl["option"] not in _DEADLINE_OPTIONS:
            raise Refusal(
                f"deadline.option must be one of {', '.join(_DEADLINE_OPTIONS)} "
                f"- got {dl['option']!r}. 'before' counts backwards from the "
                f"anchor, 'from' counts forwards."
            )

    def _normalize_actions(actions: list) -> list:
        """Resolve shorthand action_type/action_verb and fix assignee payload."""
        for act in actions:
            # Normalize action_type
            at = act.get("action_type", "")
            if at:
                if at.lower() in _UNSUPPORTED_ACTION_TYPES:
                    raise Refusal(_UNSUPPORTED_ACTION_TYPES[at.lower()])
                resolved = _ACTION_TYPE_MAP.get(at.lower())
                if resolved:
                    act["action_type"] = resolved

            # Normalize action_verb
            av = act.get("action_verb", "")
            if av:
                resolved = _ACTION_VERB_MAP.get(av.lower())
                if resolved:
                    act["action_verb"] = resolved
            elif act.get("action_type") in _INFERABLE_VERBS:
                # deadline/status/webhook each accept exactly one verb, so an
                # omitted verb is unambiguous rather than an error.
                act["action_verb"] = _INFERABLE_VERBS[act["action_type"]]

            # Resolve a field reference (actionable_id + actionable_type) before
            # the static-assignee fold, so a caller who gave one is not then
            # asked for the other (mcp#1056).
            _normalize_field_requirement(act)
            _normalize_actionable(act)

            # Fix LLM-guessed assignee payloads → API "assignees" format.
            # LLMs often send: subject:{type:"member",id:123} or user_id:123
            # API expects: assignees:{users:[123],guests:[],groups:[]}
            if act.get("action_type") == "assignment" and "assignees" not in act:
                users = []
                guests = []
                # Extract from "subject" (common LLM pattern)
                subject = act.pop("subject", None)
                if isinstance(subject, dict):
                    sid = subject.get("id")
                    if sid is not None:
                        if isinstance(sid, str) and "@" in sid:
                            guests.append(sid)
                        else:
                            users.append(_as_user_id(sid, "subject.id"))
                # Extract from flat "user_id" / "user_ids"
                uid = act.pop("user_id", None)
                if uid is not None:
                    users.append(_as_user_id(uid, "user_id"))
                uids = act.pop("user_ids", None)
                if isinstance(uids, list):
                    users.extend(_as_user_id(u, "user_ids") for u in uids)
                # Extract from flat "email" / "guest_email"
                email = act.pop("email", None) or act.pop("guest_email", None)
                if email:
                    guests.append(email)
                if users or guests:
                    act["assignees"] = {"users": users, "guests": guests}

            # A caller-supplied `assignees` bucket skips the fold above entirely,
            # so it needs its own pass: a field id here is the failure mode that
            # passed every local guard and reached the API as
            # "Some users are not valid members of this organization", which
            # names membership rather than the actual mistake (mcp#1056).
            buckets = act.get("assignees")
            if act.get("action_type") == "assignment" and isinstance(buckets, dict):
                # `assignees` is newFromArray's own alias for the users bucket.
                for key in ("users", "assignees"):
                    supplied = buckets.get(key)
                    if isinstance(supplied, list):
                        buckets[key] = [
                            _as_user_id(u, f"assignees.{key}") for u in supplied
                        ]
            elif act.get("action_type") == "escalation" and isinstance(buckets, dict):
                # Same storage as an assignment's people (tallyfy/api-v2#11737),
                # so the same int() coercion, with a hint that fits a recipient.
                supplied = buckets.get("users")
                if isinstance(supplied, list):
                    buckets["users"] = [_as_recipient_id(u) for u in supplied]

            # Only after normalisation can the pair be judged.
            _validate_action_pair(act)
            _validate_deadline(act)
            _validate_assignment(act)
            _validate_escalation(act)

        return actions

    def _normalize_conditions(conditions: list) -> list:
        """Resolve shorthand conditionable_type and operation values."""
        for cond in conditions:
            # Normalize conditionable_type
            ct = cond.get("conditionable_type", "")
            if ct:
                resolved = _CONDITIONABLE_TYPE_MAP.get(ct.lower())
                if resolved:
                    cond["conditionable_type"] = resolved

            # Normalize operation
            op = cond.get("operation", "")
            if op:
                resolved_op = _OPERATION_MAP.get(op.lower())
                if resolved_op:
                    cond["operation"] = resolved_op

            # For step operations, `statement` is the TIME CLAUSE. Emit the
            # 'any_time' sentinel the web UI emits rather than null: api-v2's
            # StepCondition::timeClauseFulfilled() falls through to false on a
            # null statement, which makes the whole condition unsatisfiable and
            # the automation silently never fires. This normalizer used to clear
            # 'any_time' TO null, which is what produced 162 dead conditions for
            # one customer (mcp#571).
            final_op = cond.get("operation", "")
            if final_op in _STEP_OPERATIONS:
                stmt = cond.get("statement")
                normalized = str(stmt).strip().lower() if stmt is not None else ""

                if normalized in _STEP_TIME_CLAUSES:
                    cond["statement"] = normalized
                elif normalized in _STEP_TIME_CLAUSE_ALIASES:
                    cond["statement"] = _STEP_TIME_CLAUSE_ALIASES[normalized]
                elif normalized in _STEP_ANY_TIME_SYNONYMS:
                    cond["statement"] = _STEP_STATEMENT_ANY_TIME
                # Anything else passes through untouched — api-v2 stays the
                # authority on values we cannot prove we understand.

            # 'conditions.*.statement' => 'present' in AutomatedActionRequest.
            # Laravel's `present` requires the KEY to exist (null is fine), so a
            # condition that simply omits it is a 422. Step conditions legitimately
            # carry no statement — the operation alone is the trigger — which is
            # exactly the case an LLM tends to omit.
            cond.setdefault("statement", None)

            # Per-condition AND/OR. There is NO top-level condition_logic field in
            # api-v2; the boolean join lives on each condition as `logic`
            # (AutomatedActionRequest: 'conditions.*.logic' => 'in:and,or',
            # persisted to Rule.logic).
            logic = cond.get("logic")
            if logic is not None:
                normalized_logic = str(logic).strip().lower()
                if normalized_logic not in _CONDITION_LOGIC_VALUES:
                    raise Refusal(
                        f"condition 'logic' must be 'and' or 'or' - got {logic!r}."
                    )
                cond["logic"] = normalized_logic

        return conditions

    # What the caller may call each replaceable list, mapped to the key the
    # STORED rule uses. AutomatedActionTransformer.php:18 emits `then_actions`;
    # the SDK maps a caller's `actions` onto that same key before the PUT.
    _REPLACEABLE_LISTS = (
        ("conditions", ("conditions",)),
        ("then_actions", ("actions", "then_actions")),
    )

    def _stored_automation_rule(sdk, org_id: str, template_id: str, automation_id: str):
        """Re-read one automation rule as the SDK's AutomatedAction. Fails CLOSED.

        Deliberately the SAME read the SDK makes moments later inside
        `update_automation_rule` (a template read with `with=automated_actions`)
        rather than a narrower endpoint, so the guard and the read-merge can
        never disagree about what "stored" means.

        Nothing is sent when the rule cannot be established, which is the
        contract SDK 4.0's `update_automation_rule` keeps for the same read
        (TallyfyUnexpectedResponseError for an unreadable automated_actions,
        TallyfyNotFoundError for a rule not on the template). A failed read
        raises as it came; None (not read) refuses as upstream_error;
        an unknown rule id is TallyfyNotFoundError (404).
        """
        from tallyfy import TallyfyNotFoundError

        template = sdk.templates.get_template(
            org_id, template_id=template_id, with_="automated_actions"
        )
        # ChecklistTransformer always sends `automated_actions`
        # (ChecklistTransformer.php:61), so None (SDK 4.0: not read) is a read
        # nothing can be judged from, not a template with no rules.
        automations = required_list(
            template.automated_actions,
            f"the automation rules of template {template_id}",
        )
        for rule in automations:
            if str(rule.id) == str(automation_id):
                return rule
        raise TallyfyNotFoundError(
            f"Automation rule {automation_id} is not on template {template_id}. "
            f"Nothing was sent. Read the template's rules with "
            f"analyze_template_automations to find the right id."
        )

    def _submitted_list(automation_data: dict, caller_keys):
        """Return the caller's list for one replaceable slot, or None if untouched.

        None and an empty list are different answers. None means the caller never
        mentioned the slot, which the SDK refills from its own fetch, so nothing
        is destroyed. An empty list means "replace with nothing", which deletes
        every stored row and IS what this guard exists to catch.
        """
        for key in caller_keys:
            if key in automation_data:
                value = automation_data[key]
                return value if isinstance(value, list) else None
        return None

    def _guard_shorter_list(sdk, org_id, template_id, automation_id, automation_data,
                            confirm_replace: bool) -> None:
        """Refuse a submitted conditions/actions list SHORTER than the stored one.

        api-v2 syncs each list BY ID and force-deletes every stored row whose id
        is absent from the submission::

            $currentRules->whereNotIn('id', $ids)->each(fn ($r) => $r->forceDelete());

        (`AutomatedAction::syncRulesConditions` and `syncDoableActions`,
        app/Models/AutomatedAction.php:108-110.) It then answers **HTTP 200 and
        reports nothing**, so the API cannot tell the caller what it destroyed
        and pass-through is not the safe default here. This is the only place in
        the round trip where the loss is visible before it happens.

        ⚠️ **FAILS CLOSED when the stored rule cannot be read** (since
        tallyfy/mcp#1545). It used to fail open, so that a transient fault on
        this read did not become a refusal whose only escape was
        `confirm_replace=True`. SDK 4.0's `update_automation_rule` now refuses,
        sending nothing, whenever its own identical read cannot establish the
        rule, so failing open here bought nothing but the one window where this
        read failed and the SDK's succeeded, and in that window a short list
        went through unguarded. Now an unreadable read refuses, retryably, and
        the refusal never names `confirm_replace`, which is not the fix for it.

        It compares COUNTS, not id sets. A submission of the same length that
        swaps one row for another is a deliberate edit and is allowed through;
        what this catches is the shape that silently loses data, which is
        sending fewer rows than are stored.
        """
        wanted = [
            (stored_key, submitted)
            for stored_key, caller_keys in _REPLACEABLE_LISTS
            if (submitted := _submitted_list(automation_data, caller_keys)) is not None
        ]
        if not wanted or confirm_replace:
            return

        rule = _stored_automation_rule(sdk, org_id, template_id, automation_id)

        for stored_key, submitted in wanted:
            # AutomatedAction.conditions / .then_actions. AutomatedActionTransformer
            # always sends both lists (formatRules, formatDoableActions), so None
            # is a read that did not carry them: refuse rather than guess.
            stored = required_list(
                getattr(rule, stored_key),
                f"the stored {stored_key} of automation rule {automation_id}",
            )
            if len(submitted) >= len(stored):
                continue
            raise Refusal(
                f"Refusing to update: you sent {len(submitted)} {stored_key} where "
                f"{len(stored)} are stored. This PUT REPLACES the list wholesale, so "
                f"Tallyfy would permanently delete the {len(stored) - len(submitted)} "
                "you left out, answer HTTP 200 and warn nobody. Read the rule with "
                "analyze_template_automations, then resend EVERY entry you want to "
                "keep, verbatim and including its 'id'. If deleting them is genuinely "
                "what you want, repeat this call with confirm_replace=True."
            )

    def _apply_condition_logic(automation_data: dict) -> None:
        """Translate the non-existent top-level condition_logic to per-condition logic.

        `condition_logic` is not a field api-v2 has ever had — the SDK forwards it
        verbatim and AutomatedActionsController strips it via onlyValidatedFields(),
        so any AND/OR intent expressed that way was silently dropped and every rule
        fell back to the API default. Fold it onto each condition, where the API
        actually reads it, and drop the dead key so it is not sent.
        """
        if "condition_logic" not in automation_data:
            return

        logic = automation_data.pop("condition_logic")
        if logic is None:
            return

        normalized = str(logic).strip().lower()
        if normalized not in _CONDITION_LOGIC_VALUES:
            raise Refusal(
                f"condition_logic must be 'and' or 'or' - got {logic!r}."
            )
        for cond in automation_data.get("conditions") or []:
            # An explicit per-condition logic always wins.
            cond.setdefault("logic", normalized)

    def _default_alias(automation_data: dict) -> str:
        """Build an automated_alias when the caller omits one.

        api-v2 requires it (AutomatedActionRequest.php:15,
        'automated_alias' => 'required|string|max:300'), and the SDK create path
        emits it ONLY when `alias` is present (it maps alias to automated_alias and
        never reads automated_alias itself), so a create with no alias returns 422.
        Derive a short, readable label from the actions rather than pushing an
        undocumented required field back onto the caller.
        """
        actions = automation_data.get("actions") or []
        verbs = []
        for a in actions:
            if isinstance(a, dict):
                v = a.get("action_verb") or a.get("action_type")
                if v and str(v) not in verbs:
                    verbs.append(str(v))
        label = ("Auto: " + ", ".join(verbs)) if verbs else "Automation rule"
        return label[:300]

    def _ensure_automated_alias(automation_data: dict) -> None:
        """Guarantee automation_data carries an `alias` the SDK will forward.

        Accepts either `alias` or the api-v2 field name `automated_alias`; when both
        are absent, generates one. Preserves the caller's value, capped at the
        api-v2 limit of 300 characters. Without this, a create that follows the
        documented conditions+actions contract fails with a 422 on the missing
        automated_alias (tallyfy/mcp#617).
        """
        alias = automation_data.get("alias") or automation_data.get("automated_alias")
        if not alias:
            alias = _default_alias(automation_data)
        automation_data["alias"] = str(alias)[:300]
        # The SDK create only reads `alias`; drop the api-v2 field name so the
        # payload carries a single, canonical key.
        automation_data.pop("automated_alias", None)

    @mcp.tool(
        name="create_automation_rule",
        description="""Create conditional automation (if-then rules).

A conditional SECTION ("C only if amount > 5000") is ONE show rule: a show action
hides its step at launch until the condition is met, with no hide rule.
Automations need a Pro plan or trial.

REQUIRED: 'template_id' + 'automation_data' (`conditions`+`actions`).

action_type CONSTRAINS action_verb:
  visibility -> show|hide  deadline -> deadline  status -> reopen
  webhook -> emit_webhook  escalation -> raise_escalation
  assignment -> assign|assign_only|unassign|clear_assignees
  field_requirement -> set_required|set_not_required

Step ops: completed, reopened, approved, rejected, acknowledged, expired, not_assigned
Field/kickoff ops: contains, not_contains, equals, not_equals, equals_any,
greater_than, less_than, is_empty, is_not_empty

EVERY condition needs a `statement` key (null for step ops) and its own
`logic`:"and"|"or".

EXAMPLE (ids: 32-char hex, no hyphens), SHOW a step when a kickoff field = "Yes":
{"conditions":[{"conditionable_id":"<ko_field_id>","conditionable_type":"kickoff","operation":"equals","statement":"Yes"}],"actions":[{"action_type":"visibility","action_verb":"show","target_step_id":"<step_id>"}]}

Same envelope, other "actions":
  deadline: {..,"action_type":"deadline","deadline":{"value":3,"unit":"days","option":"from"}}
  assign: {..,"action_type":"assignment","action_verb":"assign","assignees":{"users":[12345]}}
  from a field: same, with "actionable_id":"<field_id>","actionable_type":"kickoff"|"field"
  INSTEAD of assignees: whoever was picked there (assignee-picker or email text).

Every action needs `target_step_id`. deadline needs ALL of value/unit/option
(unit minutes|hours|days|weeks|months, option before|from). webhook needs webhook_url+alias_name.
escalation needs assignees with users or groups (no guests) and comment_content.
field_requirement needs target_field_id, a form field of that step, not a kickoff field.
Use "actions", NOT "then_actions". "alias" (rule name) is optional.""",
        tags=["automation", "rules", "conditional", "write"],
        annotations=ToolAnnotations(
            title="Create automation rule",
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=False,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("create_automation_rule")
    @handle_tallyfy_errors("create automation rule")
    def create_automation_rule(
        template_id: TemplateId,
        automation_data: documented_payload(AutomationRuleCreateData),
    ) -> GenericDict:
        """
        Create conditional automation (if-then rules).

        Args:
            template_id: Template ID (REQUIRED - 32-character hex string)
            automation_data: Dictionary containing automation rule data with conditions and actions (REQUIRED)

        Returns:
            Created AutomatedAction object data
        """
        if "conditions" not in automation_data:
            raise Refusal(
                "automation_data must contain a 'conditions' key defining when the rule triggers. "
                "Example: {\"conditions\": [{\"conditionable_id\": \"a1b2c3d4e5f6789012345678901234ef\", "
                "\"conditionable_type\": \"step\", \"operation\": \"completed\", \"statement\": null, "
                "\"logic\": \"and\"}], \"actions\": [...]}"
            )
        if "actions" not in automation_data:
            raise Refusal(
                "automation_data must contain an 'actions' key (NOT 'then_actions') defining what happens when conditions are met. "
                "Example: {\"conditions\": [...], \"actions\": [{\"action_type\": \"visibility\", "
                "\"action_verb\": \"show\", \"target_step_id\": \"a1b2c3d4e5f6789012345678901234ef\"}]}"
            )

        # Resolve shorthand values to API-expected format (MCP-3X)
        _apply_condition_logic(automation_data)
        _normalize_conditions(automation_data["conditions"])
        if "actions" in automation_data:
            _normalize_actions(automation_data["actions"])
        # api-v2 requires automated_alias; supply one when the caller omits it so
        # the documented conditions+actions contract no longer 422s (mcp#617).
        _ensure_automated_alias(automation_data)

        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            result = sdk.templates.create_automation_rule(org_id, template_id, automation_data)
            return ToolResult(
                content=serialize_dataclass(result),
                structured_content=None
            )

    @mcp.tool(
        name="update_automation_rule",
        description="""Modify automation conditions and actions.

THE PUT REPLACES conditions and actions WHOLESALE. Read the rule with
analyze_template_automations first and send back EVERY condition and action you
want to keep: a shorter list force-deletes the rest, HTTP 200, no warning.
Omitting 'conditions' or 'actions' is a 422.

REQUIRED: 'template_id', 'automation_id', 'automation_data'.

Use "actions" (NOT "then_actions") and "alias" (NOT "automated_alias"). conditionable_type: step|field|kickoff.

  STEP operations: completed, reopened, approved, rejected, acknowledged, expired, not_assigned
  FIELD/KICKOFF ops: contains, not_contains, equals, not_equals, equals_any, greater_than, less_than, is_empty, is_not_empty

COMPATIBILITY, action_type constrains action_verb:
  visibility -> show|hide  deadline -> deadline  status -> reopen
  webhook -> emit_webhook  escalation -> raise_escalation
  assignment -> assign|assign_only|unassign|clear_assignees
  field_requirement -> set_required|set_not_required

CONDITIONS: every entry needs a `statement` key (null for step ops). AND/OR is
PER CONDITION as `logic`:"and"|"or"; there is no top-level condition_logic.

ACTION-SPECIFIC REQUIRED FIELDS (all actions need `target_step_id`):
  - assignment -> `assignees: {users:[...], guests:[...], groups:[...]}`, OR
    `actionable_id`+`actionable_type` ("kickoff"|"field") to assign from that field
  - deadline -> COMPLETE `deadline: {value:int, unit:minutes|hours|days|weeks|months, option:before|from}`
  - emit_webhook -> `webhook_url` AND `alias_name`
  - escalation -> `assignees: {users, groups}` (no guests) AND `comment_content`
  - field_requirement -> `target_field_id`, a form field of that step

INCOMPATIBLE COMBOS (each is a 422):
  - assignment with neither `assignees` nor `actionable_id`; a partial `deadline`
  - operation="completed" with conditionable_type="field" (use "equals")

To keep a condition or action UNCHANGED, resend it verbatim including its `id`.""",
        tags=["automation", "rules", "update", "write", "configuration"],
        annotations=ToolAnnotations(
            title="Update automation rule",
            readOnlyHint=False,
            # destructiveHint (#1020, per #653's rule): the PUT replaces conditions and actions wholesale, so a list shorter than the
            # stored one force-deletes the remainder at HTTP 200.
            destructiveHint=True,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("update_automation_rule")
    @handle_tallyfy_errors("update automation rule")
    def update_automation_rule(
        template_id: TemplateId,
        automation_id: AutomationId,
        automation_data: documented_payload(AutomationRuleUpdateData),
        confirm_replace: bool = False
    ) -> GenericDict:
        """
        Modify automation conditions and actions.

        Args:
            template_id: Template ID (REQUIRED - 32-character hex string)
            automation_id: Automation rule ID to update (REQUIRED - 32-character hex string)
            automation_data: Dictionary containing updated automation rule data (REQUIRED)
                - Partial at the TOP level is safe: a key you omit entirely
                  (`conditions`, `actions`, `alias`) is refilled by the SDK from a
                  fresh read of the stored rule, so omitting one changes nothing.
                - Partial WITHIN a list is DESTRUCTIVE: api-v2 syncs conditions and
                  actions by id and force-deletes every stored entry whose id is
                  absent from the list you send, at HTTP 200 with no warning
                  (AutomatedAction::syncRulesConditions / syncDoableActions,
                  app/Models/AutomatedAction.php:108-110). Send back every entry
                  you want to keep, verbatim and including its `id`.
                - Structure: {conditions: [...], then_actions: [...], name: str, etc.}
            confirm_replace: Set True to allow a submitted `conditions` or `actions`
                list SHORTER than the stored one, i.e. to delete the entries you
                left out on purpose. Defaults to False, which refuses that shape.

        Returns:
            Updated AutomatedAction object data
        """
        # Resolve shorthand values to API-expected format (MCP-3X)
        _apply_condition_logic(automation_data)
        if "conditions" in automation_data:
            _normalize_conditions(automation_data["conditions"])
        # The SDK takes the list under both keys, and a rule that was read has it under then_actions.
        for key in ("actions", "then_actions"):
            if key in automation_data:
                _normalize_actions(automation_data[key])

        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            # BEFORE the write: api-v2 accepts a short list, deletes the remainder
            # and answers 200, so this is the last point at which the loss is
            # visible. See _guard_shorter_list, including why it fails closed.
            _guard_shorter_list(sdk, org_id, template_id, automation_id,
                                automation_data, confirm_replace)
            result = sdk.templates.update_automation_rule(org_id, template_id, automation_id, automation_data)
            return ToolResult(
                content=serialize_dataclass(result),
                structured_content=None
            )

    @mcp.tool(
        name="delete_automation_rule",
        description="Remove an automation rule from a workflow template. REQUIRED: 'template_id' and 'automation_id'.",
        tags=["automation", "rules", "delete", "write", "admin"],
        annotations=ToolAnnotations(
            title="Delete automation rule",
            readOnlyHint=False,
            destructiveHint=True,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("delete_automation_rule")
    @handle_tallyfy_errors("delete automation rule")
    def delete_automation_rule(template_id: TemplateId, automation_id: AutomationId) -> bool:
        """
        Remove an automation rule.

        Args:
            template_id: Template ID (REQUIRED - 32-character hex string)
            automation_id: Automation rule ID (REQUIRED - 32-character hex string)

        Returns:
            True if deletion was successful
        """
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            result = sdk.templates.delete_automation_rule(org_id, template_id, automation_id)
            return ToolResult(content=result, structured_content=None)

    def _fingerprint_conditions(conditions):
        """Create a hashable fingerprint from a list of conditions for grouping."""
        normalized = []
        for c in conditions:
            normalized.append((
                c.get("conditionable_id", ""),
                c.get("conditionable_type", ""),
                c.get("operation", ""),
                json.dumps(c.get("statement"), sort_keys=True),
            ))
        return tuple(sorted(normalized))

    def _action_value(action, key):
        """One key of a serialized action, read where it is typed: the top level.

        serialize_dataclass never emits a model's `extra` (tallyfy/mcp#1545),
        so a key the SDK's AutomationAction does not type is not in the action
        at all. SDK 4.0 types `webhook_url`, `alias_name` and `comment_content`
        (the escalation text, api-v2 a6b4cefcf, AutomatedActionTransformer::
        formatDoableActions; on api-v2 master and not an ancestor of its
        production branch, read 2026-11-12), so all three are read here where
        api-v2 sends them, and two escalations differing only in text are not
        duplicates (tallyfy/mcp#1740). An empty string reads as absent, like a
        missing key.
        """
        value = action.get(key)
        return value if value not in (None, "") else None

    def _fingerprint_action(action):
        """Create a hashable fingerprint from a single action.

        Two actions match only when everything that changes what they do
        matches. The escalation action (tallyfy/mcp#1740) adds its comment text;
        its recipients sit in `assignees`, which was already compared. The field
        or step an action reads (`actionable_id`, `actionable_type`) is compared
        too, so assigning from two different fields is not a duplicate.
        """
        def _comparable(key):
            # A string as it is, anything else as sorted JSON, so the tuple
            # stays hashable whatever shape api-v2 sends.
            value = _action_value(action, key)
            if not value:
                return ""
            return value if isinstance(value, str) else json.dumps(value, sort_keys=True)

        return (
            action.get("action_type", ""),
            action.get("action_verb", ""),
            action.get("target_step_id", ""),
            _comparable("assignees"),
            _comparable("deadline"),
            _comparable("webhook_url"),
            _comparable("comment_content"),
            _comparable("actionable_id"),
            _comparable("actionable_type"),
        )

    def _fingerprint_actions(actions):
        """Create a hashable fingerprint from a list of actions."""
        return tuple(sorted(_fingerprint_action(a) for a in actions))

    def _rules_compared_whole(template):
        """A template's rules serialized with no string cap, for comparing.

        Never return these as they are: a long text is whole here, and the reply
        has to stay under the response ceiling. The capped copy is the one a tool
        returns; _escalation_text_whole puts back only an escalation's text, and
        only where its rule still fits.
        """
        rules = required_list(
            template.automated_actions, f"the automation rules of template {template.id}"
        )
        return [serialize_dataclass(a, max_string_length=None) for a in rules]

    # The most one rule may take once its escalation text is whole. analyze
    # pages by rule and a part always holds at least one, so a rule near
    # MAX_RESULT_BYTES would make a part the client cuts with no marker. Three
    # fifths leaves the rest for the step map, the groups and the part's note.
    _WHOLE_TEXT_RULE_BYTES = MAX_RESULT_BYTES * 3 // 5

    def _escalation_text_whole(capped_rules, whole_rules):
        """Return each escalation's comment_content whole where its rule fits.

        serialize_dataclass cuts every string at 500 characters and marks the
        cut. An escalation's text is the one string a caller has to send back
        unchanged to update the rule, and a cut copy written back would become
        every later email (review of tallyfy/mcp#1741). So the text goes back
        whole whenever the rule then encodes in _WHOLE_TEXT_RULE_BYTES. A longer
        one keeps the cut and its marker, and escalation_problems refuses a text
        carrying the marker, so it cannot be written back by mistake.
        """
        for capped, whole in zip(capped_rules, whole_rules):
            if not isinstance(capped, dict) or not isinstance(whole, dict):
                continue
            capped_actions = capped.get("then_actions")
            whole_actions = whole.get("then_actions")
            if not isinstance(capped_actions, list) or not isinstance(whole_actions, list):
                continue
            for capped_act, whole_act in zip(capped_actions, whole_actions):
                if not isinstance(capped_act, dict) or not isinstance(whole_act, dict):
                    continue
                if capped_act.get("action_type") != "escalation":
                    continue
                text = _action_value(whole_act, "comment_content")
                cut = _action_value(capped_act, "comment_content")
                if not isinstance(text, str) or text == cut:
                    continue
                capped_act["comment_content"] = text
                if _encoded_len(capped) > _WHOLE_TEXT_RULE_BYTES:
                    capped_act["comment_content"] = cut

    def _named(rules):
        """The id and name of each rule. A rule read from Tallyfy has its name in ``automated_alias``."""
        return [{'id': r.get('id'), 'alias': r.get('automated_alias') or ''} for r in rules]

    def _detect_redundant_groups(automations):
        """Detect redundant automation rule groups from a list of serialized rules.

        Returns a list of redundancy group dicts with type, description, and rule IDs.
        """
        if len(automations) < 2:
            return []

        # Group rules by their condition fingerprint
        groups = {}
        for rule in automations:
            conditions = rule.get("conditions") or rule.get("automated_action_conditions") or []
            fp = _fingerprint_conditions(conditions)
            groups.setdefault(fp, []).append(rule)

        redundant_groups = []
        for fp, rules in groups.items():
            if len(rules) < 2:
                continue

            # Sub-group by action fingerprint to find exact duplicates
            actions_map = {}
            for rule in rules:
                actions = rule.get("then_actions") or rule.get("actions") or rule.get("automated_action_actions") or []
                afp = _fingerprint_actions(actions)
                actions_map.setdefault(afp, []).append(rule)

            # Exact duplicates: same conditions AND same actions
            for afp, dup_rules in actions_map.items():
                if len(dup_rules) > 1:
                    redundant_groups.append({
                        'type': 'exact_duplicate',
                        'description': f'{len(dup_rules)} rules with identical conditions and actions',
                        'rule_ids': [r.get('id') for r in dup_rules],
                        'rules': _named(dup_rules),
                    })

            # Same trigger, different actions — candidate for merging
            if len(actions_map) > 1:
                redundant_groups.append({
                    'type': 'same_trigger',
                    'description': f'{len(rules)} rules share the same trigger conditions - actions could be merged into one rule',
                    'rule_ids': [r.get('id') for r in rules],
                    'rules': _named(rules),
                })

        return redundant_groups

    @mcp.tool(
        name="analyze_template_automations",
        description="""READ every automation rule on a template.

This is the ONLY tool that reads automation rules - there is no separate
list_automation_rules and no get_automations. Use it whenever the user asks to
see, list, review, audit, export or explain a template's automations.

RETURNS: template_id, template_title, automations (every rule in full: its
conditions, its then_actions, their targets and ids), step_lookup (step id ->
title), redundant_groups (duplicates and merge candidates), total_automations,
total_steps (true totals).

SIZE: a large template comes back in parts. `_truncated` means more rules
remain: call again with the rule_offset it names until a part says "This is the
LAST part." Read every part before judging. A part's step_lookup holds only the
steps its rules name, and each group is in the part holding its first rule.

HIDDEN AT LAUNCH: a step targeted by a "visibility"/"show" action starts HIDDEN
in every process launched from this template, revealed when the rule fires.
There is no per-step flag; these rules are the only record of it.

Use this data to:
- Review redundant_groups: exact duplicates (same trigger AND actions) and same-trigger rules (mergeable actions)
- Find conflicting rules (same conditions, contradictory actions, e.g. show vs hide the same step)
- Spot orphaned rules: a then-action `target_step_id` not in step_lookup, or a condition whose `conditionable_type` is "Step" and whose `conditionable_id` is not in step_lookup. A `conditionable_type` of "Capture" (form field) or "Prerun" (kickoff field) is a valid trigger whose id is NOT a step id, so its absence from step_lookup is normal, NOT an orphan.

Rules with the same shape are NOT redundant if they name different steps:
compare conditionable_id AND target_step_id. To consolidate,
update_automation_rule merges actions and delete_automation_rule removes duplicates.

REQUIRED: 'template_id'. OPTIONAL: 'rule_offset', only as a "_truncated" marker names it.""",
        tags=["automation", "automations", "rules", "list", "read", "analysis",
              "optimization", "read-only"],
        annotations=ToolAnnotations(
            title="List and analyze template automation rules",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("analyze_template_automations")
    @handle_tallyfy_errors("analyze template automations")
    def analyze_template_automations(template_id: TemplateId, rule_offset: int = 0) -> GenericDict:
        """
        Retrieve and analyze all automation rules for a template.

        Args:
            template_id: Template ID (REQUIRED - 32-character hex string)
            rule_offset: Rules already received, taken from the "_truncated"
                marker on the previous part of a large template (#1668).

        Returns:
            Dictionary with automations (raw rules), step_lookup (id-to-title map),
            redundant_groups (pre-computed duplicates/merge candidates), and template
            metadata; in parts by rule_offset when it exceeds the result ceiling
        """
        if rule_offset < 0:
            raise Refusal(f"rule_offset must be 0 or more, got {rule_offset}.")
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            template = sdk.templates.get_template(org_id, template_id=template_id)

            # None is "not read" (SDK 4.0), so it refuses rather than report a
            # template with no rules or no steps (#1545).
            steps = [
                serialize_dataclass(s)
                for s in required_list(template.steps, f"the steps of template {template_id}")
            ]
            automations = [
                serialize_dataclass(a)
                for a in required_list(
                    template.automated_actions, f"the automation rules of template {template_id}"
                )
            ]
            step_lookup = {s['id']: s.get('title', 'Unknown') for s in steps if 'id' in s}
            # Compared whole, returned capped. serialize_dataclass cuts every
            # string at 500 characters, and an escalation's comment_content may
            # run to 30000, so two escalations that differ only after the cut
            # would otherwise be called duplicates (tallyfy/mcp#1740). The one
            # exception to "returned capped" is an escalation's text, which
            # goes back whole where its rule still fits.
            whole_rules = _rules_compared_whole(template)
            _escalation_text_whole(automations, whole_rules)
            redundant_groups = _detect_redundant_groups(whole_rules)
            if rule_offset and rule_offset >= len(automations):
                raise Refusal(
                    f"rule_offset={rule_offset} is past the end: this template has "
                    f"{len(automations)} automation rules, so the largest valid "
                    f"rule_offset is {max(len(automations) - 1, 0)}."
                )

            # Over the ceiling, the rules come in parts by rule_offset, each with
            # a step map cut to the steps its rules name (#1668). See
            # _bounded_automation_read and utils.template_outline.outline_automation_read.
            return ToolResult(
                content=_bounded_automation_read(
                    {
                        'template_id': template_id,
                        'template_title': template.title,
                        'automations': automations,
                        'step_lookup': step_lookup,
                        'redundant_groups': redundant_groups,
                        'total_automations': len(automations),
                        'total_steps': len(steps),
                    },
                    'automations',
                    'automation rules',
                    outline=outline_automation_read,
                    offset=rule_offset,
                    offset_param='rule_offset',
                ),
                structured_content=None
            )

    # Contradictory action verb pairs for conflict detection
    _CONTRADICTORY_VERBS = {
        frozenset({"show", "hide"}),
        frozenset({"assign", "clear_assignees"}),
        frozenset({"assign", "unassign"}),
    }

    def _build_suggestions(automations, step_lookup, valid_capture_ids=None, valid_prerun_ids=None):
        """Build prioritized consolidation suggestions from automation rules.

        Detects: exact duplicates, same-trigger merge candidates, conflicting rules,
        and orphaned rules referencing entities not in the template.
        Returns a list of suggestion dicts with priority, type, and recommended action.

        valid_capture_ids / valid_prerun_ids are the template's form-field and
        kickoff-field ids. They are validated separately from step ids because a
        condition's conditionable_id is a step id ONLY when conditionable_type is
        "Step" (see the orphan block).
        """
        suggestions = []

        if len(automations) < 1:
            return suggestions

        # --- Orphaned rules (reference entities not in the template) ---
        # A condition's conditionable_id is NOT always a step id. api-v2 allows
        # conditionable_type in {Step, Capture, Prerun}
        # (AutomatedActionRequest.php:21), and AutomatedActionTransformer.php:34-35
        # emits conditionable_id for all three: Step, Capture (a step form field) and
        # Prerun (a kickoff field). Only Step ids live in step_lookup, so the old
        # code (which tested every conditionable_id against step ids) flagged EVERY
        # form-field- and kickoff-triggered rule as orphaned and recommended deleting
        # working automations (tallyfy/mcp#617). Validate each conditionable_id
        # against the id set for its OWN type; when a type's ids cannot be
        # enumerated, skip it (never a false orphan).
        #
        # A then_action's target_step_id is always a step id
        # (AutomatedActionRequest.php:34, exists:steps,timeline_id), so it is the one
        # reference that reliably dangles. The old code read only
        # actions/automated_action_actions, but api-v2 emits `then_actions`
        # (AutomatedActionTransformer.php:18), so that check never ran and real
        # orphaned targets were never caught. Read then_actions first, matching the
        # duplicate/conflict detectors in this same module.
        valid_step_ids = set(step_lookup.keys())
        condition_id_sets = {
            "Step": valid_step_ids,
            "Capture": set(valid_capture_ids) if valid_capture_ids is not None else None,
            "Prerun": set(valid_prerun_ids) if valid_prerun_ids is not None else None,
        }
        for rule in automations:
            conditions = rule.get("conditions") or rule.get("automated_action_conditions") or []
            actions = rule.get("then_actions") or rule.get("actions") or rule.get("automated_action_actions") or []
            # The comparison itself lives in template_testing/references.py, and is
            # SHARED with the template path tester's check 6 (tallyfy/mcp#997). Two
            # copies of this loop is how the two would come to disagree about what
            # an id is, which is precisely the mcp#617 regression: the guard below
            # is subtle and had to be learned once already.
            orphaned_ids = orphaned_reference_ids(
                conditions, actions, condition_id_sets, valid_step_ids
            )
            if orphaned_ids:
                suggestions.append({
                    'type': 'orphaned_rule',
                    'priority': 'high',
                    'rule_ids': [rule.get('id')],
                    'rules': _named([rule]),
                    'orphaned_step_ids': orphaned_ids,
                    'description': f'Rule references {len(orphaned_ids)} entity(ies) not in the template',
                    # Non-destructive: a rule can mix valid and dangling references,
                    # so deleting the whole rule risks destroying working logic. A
                    # human decides (mcp#617).
                    'recommended_action': 'review',
                })

        if len(automations) < 2:
            return suggestions

        # --- Group by condition fingerprint ---
        groups = {}
        for rule in automations:
            conditions = rule.get("conditions") or rule.get("automated_action_conditions") or []
            fp = _fingerprint_conditions(conditions)
            groups.setdefault(fp, []).append(rule)

        for fp, rules in groups.items():
            if len(rules) < 2:
                continue

            actions_map = {}
            for rule in rules:
                actions = rule.get("then_actions") or rule.get("actions") or rule.get("automated_action_actions") or []
                afp = _fingerprint_actions(actions)
                actions_map.setdefault(afp, []).append(rule)

            # --- Exact duplicates ---
            for afp, dup_rules in actions_map.items():
                if len(dup_rules) > 1:
                    suggestions.append({
                        'type': 'exact_duplicate',
                        'priority': 'high',
                        'rule_ids': [r.get('id') for r in dup_rules],
                        'rules': _named(dup_rules),
                        'description': f'{len(dup_rules)} rules with identical conditions and actions - keep one, delete the rest',
                        'recommended_action': 'delete_duplicates',
                    })

            # --- Conflicting rules (same trigger, contradictory actions on same target) ---
            if len(actions_map) > 1:
                all_actions = []
                for rule in rules:
                    actions = rule.get("then_actions") or rule.get("actions") or rule.get("automated_action_actions") or []
                    for a in actions:
                        all_actions.append((rule, a))

                for i, (rule1, a1) in enumerate(all_actions):
                    for rule2, a2 in all_actions[i + 1:]:
                        if rule1.get('id') == rule2.get('id'):
                            continue
                        same_target = (
                            a1.get("target_step_id") and
                            a1.get("target_step_id") == a2.get("target_step_id")
                        )
                        verb_pair = frozenset({a1.get("action_verb", ""), a2.get("action_verb", "")})
                        if same_target and verb_pair in _CONTRADICTORY_VERBS:
                            target_name = step_lookup.get(a1["target_step_id"], a1["target_step_id"])
                            suggestions.append({
                                'type': 'conflict',
                                'priority': 'high',
                                'rule_ids': [rule1.get('id'), rule2.get('id')],
                                'rules': _named([rule1, rule2]),
                                'description': f'Contradictory actions ({a1.get("action_verb")} vs {a2.get("action_verb")}) on step "{target_name}" with the same trigger',
                                'recommended_action': 'review_and_resolve',
                            })

                # --- Same trigger, different actions (merge candidate) ---
                suggestions.append({
                    'type': 'same_trigger_merge',
                    'priority': 'medium',
                    'rule_ids': [r.get('id') for r in rules],
                    'rules': _named(rules),
                    'description': f'{len(rules)} rules share the same trigger - actions can be merged into one rule',
                    'recommended_action': 'merge_actions',
                })

        # Sort by priority: high first
        priority_order = {'high': 0, 'medium': 1, 'low': 2}
        suggestions.sort(key=lambda s: priority_order.get(s['priority'], 9))

        return suggestions

    @mcp.tool(
        name="suggest_automation_consolidation",
        description="""Read-only: prioritized consolidation suggestions for a template's automation rules.

`suggestion_type` (lowercase, in `type` field):
- `orphaned_rule` (high): a condition or a then-action references a step, form field (Capture), or kickoff field (Prerun) that is not in the template. Includes `orphaned_step_ids`. Recommended: review; do NOT auto-delete, a rule may still hold valid actions.
- `exact_duplicate` (high): IDENTICAL conditions AND actions across rules. Recommended: keep one, delete the rest.
- `conflict` (high): same trigger, contradictory `action_verb`s on the same target (show/hide, assign/clear_assignees, assign/unassign). Recommended: review.
- `same_trigger_merge` (medium): same trigger, non-conflicting actions across rules. Recommended: merge via `update_automation_rule`, delete the rest.

RETURN: {template_id, template_title, suggestions: [{type, priority:"high"|"medium"|"low", rule_ids, rules:[{id,alias}], description, recommended_action:"review"|"delete_duplicates"|"review_and_resolve"|"merge_actions"}], summary: {total_automations, total_suggestions, high_priority, medium_priority}}
Over the size limit, low-priority suggestions are cut and `_truncated` says so; summary stays true.

EXAMPLE: suggest_automation_consolidation(template_id="58c03f...") returns {template_title:"New hire onboarding", suggestions:[{type:"orphaned_rule",priority:"high",rule_ids:["3f8a1c0d9e2b4a6c8d0e1f2a3b4c5d6e"],orphaned_step_ids:["7a1b2c3d4e5f60718293a4b5c6d7e8f9"],recommended_action:"review"},{type:"exact_duplicate",priority:"high",rule_ids:["b1c2d3e4f5061728394a5b6c7d8e9f00","c2d3e4f5061728394a5b6c7d8e9f0011"],recommended_action:"delete_duplicates"}], summary:{total_automations:12,total_suggestions:5,high_priority:2}}. Remediation: "delete_duplicates" then `delete_automation_rule`; "merge_actions" then `update_automation_rule`; "review"/"review_and_resolve" then ask a human before deleting.

REQUIRED: 'template_id'. Never call without it.""",
        tags=["automation", "analysis", "optimization", "suggestions", "read-only"],
        annotations=ToolAnnotations(
            title="Suggest automation consolidation",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("suggest_automation_consolidation")
    @handle_tallyfy_errors("suggest automation consolidation")
    def suggest_automation_consolidation(template_id: TemplateId) -> GenericDict:
        """
        Generate prioritized consolidation suggestions for automation rules.

        Args:
            template_id: Template ID (REQUIRED - 32-character hex string)

        Returns:
            Dictionary with prioritized suggestions, each containing type, priority,
            affected rule IDs, description, and recommended action
        """
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            template = sdk.templates.get_template(org_id, template_id=template_id)

            # An unread `steps` would flag every step-triggered rule as pointing
            # at a missing step, and an unread step `captures` every rule on one
            # of its fields, so None refuses for both (#1545). The serializer
            # drops [] and None alike, so this is checked on the model.
            template_steps = required_list(template.steps, f"the steps of template {template_id}")
            for model_step in template_steps:
                required_list(model_step.captures, f"the form fields of step {model_step.id}")
            steps = [serialize_dataclass(s) for s in template_steps]
            # Only compared, never returned, so read whole: the 500-character
            # cap would make two long escalation texts look alike (tallyfy/mcp#1740).
            automations = _rules_compared_whole(template)
            step_lookup = {s['id']: s.get('title', 'Unknown') for s in steps if 'id' in s}

            # Form-field (Capture) ids live inside each step's `captures`; kickoff
            # (Prerun) ids live on the template. Both are legitimate condition
            # triggers and are NOT step ids, so they must be validated against their
            # OWN id sets rather than step_lookup (mcp#617). get_template already
            # requests with=steps,automated_actions,prerun, so both are present.
            # Capture ids come from the serialized steps' nested `captures`. An
            # empty result means the template genuinely has zero form fields (an
            # empty capture list contributes zero ids whether or not the serializer
            # strips it), so the set is ALWAYS authoritative and is passed as-is,
            # never None: a Capture-triggered rule pointing at a field that no longer
            # exists is then correctly flagged. get_template always requests
            # with=steps,automated_actions,prerun, so captures are enumerable. This
            # refines the empty-set Autofix, which conflated "zero captures" with
            # "unavailable" via an any('captures' in s) probe -- serialize_dataclass
            # drops the empty `captures` key, so that probe read every captureless
            # template as unavailable and skipped the check (mcp#617).
            valid_capture_ids = {
                c['id']
                for s in steps
                for c in (s.get('captures') or [])
                if isinstance(c, dict) and c.get('id')
            }
            # An unread `prerun` used to give an empty id set, which flagged every
            # kickoff-triggered rule as pointing at a deleted field. ChecklistTransformer
            # always sends it, so None refuses instead (#1545).
            prerun = [
                serialize_dataclass(p)
                for p in required_list(template.prerun, f"the kickoff fields of template {template_id}")
            ]
            valid_prerun_ids = {p['id'] for p in prerun if isinstance(p, dict) and p.get('id')}

            suggestions = _build_suggestions(
                automations, step_lookup, valid_capture_ids, valid_prerun_ids
            )

            # Suggestions are sorted high priority first, so a trim keeps the
            # most important ones, and the summary counts stay the true totals.
            return ToolResult(
                content=_bounded_automation_read(
                    {
                        'template_id': template_id,
                        'template_title': template.title,
                        'suggestions': suggestions,
                        'summary': {
                            'total_automations': len(automations),
                            'total_suggestions': len(suggestions),
                            'high_priority': sum(1 for s in suggestions if s['priority'] == 'high'),
                            'medium_priority': sum(1 for s in suggestions if s['priority'] == 'medium'),
                        },
                    },
                    'suggestions',
                    'suggestions',
                ),
                structured_content=None
            )

    @mcp.tool(
        name="get_step_visibility_conditions",
        description="Analyze when and how a step becomes visible based on all automations. REQUIRED: 'template_id' and 'step_id'.",
        tags=["automation", "analysis", "conditional", "visibility", "read-only"],
        annotations=ToolAnnotations(
            title="Get step visibility conditions",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("get_step_visibility_conditions")
    @handle_tallyfy_errors("analyze step visibility conditions")
    def get_step_visibility_conditions(template_id: TemplateId, step_id: StepId) -> GenericDict:
        """
        Analyze when/how a step becomes visible based on all automations.

        Args:
            template_id: Template ID (REQUIRED - 32-character hex string)
            step_id: Step ID to analyze (REQUIRED - 32-character hex string)

        Returns:
            Dictionary containing step visibility analysis with rules and logic
        """
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            try:
                result = sdk.templates.get_step_visibility_conditions(org_id, template_id, step_id)
            except TallyfyError as e:
                refusal = step_not_in_template(e, template_id, step_id)
                if refusal is not None:
                    raise refusal from e
                raise
            return ToolResult(content=serialize_dataclass(result) if result else {}, structured_content=None)

    # -----------------------------------------------------------------------
    # The template path tester (tallyfy/mcp#997)
    # -----------------------------------------------------------------------

    def _fetch_template_document(sdk, org_id: str, template_id: str) -> dict:
        """The template with its steps, rules and kickoff fields, as plain dicts.

        Read with ``sdk.templates.get_template(with_="steps,automated_actions,prerun")``
        and turned into a document with ``model_document``: every typed field,
        None and empty ones included, no string cap and no result ceiling, so the
        walk is unaffected by serialisation. On SDK 4.0 ``Step`` types
        ``assign_run_starter``, ``owner_id`` and ``ai_assigned``, which check 4
        needs: without them every run-starter-assigned step reads as unassigned,
        the largest single false-positive source in the spec.
        """
        template = sdk.templates.get_template(
            org_id, template_id=template_id, with_="steps,automated_actions,prerun"
        )
        # None is "not read", not "none" (SDK 4.0): a walk over an unread steps
        # or rules list would report a template with nothing in it.
        required_list(template.steps, f"the steps of template {template_id}")
        required_list(
            template.automated_actions, f"the automation rules of template {template_id}"
        )
        required_list(template.prerun, f"the kickoff fields of template {template_id}")
        return model_document(template)

    # Plan codes on which api-v2 actually evaluates automations. Read from
    # api-v2 app/Models/Organization.php::hasProPlan() (lines 422-425) and the
    # constants it names in app/Helpers/constants.php lines 57 and 61-64. The
    # same three observers that evaluate rules all gate on
    # `hasProPlan() || in_trial` and return before loading anything, so this set
    # plus the trial flag is the whole condition.
    _AUTOMATION_ACTIVE_PLAN_CODES = frozenset({
        "appsumo",
        "pro-monthly",
        "pro-annual",
        "enterprise-monthly",
        "enterprise-annual",
    })

    def _read_plan_state(sdk, org_id: str):
        """Is this organization one where automations actually run?

        Returns PLAN_STATE_ACTIVE, PLAN_STATE_INACTIVE, or None for "could not
        tell". Added with tallyfy/mcp#1321.

        🔴 EVERY FAILURE PATH MUST RETURN None, NOT A GUESS. The caller turns
        None into the original unknown-plan caveat and a definite answer into
        either silence or a warning. So a swallowed error that returned
        PLAN_STATE_ACTIVE would silently delete a real warning from a free
        organization's report, which is the one direction this must not fail in.
        `None` costs a sentence nobody needed; a wrong `active` costs the
        finding.

        Read with ``sdk.organizations.get_organization``. On SDK 4.0
        ``Organization.plan_code`` and ``.in_trial`` are None when api-v2 did not
        send them, never a default, so an omitted ``in_trial`` stays unknown.
        """
        try:
            organization = sdk.organizations.get_organization(org_id)
        except Exception as exc:  # noqa: BLE001 - any failure means "not known"
            report_failed_part("read the plan of the organization", exc)
            return None
        plan_code = organization.plan_code
        in_trial = organization.in_trial
        # in_trial alone is enough, and it is checked first because a trial org
        # carries the free plan code while its automations do run.
        if in_trial is True:
            return PLAN_STATE_ACTIVE
        if isinstance(plan_code, str) and plan_code:
            if plan_code in _AUTOMATION_ACTIVE_PLAN_CODES:
                return PLAN_STATE_ACTIVE
            # A known code that is not on the list, with in_trial present and
            # false. Anything less certain than that stays unknown.
            if in_trial is False:
                return PLAN_STATE_INACTIVE
        return None

    @mcp.tool(
        name="test_template",
        description=(
            "Test a template BEFORE anyone runs it. Walks every set of answers through "
            "the template internally, completing the steps in the order it lists them, "
            "and reports PROBLEMS, not paths: a step no answer "
            "can ever reach, a step that automations hide on every answer, "
            "an automation that can never fire, two automations fighting "
            "over one step or one overriding the other, a visible step with nobody "
            "assigned, a path where the process "
            "gets stuck, an automation pointing at something deleted, a deadline counted "
            "from a step that may not happen, a condition waiting for a dropdown answer that "
            "no longer exists, and a start date that is set but ignored. "
            "USE THIS when someone asks whether a template works, why a step never "
            "appears, why nobody was assigned, or before publishing a template. "
            "REQUIRED: 'template_id' (32-character hex). "
            "OPTIONAL: 'max_assignments' (default 50000, which is also the most) bounds "
            "the walk; 'min_severity' is one of info|low|medium|high and defaults to medium. "
            "RETURNS: 'summary' (one paragraph for a non-engineer), 'coverage', "
            "'findings', 'counts' and 'mermaid', a diagram with a step nobody ever sees in "
            "red and a reported step that people may still see in amber. "
            "'high' means shown on a path or proved for all of them. "
            "READ 'coverage.exhaustive' FIRST. When it is false the template could "
            "not be walked completely, and an empty findings list means 'nothing found in "
            "what was tested' rather than 'no problems'. If you set 'max_assignments' "
            "lower, raise it to walk more. One call also has a limit over all its walks, so "
            "a very large template stays a sample. "
            "Each finding's own 'confidence' says how sure it is. With 'exhaustive' "
            "everything that matters to it was tested, so it may say NEVER even when other "
            "parts could not be. With 'not_observed_in_sample' only some paths were. "
            "'witness' is one set of answers that shows the problem, in field labels rather "
            "than ids, or null when no single set can. Read-only: it changes nothing."
        ),
        tags=["automation", "analysis", "template", "testing", "read-only"],
        annotations=ToolAnnotations(
            title="Test a template before anyone runs it",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("test_template")
    @handle_tallyfy_errors("test template")
    def test_template(
        template_id: TemplateId,
        max_assignments: MaxAssignments = DEFAULT_MAX_ASSIGNMENTS,
        min_severity: str = "medium",
    ) -> GenericDict:
        """
        Walk every path through a template and report problems, not paths.

        Args:
            template_id: Template ID (REQUIRED - 32-character hex string)
            max_assignments: Cap on paths walked per independent group of automations (1 to 50000)
            min_severity: Lowest severity to return (info|low|medium|high)

        Returns:
            Dictionary with summary, coverage, findings and counts
        """
        began = time.monotonic()
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            document, plan_state = read_together(
                lambda: _fetch_template_document(sdk, org_id, template_id),
                lambda: _read_plan_state(sdk, org_id),
            )
            try:
                report = test_template_document(
                    document,
                    max_assignments=max_assignments,
                    min_severity=min_severity,
                    plan_state=plan_state,
                    is_out_of_time=_time_to_walk(began),
                )
            except NotATemplateDocument as exc:
                raise Fault(str(exc))
            report["mermaid"] = render_mermaid(document, *steps_to_mark(report["findings"]))
            return ToolResult(content=report, structured_content=None)

    @mcp.tool(
        name="test_template_scenario",
        description=(
            "Answer 'what happens if...' for one template WITHOUT running it. Give the "
            "answers you care about and it reports which steps appear, which are "
            "hidden, which automations fire, and any problems on those "
            "answers. A step counts as hidden when an automation hides it, or when it "
            "waits for an automation to show it and none does. When one automation shows "
            "a step and another hides it, the last one to run decides. At launch that is "
            "the later one in the template's list. After launch no order is fixed: people "
            "complete steps in any order, and a step completed before an automation hides "
            "it stays. Not tried: an answer that is changed later, and a person reopening a "
            "step when no automation waits for that. "
            "USE THIS for a specific question such as what happens when a request is "
            "declined; use test_template for a whole-template health check. "
            "REQUIRED: 'template_id' (32-character hex) and 'answers'. "
            "'answers' is an OBJECT keyed by the FIELD LABEL exactly as a person sees "
            "it, for example {\"Nominee decision\": \"Declined\"}. A field id works "
            "too. Matching ignores case. An unknown label FAILS and lists the labels "
            "this template has, rather than being ignored. "
            "ANSWERS MAY BE PARTIAL, and that is the useful case: fields you leave out "
            "are still explored. Every step is labelled 'certain' when it holds for all "
            "of them in every order, 'depends_on' naming what decides it (a field, how a "
            "step ends, the order, or an archived automation), or 'sampled' when not "
            "every path could be tested and the tested ones agree. "
            "'assigned' says whether the template itself puts somebody on the step, and "
            "leaves out what automations assign or take off. "
            "'rules_that_fire' lists the automations that fire when the steps are completed "
            "in the order the template lists them. In another order others may fire. "
            "OPTIONAL: 'max_assignments' (default 50000, which is also the most) bounds "
            "the walk; check 'coverage.exhaustive'. Read-only: it changes nothing and launches nothing."
        ),
        tags=["automation", "analysis", "template", "testing", "read-only"],
        annotations=ToolAnnotations(
            title="Test one scenario against a template",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("test_template_scenario")
    @handle_tallyfy_errors("test template scenario")
    def test_template_scenario(
        template_id: TemplateId,
        answers: GenericDict,
        max_assignments: MaxAssignments = DEFAULT_MAX_ASSIGNMENTS,
    ) -> GenericDict:
        """
        Report what a template does under one set of answers.

        Args:
            template_id: Template ID (REQUIRED - 32-character hex string)
            answers: Field label (or id) to answer. May be partial.
            max_assignments: Cap on paths walked per independent group of automations (1 to 50000)

        Returns:
            Dictionary with the steps, their certainty, the automations that fire in
            the order listed (the rules_that_fire key) and findings
        """
        began = time.monotonic()
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            document = _fetch_template_document(sdk, org_id, template_id)
            try:
                report = run_scenario(
                    document,
                    answers or {},
                    max_assignments=max_assignments,
                    is_out_of_time=_time_to_walk(began),
                )
            except UnknownAnswerLabel as exc:
                # Fail with the available labels rather than guessing. A silently
                # ignored answer produces a confident report about a scenario the
                # user did not ask for.
                raise Refusal(str(exc))
            except NotATemplateDocument as exc:
                raise Fault(str(exc))
            return ToolResult(content=report, structured_content=None)
