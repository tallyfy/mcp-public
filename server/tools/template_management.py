"""
Template Management Tools
Tools for managing templates, steps, and template health
"""

import logging
import re
from functools import partial
from typing import Annotated, Any, Dict, Iterable

from email_validator import EmailNotValidError, validate_email
from fastmcp.exceptions import ToolError
from fastmcp.tools import ToolResult
from mcp.types import ToolAnnotations
from pydantic import Field
from tallyfy import TallyfyError, TallyfyUnexpectedResponseError
from tallyfy.models import Template

from constants import DEFAULT_PAGE_SIZE, TALLYFY_WEB_APP_URL
from metrics import track_tool_execution
from tools.form_fields import PHONE_FIELD_NOTE
from utils import query_engine
from utils.auth_context import TALLYFY_API_BASE_URL, get_authenticated_credentials
from utils.authoring_payloads import (
    StepCreateData,
    StepUpdateData,
    TemplateUpdateData,
    documented_payload,
)
from utils.confirmations import FIRST_CALL, preview_first
from utils.fastmcp_errors import (
    Fault,
    Refusal,
    handle_tallyfy_errors,
    is_unreadable_answer,
    name_lookup_miss_class,
    report_failed_part,
    step_not_in_template,
    tag_error_class,
)
from utils.fastmcp_types import (
    AddPermissionGroupIds,
    AddPermissionMemberIds,
    ConfirmationId,
    GenericDict,
    GenericList,
    OpenToEveryone,
    OptionalBool,
    OptionalString,
    OptionalTemplateId,
    PageNumber,
    PageOffset,
    RemovePermissionGroupIds,
    RemovePermissionMemberIds,
    StepDescription,
    StepId,
    StepPosition,
    TemplateId,
    TemplatePermissionType,
    TemplateTitle,
)
from utils.pagination import fetch_single_page
from utils.query_lists import groups_by_id, members_by_id
from utils.sdk_client import TallyfySDK
from utils.sdk_reads import read_together, required_list
from utils.sdk_serializer import (
    MAX_RESULT_BYTES,
    TRUNCATION_MARKER_PREFIX,
    compact_dict_list_field,
    compact_result,
    model_document,
    page_list_by_bytes,
    serialize_dataclass,
    window_longest_text,
)
from utils.template_health_facts import compute_health_facts
from utils.template_outline import (
    MISSING_STEPS_KEY,
    OUTLINE_KEY,
    UNKNOWN_STEPS_KEY,
    outline_kickoff_suggestion,
    outline_template,
)
from utils.template_permissions import (
    Names,
    changed_result,
    creator_unclear_refusal,
    elsewhere_refusal,
    held_group_ids,
    held_member_ids,
    named_template,
    names_refused,
    one_change_at_a_time,
    open_refusal,
    plan_change,
    planned,
    refusal,
    unchanged_result,
    unconfirmed,
    unconfirmed_read,
    unread_lists,
    view,
)

COPY_NOTE = (
    "The copy has its own step, field and rule ids. "
    "Read them with get_template or get_template_steps and this id."
)


def _which_template(org_id: str, template: Template) -> Dict[str, Any]:
    """The template a write acted on, by id, title and type, and where a person opens it."""
    return {
        "id": template.id,
        "title": template.title,
        "type": template.type,
        "link": f"{TALLYFY_WEB_APP_URL}/{org_id}/blueprints/{template.id}/edit",
    }


def _copy_answer(org_id: str, copy: Template) -> Dict[str, Any]:
    """What a caller needs to go on with a copy it just made.

    api-v2 answers a copy with every step, field and rule. For a very large
    template that was about 960,000 tokens (tallyfy/mcp#2012), so the answer
    counts them and names the tools that read them. A part api-v2 did not send
    has no count, because a zero would say that the copy lost it.
    """
    def count(part):
        return None if part is None else len(part)

    fields = None if copy.steps is None else [step.captures for step in copy.steps]
    return serialize_dataclass({
        **_which_template(org_id, copy),
        "steps_count": count(copy.steps),
        "kickoff_fields_count": count(copy.prerun),
        "form_fields_count": None if fields is None or None in fields else sum(map(len, fields)),
        "automations_count": count(copy.automated_actions),
        "note": COPY_NOTE,
    })


def _update_answer(org_id: str, sent: Iterable[str], template: Template) -> Dict[str, Any]:
    """The value that each field a caller sent has now, as api-v2 answered it.

    api-v2 answers an update with every kickoff field and rule of the template
    (tallyfy/mcp#2017). An empty value stays, because it says that the field is empty now.
    The kickoff title goes with a title, because api-v2 writes a new title over it.
    """
    fields = dict.fromkeys(sent)
    if "title" in fields:
        fields["kickoff_title"] = None
    return {
        **serialize_dataclass(_which_template(org_id, template)),
        "updated_fields": {field: serialize_dataclass(getattr(template, field)) for field in fields},
    }


def _is_tallyfy_id(value: str) -> bool:
    return bool(re.fullmatch(r'[0-9a-f]{32}', value.lower()))


def _resolve_template_folder_name_to_id(sdk, org_id: str, folder_name: str) -> str:
    """Resolve a folder name to its ID by searching template folders (including nested children)."""
    try:
        folders = sdk.folders.get_folders(org_id, folder_type='checklist')
        if folders:
            match = _find_folder_by_name(folders, folder_name)
            if match:
                return str(match.id)
        raise Refusal(
            f"Template folder '{folder_name}' not found. Use get_template_folders to see available folders."
        )
    except ToolError:
        raise
    except Exception as exc:
        report_failed_part("look up a template folder by its name", exc)
        return folder_name


def _find_folder_by_name(folders, name: str):
    """Recursively search folders and children for a name match."""
    for f in folders:
        if hasattr(f, "name") and f.name and f.name.lower() == name.lower():
            return f
        if hasattr(f, "children") and f.children:
            match = _find_folder_by_name(f.children, name)
            if match:
                return match
    return None


# Keys api-v2's CreateStepRequest carries a rule for, so they survive
# StepControllerNew::create's onlyValidatedFields() and actually reach the step.
# 'position' is included because this tool honours it via a follow-up reorder,
# not because the create endpoint accepts it — it does not.
logger = logging.getLogger(__name__)

_STEP_CREATE_KEYS = frozenset({
    "title", "summary", "step_type", "webhook", "max_assignable", "position",
    "assignees", "guests", "groups", "tags",
    "deadline", "start_date",
    "allow_guest_owners", "skip_start_process", "can_complete_only_assignees",
    "everyone_must_complete", "prevent_guest_comment", "is_soft_start_date",
    "role_changes_every_time", "assign_run_starter", "top_secret",
    "send_chromeless",
})

# Bytes reserved for the JSON list brackets a single-step result is returned in,
# plus slack for transport framing. Measured: bounding the step dict alone
# produced a 25,002-byte list against a 25,000-byte ceiling.
#
# Placed here rather than above _STEP_CREATE_KEYS because a sibling branch
# inserts at that exact line; two insertions at one point conflict on merge.
_RESULT_CONTAINER_ALLOWANCE = 128

# Keys that reach the API and are then silently dropped, each with the reason and
# the path that does work. Naming them beats the old behaviour, where the SDK
# whitelist discarded anything it did not recognise and returned 2xx.
# 'description' is deliberately absent: it is mapped to 'summary' before the
# unknown-key check runs, so an entry here would be unreachable.
_STEP_REJECTED_KEYS = {
    "alias": (
        "steps have no settable alias at creation, because CreateStepRequest has "
        "no rule for it and the API discards it"
    ),
    "roles": (
        "roles cannot be set at step creation, because CreateStepRequest has no "
        "rule for it and the API discards it"
    ),
    "captures": (
        "use add_form_field_to_step instead, which normalizes option shapes that "
        "the raw create path does not"
    ),
    # api-v2's CreateStepRequest accepts it, but the tallyfy SDK 4.0.0 create
    # path does not forward it (STEP_FIELDS lacks the key), so it would be lost
    # at a 2xx. update_step forwards it (tallyfy/mcp#1850).
    "bp_to_launch": (
        "create the step first, then set bp_to_launch on it with update_step"
    ),
}


# Keys api-v2's UpdateStepRequest carries a rule for, so they survive
# StepControllerNew::update's onlyValidatedFields() and actually reach the step.
#
# Derived by reading app/Http/Requests/Steps/UpdateStepRequest::rules() on
# origin/production, NOT copied from _STEP_CREATE_KEYS. The two contracts differ
# in BOTH directions and rule 27 says only the rules array answers "does api-v2
# accept X": create carries 'tags' and update does not, while update carries
# 'bp_to_launch' and the three 'ai_*' keys that the create whitelist never
# forwards. Harmonising the two sets would silently drop a caller's value.
# api-v2's CreateStepRequest has rules for those four too (read on
# origin/production cb7a9b055, 2026-11-30); the tallyfy SDK 4.0.0 create path
# is what drops them, so create refuses 'bp_to_launch' by name above.
_STEP_UPDATE_KEYS = frozenset({
    "title", "summary", "step_type", "webhook", "max_assignable",
    "assignees", "guests", "groups",
    "deadline", "start_date",
    "allow_guest_owners", "skip_start_process", "can_complete_only_assignees",
    "everyone_must_complete", "prevent_guest_comment", "is_soft_start_date",
    "role_changes_every_time", "assign_run_starter", "top_secret",
    "send_chromeless", "bp_to_launch",
    "ai_assigned", "ai_allowed_app_keys", "ai_on_uncertainty",
})

# Keys that reach the update endpoint and then do nothing, each with the reason
# and the path that does work. Rejecting them by name beats letting a caller
# believe a write landed (rules 25 and 27).
_STEP_UPDATE_REJECTED_KEYS = {
    # THE MOST DANGEROUS PAYLOAD THIS ENDPOINT TAKES, and it looks like the most
    # innocent. UpdateStepRequest::rules() on origin/production carries
    #     if (count($this->all()) === 1 && $this->has('position')) { return $rules; }
    # so a body of exactly {"position": N} skips the title requirement AND the
    # captures rules, and still reaches StepBuilder::build, which detaches every
    # assignee, group and guest. Refusing 'position' in ANY combination is what
    # makes that shape unrepresentable here rather than merely unlikely.
    # Reordering has its own route and controller (StepReorderController,
    # routes/api.php:436), which is what reorder_step already calls.
    "position": (
        "use reorder_step instead. A body of exactly {'position': N} is the single "
        "most dangerous payload this endpoint takes: UpdateStepRequest returns early "
        "for it, so the title requirement never applies, and it still detaches every "
        "assignee, group and guest. Reordering has its own endpoint, which is what "
        "reorder_step calls"
    ),
    "tags": (
        "UpdateStepRequest has no rule for it (CreateStepRequest does), so the "
        "API discards it on an update"
    ),
    "folders": (
        "validated but consumed by nothing on the step update path (neither "
        "StepBuilder, StepService nor StepControllerNew reads it)"
    ),
    "captures": (
        "use add_form_field_to_step or update_form_field instead, which "
        "normalize option shapes that the raw update path does not"
    ),
    "alias": (
        "steps have no settable alias, because UpdateStepRequest has no rule for "
        "it and the API discards it"
    ),
    "roles": (
        "roles cannot be set through a step update, because UpdateStepRequest has "
        "no rule for it and the API discards it"
    ),
}

# The template METADATA keys the update path actually accepts, mirroring the
# allowed_fields whitelist inside TemplateManagement.update_template_metadata on
# the pinned SDK (tallyfy/template_management/basic_operations.py:130-136).
#
# This exists so the published schema can be pinned against it in BOTH
# directions, the way _STEP_UPDATE_KEYS already is. Until tallyfy/mcp#1322 there
# was no constant here at all, update_template passed **template_data straight
# through, and test_no_key_the_tool_accepts_goes_undocumented therefore had
# nothing to compare TemplateUpdateData to. So the one guard built to catch an
# accepted-but-undocumented key could not see the template path, and two keys sat
# undocumented long enough for a customer to hit it: a template built through the
# connector came out with auto_naming false and default_process_name_format NULL
# (the DB defaults), and no advertised key existed to set the format string.
#
# Keep this in step with the SDK list. A key here that the SDK drops is worse
# than silence, because the model sends it and believes the write landed.
_TEMPLATE_UPDATE_KEYS = frozenset({
    "title", "summary", "guidance", "icon", "alias", "webhook",
    "explanation_video", "kickoff_title", "kickoff_description",
    "is_public", "is_featured", "auto_naming", "folderize_process",
    "tag_process", "allow_launcher_change_name", "is_pinned",
    "default_folder", "folder_changeable_by_launcher",
    "type", "starred", "default_process_name_format",
    "can_add_oot", "owner_id", "users", "groups", "prerun",
})

# STEP deadline direction codes, from api-v2 app/Step/Deadline.php:20 and :22
# (OPTION_FROM = 'from', OPTION_BEFORE = 'prior_to'). These are the only two
# values any consumer understands.
_STEP_DEADLINE_OPTIONS = ("from", "prior_to")

# All four travel together: CreateStepRequest and UpdateStepRequest both mark
# value/unit/option/step 'required_with:deadline', so a partial dict is a 422.
_STEP_DEADLINE_KEYS = ("value", "unit", "option", "step")

# 'after' and 'before' are the LABELS the Tallyfy UI puts on those two codes, not
# storable values: client-v2 services/step.service.ts::getDeadlineOptions maps
# key 'from' -> title 'after' and key 'prior_to' -> title 'before'.
#
# They are mapped rather than forwarded because a wrong option is SILENT.
# CreateStepRequest.php:39 is 'deadline.option' => 'required_with:deadline' with
# no enum (contrast :65, which does use `in:` where the API wants a whitelist),
# so any string is accepted with a 201. Then Helpers/tenant.php:175-182 switches
# on exactly 'from' and 'prior_to' with NO default arm, so no offset is applied,
# and UpdateChildrenTasksDeadlines.php:97-104 does Arr::get({from: add,
# prior_to: sub}, option) and returns early on a miss, so the deadline never
# re-anchors when the anchor step completes. Pass-through is therefore not the
# safe default it usually is: nothing downstream ever reports the mistake.
_STEP_DEADLINE_OPTION_ALIASES = {"after": "from", "before": "prior_to"}


def _normalize_step_deadline(step_data: dict) -> None:
    """Canonicalise deadline.option in place, or raise naming the two valid codes.

    Scoped deliberately to 'option'. The sibling keys fail LOUDLY already: a
    missing one is a 422 from CreateStepRequest's required_with rules, and a bad
    'unit' raises out of Deadline::validate()'s whitelist. 'option' is the only
    key of the four that api-v2 accepts, stores and then ignores.
    """
    deadline = step_data.get("deadline")
    if not isinstance(deadline, dict) or "option" not in deadline:
        return

    option = deadline["option"]
    if not isinstance(option, str):
        raise Refusal(
            f"deadline.option must be a string, got {type(option).__name__}. "
            f"Valid values: {' or '.join(_STEP_DEADLINE_OPTIONS)}."
        )

    key = option.strip().lower()
    if key in _STEP_DEADLINE_OPTIONS:
        resolved = key
    elif key in _STEP_DEADLINE_OPTION_ALIASES:
        resolved = _STEP_DEADLINE_OPTION_ALIASES[key]
    else:
        raise Refusal(
            f"deadline.option {option!r} is not a value Tallyfy stores. Use "
            f"'from' (the UI shows this as \"after\" the anchor) or 'prior_to' "
            f"(shown as \"before\" it). api-v2 accepts any string here and then "
            f"applies no offset at all, so nothing would report this."
        )

    if resolved != option:
        deadline = dict(deadline)
        deadline["option"] = resolved
        step_data["deadline"] = deadline


# The step fields the SDK checks LOCALLY, before a single byte goes to Tallyfy.
# Each entry is (key, "what a valid value is"), and the wording is what the
# caller reads back, so it names the shape rather than the failure.
#
# WHY THESE ARE CHECKED HERE TOO. The SDK's own check is correct, and its
# REPORTING is not. Every one of these arms is
#   except ValueError as e: raise TallyfyError(f"Invalid step data: {e}")
# (tallyfy 1.3.12, template_management/basic_operations.py:501), which produces
# a TallyfyError with NO status_code. `utils/fastmcp_errors.py` reads a missing
# status as an exhausted transport, because that is the other thing a missing
# status means, so a plain argument mistake is logged at ERROR and pages us as
# an upstream outage. Sentry MCP-SERVER-5S is `assignees` arriving as a non
# list, twice, from one OpenAI Codex session. Issue #1080.
#
# Refusing the shape here rather than widening the demote set is deliberate:
# widening it cannot tell an argument mistake from a real outage, and it would
# hide the caller's mistake instead of reporting it. The caller also gets the
# answer without a round trip, and with the offending value named.
#
# This list is COMPLETE for the local arms this tool can reach, not a sample.
# `position` is absent because it never reaches the SDK: add_step_to_template
# pops it and issues the follow-up reorder api-v2 requires, and it is not in
# _STEP_UPDATE_KEYS at all.
_STEP_LIST_FIELDS = (
    ("assignees", "a list of member ids (integers)"),
    ("guests", "a list of guest email addresses"),
    ("groups", "a list of group ids"),
    ("tags", "a list of tag ids"),
)

# The wording for `deadline` deliberately repeats `_require_complete_step_
# deadline`'s phrase "a dict carrying ...". The two guards answer DIFFERENT
# questions about the same key and both are needed: this one asks "is it a dict
# at all", on BOTH the create and update paths, because that is the shape the
# SDK rejects locally; that one asks "are all four keys present", on the update
# path ONLY, because forwarding an incomplete deadline on CREATE is a written
# decision with its own test (a missing key already 422s loudly, and filling it
# in here would point a deadline somewhere the caller never asked for).
_STEP_OBJECT_FIELDS = (
    ("deadline", "a dict carrying value, unit, option and step"),
    ("start_date", "a dict carrying value and unit"),
)


def _validate_step_participants(step_data: dict) -> None:
    """Refuse a step field whose SHAPE the SDK rejects locally, naming the value.

    Mirrors the SDK's own predicates rather than inventing stricter ones, so the
    two cannot disagree about what is acceptable (rule 26). That includes the
    truthiness gate: the SDK reads `if 'assignees' in step_data and
    step_data['assignees']`, so an empty list or None SKIPS its check entirely
    and must skip this one too, or a legitimate "no assignees" call starts
    failing here and nowhere else.

    Does NOT validate email deliverability or id existence. Those are Tallyfy's
    to decide, and the deployed SDK gets the email question wrong in a way this
    function must not copy (tallyfy/sdk#73: it performs a live DNS MX lookup and
    refuses every valid address on a domain that publishes no MX record, which
    is Sentry MCP-SERVER-5X). Duplicating that verdict here would reject a valid
    address one layer earlier.
    """
    for key, shape in _STEP_LIST_FIELDS:
        if key not in step_data or not step_data[key]:
            continue
        value = step_data[key]
        if not isinstance(value, list):
            raise Refusal(
                f"step_data.{key} must be {shape}, got "
                f"{type(value).__name__} {value!r}. Nothing was sent."
            )

    assignees = step_data.get("assignees")
    if assignees:
        bad = [item for item in assignees if not isinstance(item, int)]
        if bad:
            raise Refusal(
                "step_data.assignees must be a list of member ids (integers). "
                f"These are not: {bad!r}. Use get_organization_users to look up "
                "a member id, or pass an email in 'guests' instead. Nothing was "
                "sent."
            )

    for key, shape in _STEP_OBJECT_FIELDS:
        if key not in step_data or not step_data[key]:
            continue
        value = step_data[key]
        if not isinstance(value, dict):
            raise Refusal(
                f"step_data.{key} must be {shape}, got "
                f"{type(value).__name__} {value!r}. Nothing was sent."
            )

    if "max_assignable" in step_data:
        value = step_data["max_assignable"]
        # The SDK's own predicate, verbatim: None is allowed, anything else must
        # be an int greater than zero.
        if value is not None and not (isinstance(value, int) and value > 0):
            raise Refusal(
                "step_data.max_assignable must be a positive integer or null, "
                f"got {type(value).__name__} {value!r}. Nothing was sent."
            )


def _resolve_template_name(sdk, org_id: str, template_name: str) -> str:
    """Resolve a template name to its id, answering a miss as a TOOL error.

    A name that matches nothing, or matches several templates, is a normal
    outcome of asking for a template by name. It is not a failure of this
    server, and it must not be reported as one.

    The SDK raises TallyfyError with NO status_code for both outcomes
    (`search_management/operations.py`, "No template found matching name: ..."
    and "Multiple templates found matching ..."). `utils/fastmcp_errors.py`
    reads a missing status as an exhausted transport, so without this wrapper
    every mistyped or renamed template pages us as an upstream outage. That is
    Sentry MCP-SERVER-5W, three events from one OpenAI Codex session on a
    template name that does not exist in that organization. Issue #1080.

    THE SIBLING ALREADY DID THIS AND THE ASYMMETRY IS THE TELL.
    `tools/task_management.py::_search_process_by_name` wraps the identical SDK
    call for PROCESSES in the identical way, so `get_tasks_for_process(
    process_name=...)` has never paged on a name miss while
    `get_template(template_name=...)` always has. Two tools doing the same
    thing to different entities, one fixed and one not, is the shape rule 16 in
    the repo CLAUDE.md is about.

    Scoped to the NAME resolution alone, deliberately. `get_template(
    template_id=...)` does not come through here, and neither does the template
    FETCH that follows a successful resolution, so a genuine failure of either
    still reaches Sentry.

    Only a miss or an ambiguity is reworded (`name_lookup_miss_class`). Any
    other failure of the search (an outage, a 401, an answer the SDK could not
    read) is re-raised for `handle_tallyfy_errors` to classify and log, rather
    than presented as a name the caller got wrong.
    """
    from tallyfy import TallyfyError
    try:
        return sdk.templates.search_templates_by_name(org_id, template_name)
    except TallyfyError as e:
        error_class = name_lookup_miss_class(e)
        if error_class is None:
            raise
        raise tag_error_class(
            Refusal(
                f"{e} Use search_for_templates to find it by keyword, or "
                f"get_all_templates to list what this organization has, then call "
                f"get_template with the id."
            ),
            error_class,
        ) from e


# The includes this server asks for on a whole-template read, passed as
# `with_` to `sdk.templates.get_template`. api-v2 honours all four:
# ChecklistTransformer writes `prerun` and `automated_actions` on every read,
# and `steps` and `tags` come back only when named (ChecklistsControllerNew::show).
_TEMPLATE_INCLUDES = "steps,automated_actions,prerun,tags"


def _read_template_body(sdk, org_id: str, template_id: str):
    """The template with its four includes, as the SDK's ``Template``, or None.

    Read through ``sdk.templates.get_template`` (tallyfy/mcp#1545). On SDK 4.0
    ``Template`` types every key ``ChecklistTransformer`` sends, and its
    ``Step``, ``PrerunField``, ``AutomatedAction`` and ``TagLink`` type every
    key their transformers send, including the step keys
    ``assess_template_health`` needs (``stage_id``, ``owner_id``,
    ``ai_assigned``) and the kickoff ``label`` (#1659). A key the SDK still
    files under ``extra`` is never emitted; it is an SDK gap to fix there.
    A read whose answer holds no template raises (SDK 4.0,
    ``tallyfy.answers.answered_record``); it used to return None.
    """
    return sdk.templates.get_template(
        org_id, template_id=template_id, with_=_TEMPLATE_INCLUDES
    )


def _get_template_content(sdk, org_id: str, template_id: str) -> Dict[str, Any]:
    """A template with its includes, serialised the way `get_template` returns it.

    `tags` is re-attached after serialisation, because `serialize_dataclass`
    strips an EMPTY list as well as a missing one, and an untagged template
    with no `tags` key is byte-identical to the include not being read at all,
    so `untag_template` could not be verified (#596). The tests for this assert
    on the returned payload, because asking for the include does not prove it
    comes back (rule 24 in the repo CLAUDE.md).
    """
    return _serialize_template_body(_read_template_body(sdk, org_id, template_id))


def _serialize_template_body(template) -> Dict[str, Any]:
    """Serialise a ``Template`` from `_read_template_body` the way `get_template` returns it."""
    content = serialize_dataclass(template)
    tags = template.tags
    if isinstance(tags, list):
        # Re-attached AFTER serialisation, and unconditionally, because
        # `serialize_dataclass` strips an empty list. Surfacing the include is
        # only half of #596: a template with no tags would otherwise have no
        # `tags` key, which is byte-identical to the field not being surfaced at
        # all, so `untag_template` stays unverifiable while `tag_template`
        # becomes verifiable. Measured live on the test org 2026-09-01 against
        # this function without these four lines: after `tag_template` the key
        # was present, and after `untag_template` it was gone.
        #
        # Compaction strips exactly the values that answer "no": a null
        # `disabled_at` on an enabled guest, an empty `tags` on an untagged
        # template. Whenever a read is added so a write can be verified, ask
        # what it looks like when the answer is no.
        content["tags"] = serialize_dataclass(tags)
    return content


# What get_all_templates adds when the list runs past one page. A page holds 20,
# and staging org 49b796c6b1e422181141ab801bfeb8bd held about 645 templates on
# 2026-12-02, so a model that reads page 1 as the whole list answers about the
# wrong templates. search_for_templates matches template titles, step titles,
# kickoff and step field labels and folder names (api-v2
# ChecklistsRepository::searchText), so the person's own words find them.
MANY_TEMPLATES_NOTE = (
    "This is one page of a longer list. To find the templates the person means, "
    "call search_for_templates with a word or two they used (it matches template "
    "titles, step titles, field labels and folder names), or ask them which "
    "templates they mean."
)


# What a whole-template read says about its size, shared by get_template and
# assess_template_health so the two cannot describe the outline differently.
_WHOLE_TEMPLATE_SIZE_NOTE = (
    'a template too big for one response comes back as an OUTLINE marked "'
    + OUTLINE_KEY
    + '": each step, rule and kickoff field cut to a short summary, steps in position '
    'order. "_truncated" means only some steps are in this part: call again with the '
    "step_offset it names. The first part also holds the template's own fields and its "
    "kickoff fields; each rule is in the part holding the first step it names. A rule's \""
    + MISSING_STEPS_KEY
    + '" lists its steps in other parts; "'
    + UNKNOWN_STEPS_KEY
    + '" lists step ids this template does not have. "_truncated_rules" means some rules '
    "were left out; analyze_template_automations returns them all. No marker means every "
    "step is here. Text CONTAINING \"" + TRUNCATION_MARKER_PREFIX + "\" is only part of "
    "the real value. Never write an outline or a cut value back to Tallyfy: re-read it "
    "first with get_template_steps(step_id=..., full_text=True)."
)


def _bounded_kickoff_suggestion(
    result: Dict[str, Any], positions: Dict[Any, Any], step_offset: int
) -> Dict[str, Any]:
    """Keep ``suggest_kickoff_fields`` under the response ceiling (#1668).

    It had no size control: on the 247-step fixture it answered 68,287 bytes
    with no marker. A result that fits comes back unchanged. Otherwise the
    shared trimmer hands it to ``outline_kickoff_suggestion``, which pages the
    steps in position order with ``step_offset`` and outlines the kickoff
    fields on the first part. ``positions`` maps step id to position, because
    the small result carries none and stays as it was.

    Module level on purpose, like ``tools.automation._bounded_automation_read``:
    a tool body that names ``compact_dict_list_field`` joins the whole-template
    sweep in ``test_tool_descriptions.py``, whose required tokens (rules,
    ``_missing_steps``) this read does not have. Its own guard is
    ``TestSuggestKickoffFieldsOnTheIncidentShape``.
    """
    return compact_dict_list_field(
        result, "steps", item_label="steps",
        outline=partial(outline_kickoff_suggestion, positions=positions),
        offset=step_offset, offset_param="step_offset",
    )


def _check_step_offset(step_offset: int, template: Dict[str, Any] | None = None) -> None:
    """Refuse a step_offset no page starts at, before or after the read.

    Called once with no template, so a negative value is refused before any
    API call, and once with the read template, so a value past the last step
    names the largest valid one rather than failing inside the outline.
    """
    if step_offset < 0:
        raise Refusal(f"step_offset must be 0 or more, got {step_offset}.")
    if template is None or not step_offset:
        return
    steps = template.get("steps")
    count = len(steps) if isinstance(steps, list) else 0
    if step_offset >= count:
        raise Refusal(
            f"step_offset={step_offset} is past the end: this template has {count} "
            f"steps, so the largest valid step_offset is {max(count - 1, 0)}."
        )


def _normalize_step_payload(step_data: dict, valid_keys, rejected_keys) -> dict:
    """Map caller-friendly aliases onto api-v2's field names and reject the rest.

    'description' is accepted and mapped to 'summary' because the tool documented
    'description' for a long time and callers learned it from the tool itself.
    Everything else outside `valid_keys` raises, naming the offending keys —
    a key that is silently dropped turns a caller mistake into a successful no-op
    with an empty step to show for it.

    The key set is a PARAMETER because create and update are different api-v2
    contracts (rule 27). One implementation with two vocabularies cannot drift
    the way two copies would (rule 16).
    """
    normalized = dict(step_data)

    # 'description' is an accepted alias, not an error — but only when it is not
    # competing with an explicit 'summary', which would make intent ambiguous.
    if "description" in normalized:
        if "summary" in normalized:
            raise Refusal(
                "step_data has both 'summary' and 'description'. They are the same "
                "field; pass only 'summary'."
            )
        normalized["summary"] = normalized.pop("description")

    unknown = sorted(set(normalized) - valid_keys)
    if unknown:
        details = [
            f"'{key}': {rejected_keys[key]}" if key in rejected_keys
            else f"'{key}': not a step field"
            for key in unknown
        ]
        raise Refusal(
            "step_data contains keys the API will discard, so nothing was sent. "
            + "; ".join(details)
            + ". Valid keys: "
            + ", ".join(sorted(valid_keys))
        )

    _validate_step_participants(normalized)
    _normalize_step_deadline(normalized)

    return normalized


def _normalize_step_data(step_data: dict) -> dict:
    """Normalize a step CREATE payload against CreateStepRequest's rules.

    Deliberately does NOT call `_require_complete_step_deadline`. That helper
    also refuses an INCOMPLETE deadline, and on the create path forwarding one
    is a written decision with its own test: a missing key already fails loudly
    at CreateStepRequest's required_with rules, and inventing the key here would
    turn a visible 422 into a deadline pointing somewhere the caller never
    asked for. See TestStepDeadlineOptionReachesTheApiAsACode. The NON-DICT
    half, which is the part that produces a status-less TallyfyError, is covered
    for both paths by `_validate_step_participants`.
    """
    return _normalize_step_payload(
        step_data, _STEP_CREATE_KEYS, _STEP_REJECTED_KEYS
    )


def _normalize_step_update_data(step_data: dict) -> dict:
    """Normalize a step UPDATE payload against UpdateStepRequest's rules."""
    normalized = _normalize_step_payload(
        step_data, _STEP_UPDATE_KEYS, _STEP_UPDATE_REJECTED_KEYS
    )
    _require_complete_step_deadline(normalized)
    return normalized


def _refuse_a_step_that_adds_its_own_template(template_id: str, changes: dict) -> None:
    """Raise when bp_to_launch would add this template's steps to its own process.

    Completing such a step adds the template's steps again, this step among
    them. api-v2's check (UpdateStepRequest::validateBpToLaunch) compares the
    id with a checklist_id in the request body, which the SDK does not send, so
    nothing on the other side refuses it. api-v2 reads tasks_within_process as a
    boolean, so True, 1 and "1" all mean yes; ids are compared in any case.
    """
    launch = changes.get("bp_to_launch")
    if not isinstance(launch, dict):
        return
    adds_in_place = launch.get("tasks_within_process") in (True, 1, "1")
    if adds_in_place and str(launch.get("id") or "").lower() == template_id.lower():
        raise Refusal(
            "A step cannot add its own template's steps to the process it is in: "
            "completing it would add the same steps again, this step among them. "
            "To start this template as a new process instead, send "
            "'tasks_within_process': False, or name another template in "
            "bp_to_launch.id. Nothing was sent."
        )


def _require_complete_step_deadline(step_data: dict) -> None:
    """Raise if a deadline is present but incomplete, before any network call.

    api-v2 answers a partial deadline with a 422, which is legible but costs a
    round trip. `_normalize_step_deadline` cannot cover this: it returns early
    when 'option' is absent, so a dict missing 'step' reaches the wire untouched.
    """
    deadline = step_data.get("deadline")
    if deadline is None:
        return
    if not isinstance(deadline, dict):
        raise Refusal(
            f"deadline must be a dict carrying "
            f"{', '.join(_STEP_DEADLINE_KEYS)}, got "
            f"{type(deadline).__name__}."
        )
    missing = [key for key in _STEP_DEADLINE_KEYS if key not in deadline]
    if missing:
        raise Refusal(
            f"To change a deadline, send all four keys together: "
            f"{{'value': 3, 'unit': 'days', 'option': 'from', 'step': 'start_run'}}. "
            f"Yours is missing {', '.join(missing)}. Read the current deadline with "
            f"get_template_steps, then restate every key including the ones you are "
            f"not changing. If you did not mean to touch the deadline at all, omit "
            f"'deadline' and the existing one is left alone. (api-v2 marks all four "
            f"of {', '.join(_STEP_DEADLINE_KEYS)} 'required_with:deadline', so a "
            f"partial deadline is rejected outright.)"
        )


def _assert_deadline_option_is_storable(payload: dict) -> None:
    """Last check on the OUTGOING changes, immediately before the SDK call.

    `_normalize_step_deadline` guards the caller's INPUT. This guards the dict
    handed to `sdk.templates.update_step`, which is a different question once
    the changes pass through more than one step. The SDK adds only the step's
    title and owner buckets (TemplateManagerBase._read_step_for_update), never
    a deadline, so the deadline checked here is the deadline that leaves.

    api-v2 accepts any string for deadline.option, stores it, and then applies no
    offset at all (rule 29), so nothing downstream would ever report a mistake
    here — which is exactly why the check belongs on our side of the wire.
    """
    deadline = payload.get("deadline")
    if not isinstance(deadline, dict) or "option" not in deadline:
        return
    option = deadline["option"]
    if option not in _STEP_DEADLINE_OPTIONS:
        raise Refusal(
            f"Refusing to send deadline.option {option!r}: Tallyfy stores only "
            f"{' and '.join(repr(o) for o in _STEP_DEADLINE_OPTIONS)}. api-v2 "
            f"would accept this with a 200 and then never apply the offset."
        )


def _deadline_anchors(steps: list, step_id: str) -> list:
    """Other steps whose deadline is anchored to ``step_id``.

    This is the SECOND thing api-v2 refuses a delete for, and the only one no
    existing tool reports. It maps to `Step::hasDeadlineDependents`
    (api-v2 app/Models/Step.php:263-266), which is:

        $this->whereRaw("deadline ->> 'step' = ?", [$this->id])->exists()

    Two properties of that query decide how this is written.

    Compare ids on the TRANSFORMED payload. `StepTransformer.php:33` re-emits the
    key as `timelineID($step->deadline['step'])`, so what arrives here is a
    timeline id, and both sides of the comparison have been through the same
    transform. That is why this takes already-fetched steps rather than querying:
    the SDK ``Step`` objects of one ``get_template(with_="steps")`` read, whose
    ``deadline`` is None for a step with no deadline (``{"step": null}`` on the
    wire, ``Step.from_dict``).

    It is NOT scoped by checklist_id. api-v2 therefore checks the whole tenant
    while this scan is template-scoped, so a step in ANOTHER template anchored to
    this one is a FALSE NEGATIVE here: the pre-flight reports clean and the delete
    is still refused. That gap is why the tool description calls a clean
    pre-flight strong evidence rather than a guarantee.
    """
    anchors = []
    for step in steps:
        if str(step.id or "") == str(step_id):
            continue  # a step anchored to itself is not a dependent
        deadline = step.deadline
        if deadline is None:
            continue
        if str(deadline.step or "") != str(step_id):
            continue
        anchors.append({
            "step_id": step.id,
            "step_title": step.title,
            "position": step.position,
            "deadline": {
                "value": deadline.value,
                "unit": deadline.unit,
                "option": deadline.option,
            },
        })
    return anchors


# What the SDK's step write reads before it sends anything
# (TemplateManagerBase._read_step_for_update): the title and the three owner
# buckets. When one is not in the read it raises TallyfyUnexpectedResponseError
# with that key in `missing_fields`, and nothing has been sent. The write's own
# answer raises the same type with `missing_fields` of ["id"] or ["data"], and
# then the write was applied, so the two must not be told apart by type.
_STEP_PRE_READ_FIELDS = frozenset({"title", "assignees", "guests", "groups"})


def _write_step(write, *args, **kwargs):
    """Run one SDK step write, turning a refusal before the write into a ToolError.

    `handle_tallyfy_errors` treats every TallyfyUnexpectedResponseError as an
    answer that came after a write, so it adds "it may have been applied" and
    logs it as an upstream fault. A refused pre-read sent nothing, so that hint
    would contradict the SDK's own "Nothing was sent". A ToolError passes
    through the decorator as it is, as the local check this replaced did.
    """
    try:
        return write(*args, **kwargs)
    except TallyfyUnexpectedResponseError as exc:
        missing = set(getattr(exc, "missing_fields", None) or ())
        if not missing or not missing <= _STEP_PRE_READ_FIELDS:
            raise
        if "title" in missing:
            message = (
                "Could not read the step's current title, which the API requires "
                "on every step update, so nothing was sent. Verify template_id "
                "and step_id are correct."
            )
        else:
            message = str(exc)
        raise Fault(message) from exc


def register_template_management_tools(mcp):
    """Register all template management tools with the MCP server"""

    @mcp.tool(
        name="get_template",
        description=f"""Get a template (checklist) by its ID or name with full details.

MANDATORY: You MUST provide either 'template_id' OR 'template_name'. Calling with empty parameters WILL FAIL.

CORRECT usage examples:
- get_template(template_id="a1b2c3d4e5f6789012345678901234ef") - 32-char hex ID from a previous result
- get_template(template_name="Employee Onboarding") - when you know the template name

WRONG usage (will fail):
- get_template() - NO! Missing required parameter
- get_template(template_id="", template_name="") - NO! Must provide a value for one

If you don't have a template_id or name, use search_for_templates(query="...") first to find templates, or use get_all_templates() to list all templates.

PREFER A NARROWER TOOL when you know what you want. This returns the whole template in one
payload, so it hits the size ceiling soonest and is the most likely to come back as an outline:
- steps, or a step's id: get_template_steps
- automation rules: analyze_template_automations
- kick-off (prerun) fields: get_kickoff_fields

SIZE: {_WHOLE_TEMPLATE_SIZE_NOTE}""",
        tags=["templates", "blueprints", "read-only"],
        annotations=ToolAnnotations(
            title="Get template",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("get_template")
    @handle_tallyfy_errors("get template")
    def get_template(
        template_id: OptionalTemplateId = "",
        template_name: OptionalString = "",
        step_offset: int = 0,
    ) -> GenericDict:
        """
        Get a template (checklist) by its ID or name with full details.

        Args:
            template_id: Template (checklist) ID (provide this OR template_name, not both)
            template_name: Template (checklist) name (provide this OR template_id, not both)
            step_offset: Steps already received, taken from the "_truncated"
                marker on the previous part of an outlined template (#1659).

        Returns:
            Template object, or an outline of it in parts when the payload
            exceeds the result ceiling
        """
        if not template_id.strip() and not template_name.strip():
            raise Refusal("Either template_id or template_name must be provided")

        if template_id.strip() and template_name.strip():
            raise Refusal("Only one of template_id or template_name should be provided")
        _check_step_offset(step_offset)

        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            if template_name.strip():
                resolved_id = _resolve_template_name(sdk, org_id, template_name.strip())
            else:
                resolved_id = template_id.strip()
            template = _get_template_content(sdk, org_id, resolved_id)
            _check_step_offset(step_offset, template)
            # Whole-template reads have no size control of their own: compact_result
            # only trims list-shaped results. Route through the ONE shared trimmer
            # with the template outline (#1659), so an oversize template shrinks
            # every step, rule and kickoff field before any step is cut, and a cut
            # is a page the caller can ask for, never a silent drop.
            return ToolResult(
                content=compact_dict_list_field(
                    template, "steps", item_label="steps",
                    outline=outline_template, offset=step_offset,
                    offset_param="step_offset",
                ),
                structured_content=None
            )

    @mcp.tool(
        name="get_all_templates",
        description="List templates (checklists), pinned first, then the most recently changed. Each row carries at least id, title, type, starred, is_pinned, started_processes, created_at, created_by, last_updated, last_updated_by, status, folder_id and steps_count. For a template's kickoff fields, steps or automations, call get_template or get_kickoff_fields with its id; do not rely on these rows for them. Returns 20 per page. Use page=2, page=3, etc. for more. meta.total_pages shows total page count. A page far down the list takes longer. When there is more than one page, find the templates a person names with search_for_templates and their words rather than reading page 1 as the whole list. Optional: filter by folder name or folder ID.",
        tags=["templates", "blueprints", "read-only", "management"],
        annotations=ToolAnnotations(
            title="Get all templates",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("get_all_templates")
    @handle_tallyfy_errors("get all templates")
    def get_all_templates(page: PageNumber = 1, page_offset: PageOffset = 0, folder: OptionalString = None) -> GenericDict:
        """
        List templates (checklists), 20 a page.

        Reads POST checklists/query when the call translates exactly, and
        GET checklists otherwise or when that route cannot answer (#1660). The
        rows carry the keys listed in ``query_engine.template_row``; a row from
        GET checklists carries those and more.

        Args:
            page: Page number to fetch (default: 1)
            folder: Optional folder ID or folder name to filter templates by folder

        Returns:
            Dict with 'data' (list of templates) and 'meta' (pagination info)
        """
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            kwargs = {}
            if folder:
                if not _is_tallyfy_id(folder):
                    folder = _resolve_template_folder_name_to_id(sdk, org_id, folder)
                kwargs["folder"] = folder

            # Read through the table query engine when the call translates
            # exactly, and answer from GET checklists otherwise or when the
            # engine cannot answer (#1660, utils/query_engine.py).
            plan = query_engine.templates_query(kwargs.get("folder"), page, DEFAULT_PAGE_SIZE)
            engine = None if plan is None else partial(
                query_engine.engine_listing,
                sdk, org_id, "checklists",
                columns=query_engine.TEMPLATE_COLUMNS,
                sort=plan["sort"],
                filter_tree=plan["filter_tree"],
                row_mapper=query_engine.template_row,
                page=plan["page"], per_page=DEFAULT_PAGE_SIZE,
                page_offset=page_offset or 0,
                compact_fields=["guidance"],
            )
            # The classic list stays as the fallback when the engine cannot answer.
            classic = partial(
                fetch_single_page,
                sdk.templates.get_all_templates, org_id,
                page=page, page_offset=page_offset or 0,
                compact_fields=["guidance"],
                **kwargs,
            )
            content = query_engine.engine_or_classic("get_all_templates", engine, classic)
            if (content.get("meta", {}).get("total_pages") or 1) > 1:
                content["note"] = MANY_TEMPLATES_NOTE
            return ToolResult(content=content, structured_content=None)

    @mcp.tool(
        name="get_step_dependencies",
        description="""Read-only: analyze which automations affect when this step appears in the workflow. Inspects all template rules referencing the step as condition trigger OR action target.

RETURN: {step_info: {id,title,position,summary}, dependencies: {incoming: [{step_id,step_title,condition_type,automation_id,description}], outgoing: [{step_id,step_title,action_type,automation_id,description}], field_dependencies: [{field_label,expected_value,condition_type,automation_id,description}], conditional_visibility: [{action_type:"show_step"|"hide_step",automation_id,description}], deadline_anchors: [{step_id,step_title,position,deadline:{value,unit,option}}]}, complexity_analysis: {score:0-100, level:"Low"|"Medium"|"High", total_dependencies, incoming_count, outgoing_count, field_dependencies_count, visibility_conditions_count, deadline_anchor_count}, recommendations: [advisory strings], template_id}

BEFORE DELETING: `deadline_anchors`, and the rules in incoming/outgoing/field_dependencies, are the TWO delete blockers. See delete_step.

KEY: `conditional_visibility` gives automation_ids of show/hide rules; read them with `analyze_template_automations` or `get_step_visibility_conditions`.

USE CASES: "What does this step depend on?"→incoming · "What does this step trigger?"→outgoing · "Which fields gate it?"→field_dependencies · "Is visibility conditional?"→conditional_visibility · "Should this step be split?"→complexity_analysis.level

EXAMPLE: get_step_dependencies(template_id="58c03f...", step_id="9bc2...") → {step_info:{title:"Manager approval",position:4}, dependencies:{incoming:[{step_title:"Submit request",condition_type:"completed"}], outgoing:[{step_title:"Notify employee",action_type:"visibility_show"}], field_dependencies:[{field_label:"Amount",condition_type:"greater_than",expected_value:"1000"}]}, complexity_analysis:{score:30,level:"Low"}}

REQUIRED: 'template_id' AND 'step_id' (both 32-char hex). Never call without both.""",
        tags=["templates", "workflow", "analysis", "automation", "read-only"],
        annotations=ToolAnnotations(
            title="Get step dependencies",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("get_step_dependencies")
    @handle_tallyfy_errors("analyze step dependencies")
    def get_step_dependencies(template_id: TemplateId, step_id: StepId) -> GenericDict:
        """
        Analyze which automations affect when this step appears.

        Args:
            template_id: Template ID (REQUIRED - 32-character hex string)
            step_id: Step ID to analyze (REQUIRED - 32-character hex string)

        Returns:
            Dictionary containing dependency analysis
        """
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            # One extra round trip, DELIBERATELY. The SDK's dependency walk does
            # not look at deadlines, and re-implementing it here to save a call
            # would create a second copy that drifts from the first. So the two
            # reads run together.
            #
            # This one is best-effort ON PURPOSE. Before it was added, this tool
            # returned the automation dependencies it had already fetched; a
            # transient failure on this second call must not take those away.
            # But it must not report a clean anchor check either, so on failure
            # it answers None, the count is LEFT UNSET and the reason is stated.
            # An absent count means "not checked"; 0 means "checked, and there
            # are none".
            def read_deadline_anchors():
                try:
                    template = sdk.templates.get_template(
                        org_id, template_id=template_id, with_="steps"
                    )
                    # What separates "checked" from "not checked", which is the whole
                    # contract stated just above. A template whose `steps` is None
                    # (SDK 4.0: the read did not carry the include) is a payload this
                    # never read, and answering `deadline_anchor_count: 0` about it
                    # would be a confident lie; an answer with no template at all
                    # raises in the SDK. Both reach the `except` below, which already
                    # IS the unavailable path. An EMPTY list is a real answer: a
                    # template with no steps holds no step anchored anywhere.
                    steps = template.steps
                    if not isinstance(steps, list):
                        raise TallyfyUnexpectedResponseError(
                            "the template read carried no 'steps' include",
                            missing_fields=["steps"],
                        )
                    return _deadline_anchors(steps, step_id)
                except Exception as exc:  # noqa: BLE001 - degrade, never fail the call
                    report_failed_part("check which deadlines hang on a step", exc)
                    # The SDK names what an unreadable answer lacked (missing_fields),
                    # so the log says it without parsing the message.
                    missing = getattr(exc, "missing_fields", None)
                    logger.warning(
                        "Deadline-anchor pre-flight failed for step %s: %s%s", step_id, exc,
                        f" (missing {', '.join(missing)})" if missing else "",
                    )
                    return None

            try:
                result, anchors = read_together(
                    lambda: sdk.templates.get_step_dependencies(org_id, template_id, step_id),
                    read_deadline_anchors,
                )
            except TallyfyError as e:
                refusal = step_not_in_template(e, template_id, step_id)
                if refusal is not None:
                    raise refusal from e
                raise
            payload = serialize_dataclass(result) if result else {}
            if not isinstance(payload, dict):
                return ToolResult(content=payload, structured_content=None)

            dependencies = payload.setdefault("dependencies", {})
            complexity = payload.setdefault("complexity_analysis", {})

            if anchors is None:
                if isinstance(dependencies, dict):
                    dependencies["deadline_anchors_unavailable"] = (
                        "The deadline-anchor check could not run, so this result does "
                        "NOT tell you whether other steps are anchored to this one. "
                        "Treat it as unchecked, not as clear."
                    )
                return ToolResult(content=payload, structured_content=None)

            if isinstance(dependencies, dict):
                dependencies["deadline_anchors"] = anchors
            if isinstance(complexity, dict):
                complexity["deadline_anchor_count"] = len(anchors)

            return ToolResult(content=payload, structured_content=None)

    @mcp.tool(
        name="suggest_step_deadline",
        description="""Retrieve step details with template context to recommend an appropriate deadline.

Returns the step's title, summary, position in the workflow, current deadline (if any), assignees,
and the total number of steps in the template.

Use this data to suggest a reasonable deadline by considering:
- Step complexity (review/approve steps are quick; document creation takes longer)
- Position in workflow (early steps may need faster turnaround)
- Dependencies and assignee count
- Whether the step has form fields that require data gathering

DEADLINE SHAPE: all four keys travel together. api-v2 marks value, unit, option and step
'required_with:deadline', so omitting any one of them is a 422.
- value: a number.
- unit: 'minutes', 'hours', 'days', 'weeks' or 'months' (singular forms accepted too).
- option: the DIRECTION, not the anchor. 'from' = after the anchor, 'prior_to' = before it.
- step: the ANCHOR. 'start_run' means process launch; any other step ID anchors to that
  step. Launch-relative is step='start_run', NOT option='from'.
Default deadline is value=1, unit='day', option='from', step='start_run'.

This tool only SUGGESTS. To apply a suggestion, pass the same four-key dict to update_step as step_data={'deadline': {...}}.

REQUIRED: Both 'template_id' and 'step_id' must be provided (32-character hex strings).""",
        tags=["templates", "workflow", "analysis", "deadlines", "read-only"],
        annotations=ToolAnnotations(
            title="Suggest step deadline",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("suggest_step_deadline")
    @handle_tallyfy_errors("suggest step deadline")
    def suggest_step_deadline(template_id: TemplateId, step_id: StepId) -> GenericDict:
        """
        Retrieve step details with template context for deadline recommendation.

        Args:
            template_id: Template ID (REQUIRED - 32-character hex string)
            step_id: Step ID to analyze (REQUIRED - 32-character hex string)

        Returns:
            Dictionary with step data and template context for deadline analysis
        """
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            template = sdk.templates.get_template(org_id, template_id=template_id)

            # None is "not read", not "no steps" (SDK 4.0): a step that is there
            # must not be reported missing, nor the count as 0 (#1545).
            steps = required_list(template.steps, f"the steps of template {template_id}")
            target_step = None
            for step in steps:
                if step.id == step_id:
                    target_step = step
                    break

            if not target_step:
                raise Refusal(f"Step {step_id} not found in template {template_id}")

            return ToolResult(
                content={
                    'step': serialize_dataclass(target_step),
                    'template_title': template.title,
                    'total_steps': len(steps),
                    'template_id': template_id,
                },
                structured_content=None
            )

    @mcp.tool(
        name="add_assignees_to_step",
        description="""Add assignees (users or guests or both) to a specific step in a template.

REQUIRED: 'template_id', 'step_id', and 'assignees'.

'assignees' accepts the following format:
Dict with 'users' and/or 'guests' keys (to add guests by email):
assignees: {"users": [10026], "guests": ["alice@example.com"]}
assignees: {"guests": ["alice@example.com"]}
assignees: {"users": [10026]}

THIS IS THE RECIPIENT LIST FOR AN EMAIL STEP. A step of type 'email' or
'expiring_email' has NO separate "recipient", "to" or "send_to" field, and no
tool sets one. Its assignees ARE the "To" line. Tallyfy says so in the interface
by renaming that step's Assign tab to "To" for exactly those two step types. The
subject is the step's 'title' and the body is its 'summary', both set through
update_step. Asked who an email goes to, answer with this list: "email this to
Dana" means adding Dana here.

TWO EMAIL TYPES, named differently in the UI:
  'email' = "Email Draft". A HUMAN clicks SEND; it does not send itself.
  'expiring_email' = "Email Auto-Send". Goes out on the deadline, self-completes.
Going out on its own? 'expiring_email'. Reviewed first? 'email'.

This APPENDS: the tool reads the step first and re-sends its existing members,
guests and groups alongside the additions, which the API would otherwise clear
on an update that omits them. Existing assignees are never removed. To REPLACE
or clear a bucket, use update_step and pass the full list, or an empty one.

SEPARATELY, every step carries 'allow_guest_owners', which Tallyfy defaults to
TRUE. That flag is what shows the "Guest" slot on a step, so a brand new step
offers one whether or not a guest was ever added. Assigning members here does
NOT turn it off, and no MCP tool clears it; only the Assign tab in the browser
does, as a side effect of choosing certain assignee modes. To stop a step
offering a guest slot, send 'allow_guest_owners': False through update_step.

""",
        tags=["templates", "workflow", "write", "management", "assignees"],
        annotations=ToolAnnotations(
            title="Add assignees to step",
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=False,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("add_assignees_to_step")
    @handle_tallyfy_errors("add assignees to step")
    def add_assignees_to_step(
        template_id: TemplateId,
        step_id: StepId,
        # The runtime type stays Any because some clients send this object as a
        # JSON string, which the body parses below. The published schema says
        # object, because Claude's directory portal flags a parameter with no
        # type (tallyfy/mcp#1416) and an object is what every client should send.
        assignees: Annotated[Any, Field(json_schema_extra={
            "type": "object",
            "properties": {
                "users": {
                    "type": "array",
                    "items": {"type": "integer"},
                    "description": "Numeric Tallyfy user IDs",
                },
                "guests": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Guest email addresses",
                },
            },
            "description": (
                'Who to add, e.g. {"users": [10026], "guests": '
                '["alice@example.com"]}. Existing assignees are kept.'
            ),
        })],
    ) -> GenericDict:
        """
        Add assignees to a specific step in a template.

        Args:
            template_id: Template ID (REQUIRED - 32-character hex string)
            step_id: Step ID to add assignees to (REQUIRED - 32-character hex string)
            assignees: A dict with 'users' and/or 'guests' keys, e.g.
                       {"users": [10026, 64878], "guests": ["alice@example.com"]}.
                       'users' takes numeric user IDs, 'guests' takes email addresses.
                       A bare list is REJECTED with a ToolError, so wrap IDs as
                       {"users": [10026, 64878]} rather than passing [10026, 64878].

        Returns:
            Dictionary containing updated step information
        """
        # Normalise to a plain list of user IDs + optional guests list
        # The SDK expects add_assignees_to_step(..., assignees: List[int], guests: Optional[List[str]])
        # LLMs often pass stringified JSON or bare values — coerce gracefully
        if isinstance(assignees, str):
            import json
            try:
                assignees = json.loads(assignees)
            except (json.JSONDecodeError, ValueError):
                raise Refusal('assignees must be a dict like {"users": [10026]} or {"guests": ["alice@example.com"]} or {"users": [10026], "guests": ["alice@example.com"]}')

        if not isinstance(assignees, dict):
            raise Refusal('assignees must be a dict like {"users": [10026]} or {"guests": ["alice@example.com"]} or {"users": [10026], "guests": ["alice@example.com"]}')

        # `or []` on both: an explicit null means "none given", not a type error.
        # Strict guidance in the description, lenient parsing here.
        user_ids = assignees.get('users') or []
        guest_emails = assignees.get('guests') or []

        if not isinstance(user_ids, list):
            raise Refusal("assignees['users'] must be a list of numeric user IDs")
        for user_id in user_ids:
            if not isinstance(user_id, int):
                raise Refusal(f"User ID {user_id!r} must be an integer")

        if not isinstance(guest_emails, list):
            raise Refusal("assignees['guests'] must be a list of email addresses")
        validated_guests = []
        for guest_email in guest_emails:
            if not isinstance(guest_email, str):
                raise Refusal(f"Guest email {guest_email!r} must be a string")
            try:
                # check_deliverability=False: syntax only, NO DNS lookup, so a
                # transient DNS failure cannot fail the call and this tool's OWN
                # documented example (alice@example.com has a null MX by RFC 2606)
                # is accepted. Checked here, before the SDK call, so a bad address
                # is a ToolError naming it. api-v2 is the authority on whether a
                # guest address is acceptable.
                validated_guests.append(
                    validate_email(guest_email, check_deliverability=False).normalized
                )
            except EmailNotValidError as exc:
                raise Refusal(f"Invalid email address: {exc}")

        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            # The SDK reads the step and re-sends its title and all three owner
            # buckets, appending only the new ids and emails (order kept, no
            # duplicates), so adding one member never detaches a group
            # (TemplateManagerBase._read_step_for_update, tallyfy/sdk#85). A read
            # that does not show the title or a bucket is refused before any
            # write, because re-sending [] for an unread bucket would clear it.
            result = _write_step(
                sdk.templates.add_assignees_to_step,
                org_id, template_id, step_id, user_ids, guests=validated_guests,
            )
            return ToolResult(content=result, structured_content=None)

    @mcp.tool(
        name="edit_description_on_step",
        description="""Edit the description/summary of a specific step in a template. The description supports HTML. Use this to add rich instructions, checklists, or converted document content to a step. When a user wants to convert a document to step instructions, read the document content yourself and write the HTML here.

Only the description changes: this tool reads the step first and re-sends its
existing title and assignees (members, guests and groups), which the API would
otherwise clear on an update that omits them. To change who a step is assigned to,
use add_assignees_to_step instead.

REQUIRED: 'template_id', 'step_id', and 'description' (new text, HTML allowed).

Field variables in HTML: read tallyfy://variable-markup.""",
        tags=["templates", "workflow", "write", "management", "editing"],
        annotations=ToolAnnotations(
            title="Edit step description",
            readOnlyHint=False,
            # destructiveHint (#1020, per #653's rule): summary is overwritten outright and never merged, with no revision history
            # and no undo.
            destructiveHint=True,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("edit_description_on_step")
    @handle_tallyfy_errors("edit step description")
    def edit_description_on_step(
        template_id: TemplateId,
        step_id: StepId,
        description: StepDescription
    ) -> GenericDict:
        """
        Edit the description/summary of a specific step in a template.

        Args:
            template_id: Template ID (REQUIRED - 32-character hex string)
            step_id: Step ID to edit description for (REQUIRED - 32-character hex string)
            description: New description/summary text for the step (REQUIRED)

        Returns:
            Dictionary containing updated step information
        """
        if not isinstance(description, str) or not description.strip():
            raise Refusal("description cannot be empty")

        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            # The SDK re-sends the step's current title and all three owner
            # buckets with the new summary, and nothing else, so the description
            # is the only thing that changes (TemplateManagerBase.
            # _read_step_for_update). It refuses, sending nothing, when the read
            # does not show the title or a bucket.
            result = _write_step(
                sdk.templates.edit_description_on_step,
                org_id, template_id, step_id, description,
            )
            return ToolResult(content=serialize_dataclass(result), structured_content=None)

    @mcp.tool(
        name="update_step",
        description="""Edit an EXISTING step in place, keeping its id, automations, form fields and history. To RENAME a step, pass 'title'. Also use this to change its deadline, start date, type or instructions. Never delete_step then add_step_to_template to edit: that mints a NEW id and orphans every automation pointing at the old one.

REQUIRED: 'template_id', 'step_id', and 'step_data', a dict of ONLY the fields to change. A field you omit is left alone; pass an empty list to CLEAR one.

step_data keys:
  - 'title': the step name. This is the rename.
  - 'summary': HTML instructions for the assignee ('description' is an alias).
  - 'deadline': dict {'value': int, 'unit': 'days', 'option': 'from', 'step': 'start_run'}. All four travel TOGETHER; a partial deadline is refused. 'option' is the DIRECTION and takes exactly TWO values: 'from' (shown in the UI as "after") or 'prior_to' (shown as "before"). Those two words are display labels, never values. 'step' is the ANCHOR: 'start_run' means process launch, else another step's id.
  - 'start_date': dict {'value': int, 'unit': 'days'}. INERT ON ITS OWN. Every step is born "start anytime" (is_soft_start_date defaults TRUE), which ignores start_date. To make it bite, send 'is_soft_start_date': False in the SAME call. 'value' must be 1 or more, so it cannot be cleared with 0.
  - 'step_type': 'task', 'approval', 'expiring', 'email' (draft) or 'expiring_email' (auto-sends)
  - 'assignees': member IDs (ints), 'guests': emails, 'groups': group IDs. On an 'email' or 'expiring_email' step these ARE the email's "To" line. See add_assignees_to_step.
  - 'bp_to_launch': {'id': template_id} starts that template as a new process when this step completes; 'tasks_within_process': True adds its steps to this process instead.
  - also: 'allow_guest_owners', 'everyone_must_complete', 'can_complete_only_assignees', 'assign_run_starter', 'webhook', 'max_assignable'

To MOVE a step use reorder_step; for questions use add_form_field_to_step.

""",
        tags=["templates", "workflow", "write", "management", "editing", "deadlines"],
        annotations=ToolAnnotations(
            title="Update a step in place",
            readOnlyHint=False,
            # destructiveHint (#1020, per #653's rule): title renames and summary overwrites, and an assignees, guests or groups
            # list passed as [] genuinely clears that bucket.
            destructiveHint=True,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("update_step")
    @handle_tallyfy_errors("update step")
    def update_step(
        template_id: TemplateId,
        step_id: StepId,
        step_data: documented_payload(StepUpdateData),
    ) -> GenericDict:
        """
        Edit an existing step in place without changing its id.

        Args:
            template_id: Template ID (REQUIRED - 32-character hex string)
            step_id: Step ID to update (REQUIRED - 32-character hex string)
            step_data: Only the fields to change (REQUIRED - must be non-empty)

        Returns:
            Dictionary containing the updated step, carrying the SAME id
        """
        if not isinstance(step_data, dict) or not step_data:
            raise Refusal(
                "step_data must be a non-empty dict naming the fields to change, "
                "e.g. {'deadline': {'value': 3, 'unit': 'days', "
                "'option': 'from', 'step': 'start_run'}}. Nothing was sent."
            )

        changes = _normalize_step_update_data(step_data)
        _refuse_a_step_that_adds_its_own_template(template_id, changes)

        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            # Last gate on the bytes that leave, not on the input. The SDK adds
            # only the step's current title and owner buckets to these changes,
            # never a deadline, so the changes are the whole deadline that
            # leaves.
            _assert_deadline_option_is_storable(changes)

            # The SDK reads the step and sends its current title and all three
            # owner buckets plus these changes, the caller's values winning, so
            # 'title' renames and 'assignees': [] clears. Nothing else is read
            # back: StepBuilder::editStep leaves any other absent key alone, and
            # echoing a stored value would write it again (a stored
            # deadline.option of "after" is a 422 now, rule 29). A read that does
            # not show the title or a bucket is refused before any write.
            result = _write_step(
                sdk.templates.update_step,
                org_id, template_id, step_id, **changes,
            )
            return ToolResult(
                content=serialize_dataclass(result),
                structured_content=None,
            )

    @mcp.tool(
        name="add_step_to_template",
        description="""Add a new step to a template. Call this repeatedly after create_template, one call per step, in order. When building from a user description or document, break the workflow into logical steps and call this for each.

REQUIRED: 'template_id' and 'step_data' (dict with 'title'). An unknown key is refused with the full list of valid ones.

step_data keys:
  - 'title': step name (REQUIRED)
  - 'summary': HTML instructions for the assignee ('description' is an alias)
  - 'position': 1-based order. Steps always append, so this tool issues a follow-up reorder. Omit when adding in order.
  - 'deadline': dict {'value': int, 'unit': 'days', 'option': 'from', 'step': 'start_run'} (all four required together). 'option' is the DIRECTION and takes exactly TWO values: 'from' (shown in the UI as "after") or 'prior_to' (shown as "before"). Those two words are display labels, never values. 'step' is the ANCHOR, not the direction.
  - 'start_date': dict {'value': int, 'unit': 'days'}. INERT unless you also send 'is_soft_start_date': False. Every new step is born "start anytime", which ignores start_date.
  - 'assignees': member IDs (ints), 'guests': emails, 'groups': group IDs. On an 'email' or 'expiring_email' step these ARE the email's "To" line; there is no separate recipient field.
  - 'allow_guest_owners': DEFAULTS TO TRUE, so every new step offers a Guest slot whether or not you pass guests. Send False if it should not.
  - 'step_type': one of 5 values (default 'task'):
      'task'           completed by the assignee
      'approval'       approve/reject decision. MUST be used for any approval, review or sign-off step: it is what enables the 'approved' and 'rejected' automation conditions, which will not fire without it.
      'expiring'       auto-completes at the deadline
      'email'          "Email Draft": a human clicks SEND
      'expiring_email' "Email Auto-Send": sends at deadline, self-completes

""",
        tags=["templates", "workflow", "write", "management", "creation"],
        annotations=ToolAnnotations(
            title="Add step to template",
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=False,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("add_step_to_template")
    @handle_tallyfy_errors("add step to template")
    def add_step_to_template(
        template_id: TemplateId,
        step_data: documented_payload(StepCreateData),
    ) -> GenericDict:
        """
        Add a new step to a template.

        Args:
            template_id: Template ID (REQUIRED - 32-character hex string)
            step_data: Dictionary containing step data including title, summary, position, etc. (REQUIRED - must include 'title')

        Returns:
            Dictionary containing created step information
        """
        if 'title' not in step_data:
            raise Refusal("step_data must contain 'title' field")
        if not step_data['title']:
            raise Refusal("step_data.title must not be empty")

        step_data = _normalize_step_data(step_data)
        position = step_data.pop("position", None)

        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            result = sdk.templates.add_step_to_template(org_id, template_id, step_data)

            if position is None:
                return ToolResult(
                    content=serialize_dataclass(result), structured_content=None
                )

            # api-v2 discards position at creation TWICE over: CreateStepRequest has
            # no rule for it, so onlyValidatedFields() strips it, and
            # StepBuilder::buildBasicStep unsets it explicitly ("when creating a step
            # it always goes at the end of the step list"). Honour the documented
            # parameter with the follow-up call the API actually requires.
            #
            # This is a no-op in the common case: a template built in order appends
            # each step at the position it asked for, and set_step_index's UPDATE
            # carries "where position is distinct from new_position", so no row
            # changes. It only moves rows when inserting mid-flow, which is exactly
            # the case that silently failed before.
            # The SDK returns the created step only with its id
            # (answered_record); an answer without it raised
            # TallyfyCreatedButUnreadError before this point.
            step_id = result["id"]

            try:
                reordered = sdk.templates.reorder_step(
                    org_id, template_id, step_id, position
                )
            except Exception as exc:
                # Deliberately not raising: the step EXISTS. Raising here reads as
                # "the call failed" and invites a retry that creates a duplicate
                # step. Report the partial success instead so the caller can decide.
                report_failed_part("move a new step to its position", exc)
                result = dict(result)
                if is_unreadable_answer(exc):
                    # SDK 4.0: api-v2 answered 2xx and the answer was unreadable,
                    # so the reorder WAS applied. "At the end" would be false,
                    # and moving it again would be a second move.
                    result["_position_warning"] = (
                        f"Step created, and the move to position {position} was "
                        f"applied, but Tallyfy's answer to it could not be read. Read "
                        f"the template's steps to confirm the position before moving "
                        f"it again."
                    )
                else:
                    result["_position_warning"] = (
                        f"Step created, but reordering it to position {position} failed "
                        f"({exc}). The step is at the end of the template. Call "
                        f"reorder_step to move it."
                    )
                return ToolResult(
                    content=serialize_dataclass(result), structured_content=None
                )

            # Return the REORDER response, not the create response. Both come from
            # StepTransformer, which emits 'position' => (int) $step->position
            # unconditionally, so the create payload carries the append-time position
            # and would report a slot the step no longer occupies — the exact
            # class of untrue-but-2xx reporting this tool is being fixed for.
            #
            # Caveat worth knowing: api-v2 clamps server-side without refreshing the
            # model. StepService::reorderStep assigns and saves, then the saved hook
            # runs set_step_index, which clamps via least(greatest(_index,1), n) in
            # raw SQL. The in-memory model keeps the REQUESTED value, so asking for a
            # position beyond the step count lands the step at the end while the
            # response still echoes what was asked for. Filed separately.
            #
            # serialize_dataclass on EVERY return arm deliberately: it is the
            # sanitization chokepoint (#170/#326), translating internal field_type
            # codes under captures. Applying it to only the reordered arm would make
            # the returned shape depend on whether the caller passed a position.
            return ToolResult(
                content=serialize_dataclass(reordered or result),
                structured_content=None,
            )

    @mcp.tool(
        name="suggest_kickoff_fields",
        description=f"""Retrieve template data with existing kickoff fields and step context to recommend new kickoff fields.

Returns the template title, summary, existing prerun/kickoff fields, and step titles/summaries.

Use this data to suggest kickoff fields that would help initialize the workflow by considering:
- What information the steps will need (client names, project details, dates, budgets)
- What existing kickoff fields already capture (avoid duplicates)
- The template's domain and purpose (inferred from title, summary, and step content)
- Field types: text, textarea, date, dropdown, multiselect, radio, file, table, assignees_form
  (there is NO `number` and NO `checkbox` field type; add_kickoff_field rejects both)

SIZE: a template too big for one response comes back as an OUTLINE marked "{OUTLINE_KEY}",
in parts: steps in position order with id, position, title and summary, and the existing
kickoff fields as id, label, alias, type and required, in the first part only.
"_truncated" means more steps remain: call again with the step_offset it names until a
part says "This is the LAST part." Read every part before suggesting. Text CONTAINING
"{TRUNCATION_MARKER_PREFIX}" is only part of the real value; read it whole with
get_template_steps(step_id=..., full_text=True) or get_kickoff_fields.

REQUIRED: 'template_id'. OPTIONAL: 'step_offset', only as a "_truncated" marker names it.

""" + PHONE_FIELD_NOTE,
        tags=["templates", "workflow", "analysis", "kickoff", "read-only"],
        annotations=ToolAnnotations(
            title="Suggest kickoff fields",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("suggest_kickoff_fields")
    @handle_tallyfy_errors("suggest kickoff fields")
    def suggest_kickoff_fields(template_id: TemplateId, step_offset: int = 0) -> GenericDict:
        """
        Retrieve template data with existing kickoff fields for field suggestions.

        Args:
            template_id: Template ID (REQUIRED - 32-character hex string)
            step_offset: Steps already received, taken from the "_truncated"
                marker on the previous part of a large template (#1668).

        Returns:
            Dictionary with template metadata, existing prerun fields, and step
            summaries; an outline in parts by step_offset when it exceeds the
            result ceiling
        """
        _check_step_offset(step_offset)
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            template = sdk.templates.get_template(org_id, template_id=template_id)

            # The API always sends the kickoff fields, and the steps when they are
            # asked for, as they are here. So None is an answer without them,
            # never "no kickoff fields" or "no steps" (#1545).
            prerun = required_list(template.prerun, f"the kickoff fields of template {template_id}")
            template_steps = required_list(template.steps, f"the steps of template {template_id}")
            existing_prerun = [serialize_dataclass(f) for f in prerun]
            steps_summary = []
            for s in template_steps:
                steps_summary.append({
                    'id': s.id,
                    'title': s.title,
                    'summary': s.summary,
                })
            _check_step_offset(step_offset, {"steps": steps_summary})
            positions = {s.id: s.position for s in template_steps}

            # It had no size control at all (#1668). Through the one shared
            # trimmer with its own outline stage; see _bounded_kickoff_suggestion.
            return ToolResult(
                content=_bounded_kickoff_suggestion(
                    {
                        'template_id': template_id,
                        'template_title': template.title,
                        'template_summary': template.summary,
                        'existing_kickoff_fields': existing_prerun,
                        'steps': steps_summary,
                    },
                    positions,
                    step_offset,
                ),
                structured_content=None
            )

    @mcp.tool(
        name="get_kickoff_fields",
        description="Get all kickoff/prerun fields for a template. REQUIRED: 'template_id'.",
        tags=["templates", "kickoff", "prerun", "forms", "read-only"],
        annotations=ToolAnnotations(
            title="Get kickoff fields",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("get_kickoff_fields")
    @handle_tallyfy_errors("get kickoff fields")
    def get_kickoff_fields(template_id: TemplateId) -> GenericList:
        """
        Get all kickoff/prerun fields for a template.

        Args:
            template_id: Template ID (REQUIRED - 32-character hex string)

        Returns:
            List of kickoff field objects
        """
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            # Every template field but the steps and the tags, which this tool does not use.
            template = sdk.templates.get_template(
                org_id, template_id=template_id, with_="prerun"
            )
            # ChecklistTransformer always sends `prerun`; None means the read did
            # not carry it, and [] there would say "no kickoff fields" (#1545).
            prerun = required_list(template.prerun, f"the kickoff fields of template {template_id}")
            if prerun:
                return ToolResult(
                    content=compact_result([serialize_dataclass(field) for field in prerun]),
                    structured_content=None
                )
            return ToolResult(content=[], structured_content=None)

    @mcp.tool(
        name="get_template_steps",
        description=f"""Get all steps for a template in order. USE THIS instead of get_template when the user asks about steps.

MANDATORY: 'template_id' is required.

USE THIS TOOL when the user asks:
- "What are the steps in [template]?"
- "List the steps of [template]"
- "Show me the steps for [template]"
- Any question about a template's steps or structure
- Finding a step's ID before editing or assigning it

WORKFLOW: If you don't have the template_id yet:
1. Call search_for_templates(query="<template name>") to get the template_id
2. Then call get_template_steps(template_id="<id>")

CORRECT usage:
- get_template_steps(template_id="abc123...") - steps in position order, long text shortened
- get_template_steps(template_id="abc123...", step_id="def456...") - one step
- get_template_steps(template_id="abc123...", step_id="def456...", full_text=True) - that
  step's text in full, across as many calls as it takes

READING LONG TEXT: to fit more steps in one response, long text is shortened and marked
"{TRUNCATION_MARKER_PREFIX} ...]". A marked value is NOT the full text. Never write one back;
you would overwrite whatever was cut. Re-read that one step with full_text=True first.
'full_text' needs a 'step_id' (it is refused without one) because one step's text can be
paged and a whole template of them cannot.

Text longer than one response is delivered IN PARTS. Each part says which characters it
covers and names the next offset, e.g. "characters 0 to 24461 of 60000 ... call again with
text_offset=24461". Keep calling with the offset you were given and join the parts in
order; the final part says "This is the LAST part." Do not write a part back on its own.

LONG TEMPLATES: if the result carries "_truncated", the remaining steps are NOT in it. Call
again with the step_offset it names until a part says "This is the LAST part."

DO NOT call get_template just to read its steps. Use this tool instead.""",
        tags=["templates", "steps", "workflow", "read-only"],
        annotations=ToolAnnotations(
            title="Get template steps",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("get_template_steps")
    @handle_tallyfy_errors("get template steps")
    def get_template_steps(
        template_id: TemplateId,
        step_id: OptionalString = "",
        full_text: bool = False,
        text_offset: int = 0,
        step_offset: int = 0,
    ) -> GenericList:
        """
        Get all steps for a template in order, or one step in full.

        Args:
            template_id: Template ID (REQUIRED - 32-character hex string)
            step_id: Return only this step. Required when full_text is True.
            full_text: Return the step's text in full, in parts if it does not
                fit one response. Refused without step_id: the cap is what keeps
                a whole template under the 25KB result ceiling, so lifting it
                for a list would re-create the truncation this flag exists to
                escape.
            text_offset: Character offset to resume from, taken from the marker
                on the previous part. Only meaningful with full_text.
            step_offset: Number of steps already received, taken from the
                "_truncated" marker on the previous part. Pages the step list
                when a template's steps do not fit one response (#626). Refused
                with step_id, which already selects a single step.

        Returns:
            List of step objects with id, title, position, and other step properties
        """
        wanted = step_id.strip()
        if text_offset and not full_text:
            raise Refusal(
                "text_offset only means anything with full_text=True. Without it "
                "the text is capped per string, not paged."
            )
        if text_offset < 0:
            raise Refusal(f"text_offset must be 0 or more, got {text_offset}.")
        if step_offset < 0:
            raise Refusal(f"step_offset must be 0 or more, got {step_offset}.")
        if step_offset and wanted:
            raise Refusal(
                "step_offset pages the list of steps, and step_id already selects "
                "one step. Pass one or the other."
            )
        if full_text and not wanted:
            raise Refusal(
                "full_text=True requires a step_id. Call "
                "get_template_steps(template_id=...) first to find the step you want, "
                "then re-read that one step with full_text=True."
            )

        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            # api-v2 does not return steps in position order (#626: page 1 of a
            # 22-step template held positions 1, 8, 9, 12...), so a page cut off
            # the raw order drops steps from the MIDDLE of the process and the
            # next page is just as scattered. Sort first; a step with no
            # position sorts last, keeping its original relative order.
            #
            # Not query_template_steps: its rows have no form fields and only a
            # preview of the step's text.
            steps = sorted(
                sdk.templates.get_template_steps(org_id, template_id),
                key=lambda st: (
                    getattr(st, "position", None) is None,
                    getattr(st, "position", None) or 0,
                ),
            )
            if wanted:
                steps = [st for st in steps if str(getattr(st, "id", "")) == wanted]
                if not steps:
                    raise Refusal(
                        f"Step '{wanted}' was not found in template '{template_id}'. "
                        "Call get_template_steps(template_id=...) to list the step ids."
                    )
            if full_text:
                # Lifting the cap alone is NOT enough and returning the result
                # here would re-create the very defect this flag exists to fix: a
                # 60,000-char summary encodes to ~60KB, the client cuts anything
                # past ~30KB with no signal, and compact_result would label the
                # single item "Showing 1 of 1 items", which reads as complete.
                # So the value is delivered across calls, and every part says
                # which characters it covers.
                whole = serialize_dataclass(steps[0], max_string_length=None)
                try:
                    return ToolResult(
                        # The window is budgeted for the LIST it is returned in.
                        # Bounding the dict alone left the encoded list 2 bytes
                        # over, because "[" and "]" are not free; the margin also
                        # covers the framing this result is wrapped in.
                        content=[window_longest_text(
                            whole, offset=text_offset,
                            max_bytes=MAX_RESULT_BYTES - _RESULT_CONTAINER_ALLOWANCE,
                        )],
                        structured_content=None,
                    )
                except ValueError as exc:
                    raise Refusal(str(exc)) from exc

            if wanted:
                return ToolResult(
                    content=compact_result([serialize_dataclass(st) for st in steps]),
                    structured_content=None
                )

            if step_offset and step_offset >= len(steps):
                raise Refusal(
                    f"step_offset={step_offset} is past the end: template "
                    f"'{template_id}' has {len(steps)} steps, so the largest valid "
                    f"step_offset is {max(len(steps) - 1, 0)}."
                )
            return ToolResult(
                content=page_list_by_bytes(
                    [serialize_dataclass(st) for st in steps],
                    step_offset,
                    item_label="steps",
                    offset_param="step_offset",
                ),
                structured_content=None
            )

    @mcp.tool(
        name="assess_template_health",
        description=f"""Read a template for a health assessment: facts worked out in code, plus the template.

health_facts covers the WHOLE template, even when the template comes back as an outline in
parts: counts (steps, stages, kickoff fields, step fields, rules); steps with no assignee,
summary or deadline; rules naming step or field ids the template lacks; rules with no actions
or no conditions, which never run; duplicate step titles; steps hidden at launch that no rule
can show; required kickoff fields nothing uses. Lists show 10 beside the true count. Trust
these over your own count.

Then judge what code cannot: clear titles and summaries, form fields where data is collected,
sensible deadlines, logical flow, rule design. Return a health_rating (excellent, good, fair,
poor or critical) and a recommendations list of specific fixes.

SIZE: {_WHOLE_TEMPLATE_SIZE_NOTE} health_facts is in the first part only. Say the step
review is partial until you have read every part.

REQUIRED: 'template_id'. OPTIONAL: 'step_offset', only as a "_truncated" marker names it.""",
        tags=["templates", "workflow", "analysis", "health", "read-only", "optimization"],
        annotations=ToolAnnotations(
            title="Assess template health",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("assess_template_health")
    @handle_tallyfy_errors("assess template health")
    def assess_template_health(template_id: TemplateId, step_offset: int = 0) -> GenericDict:
        """
        Retrieve a template's data for health assessment.

        Args:
            template_id: Template ID to assess (REQUIRED - 32-character hex string)
            step_offset: Steps already received, taken from the "_truncated"
                marker on the previous part of an outlined template (#1659).

        Returns:
            Dictionary with health_facts (computed over the whole template) and
            the template, outlined and paged through compact_dict_list_field
            when it exceeds the result ceiling
        """
        _check_step_offset(step_offset)
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            # The read get_template uses. On SDK 4.0 the models type stage_id,
            # owner_id, ai_assigned and the kickoff label the facts need (#1659).
            source = _read_template_body(sdk, org_id, template_id)
            # None is "not read", not "none" (SDK 4.0): facts computed over an
            # unread steps, kickoff or rules list would report a template with
            # no steps, no kickoff fields or no rules (#1545).
            for what, value in (
                ("steps", source.steps),
                ("kickoff fields", source.prerun),
                ("automation rules", source.automated_actions),
            ):
                required_list(value, f"the {what} of template {template_id}")
            template = _serialize_template_body(source)
            _check_step_offset(step_offset, template)

            # Facts first, from the whole model: before the 500-character string
            # cap and before any outline or page, so they cover every step and a
            # kickoff alias mentioned late in a long step summary still counts.
            content = {"health_facts": compute_health_facts(model_document(source)), **template}

            # Same size control as get_template: one shared trimmer with the
            # template outline, not a third binary search. See
            # compact_dict_list_field's docstring.
            return ToolResult(
                content=compact_dict_list_field(
                    content, "steps", item_label="steps",
                    outline=outline_template, offset=step_offset,
                    offset_param="step_offset",
                ),
                structured_content=None
            )

    @mcp.tool(
        name="update_template",
        description="""Update a template's metadata (title, summary, settings).

REQUIRED: 'template_id' plus at least one property to update.

Updatable fields: title, summary, guidance, icon, alias, webhook, is_public, is_featured,
auto_naming, default_process_name_format, folderize_process, tag_process,
allow_launcher_change_name, is_pinned, default_folder, kickoff_title, kickoff_description.

LAUNCH NAMING. A template created through this connector starts with auto_naming OFF and
default_process_name_format EMPTY. So a template you BUILT here, or assembled from others,
will ask the launcher to type a process name unless you set both. Set them together:
auto_naming on its own leaves naming switched on with no pattern to apply. The pattern takes
field ALIASES in double braces, e.g. {"auto_naming": true, "default_process_name_format": "Onboarding, {{nominee-8394640}}"}.
If you are copying or merging existing templates, read auto_naming, default_process_name_format
and tag_process off the SOURCE templates and carry them across; nothing does that for you.

Fields you leave out stay as they are, but a new title can replace kickoff_title too.

'users' and 'groups' are who a new process is assigned to. To change them, pass the FULL
replacement list, e.g. users=[20059, 20033] or groups=[]. To change who can ACCESS the
template, use update_template_permissions.

'owner_id' goes in a call of its own. The first call returns a preview and changes nothing:
after the person's yes to it, make the same call with its confirmation_id.

Answers with the id, title, type and link, and in updated_fields the value that each
field you sent has now. A value other than yours was not taken. get_template has the ids
of the kickoff fields and rules.

CORRECT usage:
  update_template(template_id="abc123...", template_data={"title": "New Template Name"})
  update_template(template_id="abc123...", template_data={"summary": "Updated", "is_public": True})

Field variables in HTML: read tallyfy://variable-markup.""",
        tags=["templates", "blueprints", "write", "management", "configuration"],
        annotations=ToolAnnotations(
            title="Update template",
            readOnlyHint=False,
            # destructiveHint (#1020, per #653's rule): users and groups are full replacement lists, so [] clears every assignee,
            # and title, summary and guidance overwrite the stored values.
            destructiveHint=True,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("update_template")
    @handle_tallyfy_errors("update template")
    def update_template(
        template_id: TemplateId,
        template_data: documented_payload(TemplateUpdateData),
        confirmation_id: ConfirmationId = None,
    ) -> GenericDict:
        """
        Update a template's metadata and settings.

        Args:
            template_id: Template ID to update (REQUIRED - 32-character hex string)
            template_data: Dict of fields to update. Allowed keys: title, summary, guidance,
                icon, alias, webhook, is_public, is_featured, auto_naming, folderize_process,
                allow_launcher_change_name, is_pinned, default_folder, kickoff_title,
                kickoff_description, users, groups (REQUIRED - must contain at least one field).
                Or owner_id, on its own.
            confirmation_id: With owner_id, the id the preview returned (utils/confirmations.py)

        Returns:
            The template's id, title, type and link, and the fields it was sent (see _update_answer).
            With owner_id and no confirmation_id, the preview instead.
        """
        if not template_data:
            raise Refusal("template_data must include at least one field to update (e.g. title, summary)")
        if "confirm_option_removal" in template_data:
            # An argument of its own for the SDK since 4.6.0, so the SDK does not refuse it as an unknown field.
            raise Refusal("Nothing was sent: 'confirm_option_removal' is not a field of a template.")
        owner = None
        if "owner_id" in template_data:
            owner = str(template_data["owner_id"])
            if len(template_data) > 1 or not owner.isdecimal():
                raise Refusal("Nothing was sent: 'owner_id' is a member's numeric id, and it goes in a call of "
                              "its own, because the person confirms it first.")

        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            # READ-MODIFY-WRITE. Two independent reasons the current state must be
            # merged in before sending:
            #   1. The API requires 'title' on every update request.
            #   2. ChecklistService::update (app/Services/ChecklistService.php:209)
            #      unconditionally calls
            #      saveAssignees(Assignees::newFromArray(Arr::only($data, ['users','groups'])))
            #      and AssignableTrait::saveAssignees (app/Models/Concerns/AssignableTrait.php:101-124)
            #      has NO empty-set guard — it detaches whatever is not in the payload.
            #      So a partial PUT that omits users/groups WIPED who the template's
            #      processes are assigned to, until api-v2 began to keep an omitted key
            #      (2026-08-29, rule 15 in tool-contract-rules.md). Re-sending the current
            #      sets is right either way: it makes the diff empty, which
            #      short-circuits before any detach.
            sent = list(template_data)
            template_data = dict(template_data)
            needs_current = (
                "title" not in template_data
                or "users" not in template_data
                or "groups" not in template_data
            )
            if needs_current:
                # The title and the two lists come with every read, so this one
                # asks for no steps.
                current = sdk.templates.get_template(
                    org_id, template_id=template_id, with_="prerun"
                )
                if not current:
                    raise Fault(
                        f"Could not read template {template_id} to preserve its existing "
                        f"assignees, so this partial update was not sent. Retry, or pass "
                        # The nosec must sit on a line INSIDE the string node, so it
                        # goes at the end of the last literal rather than after the
                        # closing paren -- placed outside, it suppresses nothing and
                        # merely looks like it does.
                        f"title, users and groups explicitly to set them outright."  # nosec B608 - not SQL; a ToolError message containing the word "update". There is no database in the MCP tools layer.
                    )
                if "title" not in template_data and getattr(current, "title", None):
                    template_data["title"] = current.title

                # Re-send the CURRENT lists so the server-side diff is empty.
                #
                # Only a positively-read list counts. `getattr(current, "users", None)
                # or []` would collapse "unknown" and "genuinely empty" into the same
                # [], and an explicit [] is NOT a safe default here: api-v2 treats a
                # present key as authoritative, so sending [] CLEARS every assignee —
                # exactly the wipe this block exists to prevent. If we cannot read the
                # current value we must not guess; fail loudly instead of silently
                # destroying data.
                for field in ("users", "groups"):
                    if field in template_data:
                        continue  # caller is setting it explicitly; respect that
                    value = getattr(current, field, None)
                    if not isinstance(value, list):
                        raise Fault(
                            f"Template {template_id} did not return its current "
                            f"'{field}', so a partial update would wipe them. Nothing "
                            f"was sent. Pass '{field}' explicitly to set it outright."  # nosec B608 - not SQL either; same shape as the message above.
                        )
                    template_data[field] = list(value)

            if owner:
                preview = preview_first(
                    "update_template", org_id, {"template_id": template_id, "owner_id": owner},
                    f"Make {_member_named(sdk, org_id, int(owner))} the owner of "
                    f"{named_template(current.title, template_id)}.",
                    confirmation_id,
                )
                if preview:
                    return preview
            result = sdk.templates.update_template_metadata(org_id, template_id, **template_data)
            return ToolResult(
                content=_update_answer(org_id, sent, result),
                structured_content=None
            )

    @mcp.tool(
        name="clone_template",
        description="""Clone (duplicate) a template with a new name.

REQUIRED: 'template_id' and 'new_name' (string).

The clone copies steps, form fields and automation rules. Permissions are handled
by the API's own clone semantics and are NOT controllable from here: there is no
parameter to opt in or out.

Answers with the copy's id, title, type and link, and with how many steps,
kickoff fields, form fields and automations it has, not the steps themselves.
Its steps, fields and rules have their own ids: read them with get_template or
get_template_steps and the copy's id.

CORRECT usage:
  clone_template(template_id="a1b2c3d4e5f6789012345678901234ef", new_name="Employee Onboarding v2")

""",
        tags=["templates", "blueprints", "write", "management", "clone", "duplicate"],
        annotations=ToolAnnotations(
            title="Clone template",
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=False,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("clone_template")
    @handle_tallyfy_errors("clone template")
    def clone_template(
        template_id: TemplateId,
        new_name: TemplateTitle,
    ) -> GenericDict:
        """
        Clone (duplicate) a template with a new name.

        Args:
            template_id: Template ID to clone (REQUIRED - 32-character hex string)
            new_name: Name for the new template copy (REQUIRED - max 250 characters)

        Returns:
            The copy's id, title, type, link and counts (see _copy_answer)
        """
        if not new_name or not new_name.strip():
            raise Refusal("new_name cannot be empty")

        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            result = sdk.templates.duplicate_template(
                org_id, template_id, new_name.strip(),tenant=org_id,
            )
            return ToolResult(
                content=_copy_answer(org_id, result),
                structured_content=None
            )

    @mcp.tool(
        name="create_template",
        meta={
            "openai/toolInvocation/invoking": "Building your template...",
            "openai/toolInvocation/invoked": "Template created",
        },
        description="""Create a new template (the reusable recipe - Tallyfy's checklist/blueprint
object). Step 1 of the build chain: then add_step_to_template per step,
add_form_field_to_step for in-step data, add_kickoff_field for pre-launch data,
create_automation_rule for if-then logic, and offer launch_process for a test run
named after a real example.

BEFORE calling this: mirror the user's goal in one plain-English sentence, sketch
the likely steps, and ask only the 2-3 questions that change the design (where
does this data live today; how many per month and how much do they vary; who does
what). Never create silently from a vague ask. And check the object type: a
TEMPLATE is the recipe, a PROCESS is one launched instance - "run onboarding for
Jane" means launch_process on an existing template, not this tool.

VARIANTS: when two workflows share most steps, build ONE template plus a kickoff
field that captures the variant plus step-level show/hide automation rules -
NOT near-duplicate templates. Low overlap: separate templates.

REQUIRED: 'title' (short and noun-like: "Employee Onboarding", not a sentence).
Optional: 'type' ('procedure' for multi-step workflows, 'form' for data
collection, 'document' for reference docs), 'summary', 'guidance', 'starred'.
""",
        tags=["templates", "blueprints", "write", "create"],
        annotations=ToolAnnotations(
            title="Create template",
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=False,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("create_template")
    @handle_tallyfy_errors("create template")
    def create_template(
        title: TemplateTitle,
        type: OptionalString = "procedure",
        summary: OptionalString = None,
        guidance: OptionalString = None,
        starred: OptionalBool = None,
    ) -> GenericDict:
        """
        Create a new template.

        Args:
            title: Template title (REQUIRED)
            type: Template type ('procedure', 'form', 'document') (default: 'procedure')
            summary: Template description (optional)
            guidance: Guidance text for template users (optional)
            starred: Star the template (optional)

        Returns:
            Created template object
        """
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            result = sdk.templates.create_template(
                org_id, title,
                type=type,
                summary=summary,
                guidance=guidance,
                starred=starred,
            )
            return ToolResult(
                content=serialize_dataclass(result),
                structured_content=None
            )

    @mcp.tool(
        name="delete_template",
        description="""ARCHIVE a template. REQUIRED: 'template_id'.

The TEMPLATE itself is recoverable. It is archived (hidden from default template
lists), its steps, form fields and automation rules are preserved, and Tallyfy
exposes a restore endpoint that brings the template back.

OTHER TEMPLATES CHANGE TOO. Say so; do not reassure the user that this is safe.
Archiving removes this template's embedded references from the BODY CONTENT of every
OTHER template and step in the organization. Restoring the template puts them back,
except in a text that was edited after the archive, that is archived or gone itself, or
that lost the embeds of another template later. So to restore several templates, start
with the one archived last. The embeds of a template that is permanently deleted never
come back. The restore lists what it did not put back and why.
Processes already running are unaffected, so work in flight keeps its content.

Permanently purging a template is a separate admin-only API operation that this tool
does not perform, and it still requires the template to be archived first.

""",
        tags=["templates", "blueprints", "write", "delete"],
        annotations=ToolAnnotations(
            title="Delete template",
            readOnlyHint=False,
            destructiveHint=True,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("delete_template")
    @handle_tallyfy_errors("delete template")
    def delete_template(template_id: TemplateId) -> GenericDict:
        """
        Archive a template. A restore brings it back, and most of its embeds elsewhere.

        Hits DELETE /organizations/{org}/checklists/{id}, which api-v2 routes to
        ChecklistsControllerNew::destroy. That runs archiveProcess() AND
        deleteReferences(). The first is a soft delete setting deleted_at, and a
        companion `PUT restore` endpoint undoes it. The second removes this
        template's embedded blocks from the body content of every other template
        and step in the organization and records each one. The restore puts them
        back (ChecklistsRepository::restoreReferences, api-v2#10226), except in a
        text that was edited after the archive, that is archived or gone itself, or
        that lost the embeds of another template later. So to restore several
        templates, start with the one archived last. The embeds of a template that
        is permanently deleted never come back. The answer lists what was not put
        back, with the reason, under `meta.unrestored_references`. Each one is tried
        once: a later restore does not try it again.

        See the tool description above, which is what an agent actually reads.

        Args:
            template_id: Template ID to archive (REQUIRED - 32-character hex string)

        Returns:
            True on success. Note the API's `deleted_references` payload is not
            surfaced by the SDK, which returns a bare boolean
        """
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            result = sdk.templates.delete_template(org_id, template_id)
            return ToolResult(
                content=serialize_dataclass(result) if result else {},
                structured_content=None
            )

    @mcp.tool(
        name="delete_step",
        description="""Delete a step from a template PERMANENTLY. REQUIRED: 'template_id' and 'step_id'.

Unlike archiving a template, this is a true hard delete with no restore endpoint. It cannot be undone.

THE API BLOCKS THE DELETE INSTEAD OF CASCADING. Orphaned automation rules are NOT pruned
server-side. The request is REJECTED with an error if either of these holds:
  - any automation rule references the step (as a rule's `conditionable_id`, or as the
    target of a then-action) → "Cannot delete this step because there are rules dependent on it."
  - any other step's deadline is anchored to this step → "Cannot delete this step because
    other steps have deadlines that depend on it."

So you MUST clear the dependents FIRST to preserve or retarget them. Run
`get_step_dependencies(template_id, step_id)` and read exactly these keys:
  - dependencies.incoming, .outgoing and .field_dependencies -> automation rules pointing here.
    Retarget with `update_automation_rule`, or remove with `delete_automation_rule`.
  - dependencies.deadline_anchors -> other steps whose deadline is anchored to this one,
    each carrying step_id, step_title, position and its deadline. Re-anchor each with
    `update_step`, sending all four deadline keys.
  - complexity_analysis.deadline_anchor_count -> 0 when nothing is anchored here.
Only when both are clear will the delete succeed.

A CLEAN PRE-FLIGHT IS STRONG EVIDENCE, NOT A GUARANTEE. Two blockers are invisible to it:
SOFT-DELETED then-actions, which appear in no template read; and anchors in ANOTHER
template, because api-v2 checks the whole organization while this scan sees one template.
If `deadline_anchors_unavailable` is present the check did not run, which is not a clean
result. Treat any refusal as real; act on its message rather than retrying.

""",
        tags=["templates", "steps", "write", "delete"],
        annotations=ToolAnnotations(
            title="Delete step",
            readOnlyHint=False,
            destructiveHint=True,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("delete_step")
    @handle_tallyfy_errors("delete step")
    def delete_step(template_id: TemplateId, step_id: StepId) -> GenericDict:
        """
        Delete a step from a template.

        Args:
            template_id: Template ID (REQUIRED - 32-character hex string)
            step_id: Step ID to delete (REQUIRED - 32-character hex string)

        Returns:
            Result of the deletion operation
        """
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            result = sdk.templates.delete_step(org_id, template_id, step_id)
            return ToolResult(
                content=serialize_dataclass(result) if result else {},
                structured_content=None
            )

    @mcp.tool(
        name="clone_step",
        description="Clone (duplicate) a step within a template. REQUIRED: 'template_id' and 'step_id'. Creates an exact copy of the step including form fields and assignees.",
        tags=["templates", "steps", "write", "clone"],
        annotations=ToolAnnotations(
            title="Clone step",
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=False,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("clone_step")
    @handle_tallyfy_errors("clone step")
    def clone_step(template_id: TemplateId, step_id: StepId) -> GenericDict:
        """
        Clone (duplicate) a step within a template.

        Args:
            template_id: Template ID (REQUIRED - 32-character hex string)
            step_id: Step ID to clone (REQUIRED - 32-character hex string)

        Returns:
            New step object (the clone)
        """
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            result = sdk.templates.clone_step(org_id, template_id, step_id)
            return ToolResult(
                content=serialize_dataclass(result),
                structured_content=None
            )

    @mcp.tool(
        name="reorder_step",
        description="Move a step to a new position in a template. REQUIRED: 'template_id', 'step_id', and 'position' (1-based integer >= 1; the first step is position 1, not 0).",
        tags=["templates", "steps", "write", "reorder"],
        annotations=ToolAnnotations(
            title="Reorder step",
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("reorder_step")
    @handle_tallyfy_errors("reorder step")
    def reorder_step(
        template_id: TemplateId,
        step_id: StepId,
        position: StepPosition,
    ) -> GenericDict:
        """
        Move a step to a new position in a template.

        Args:
            template_id: Template ID (REQUIRED - 32-character hex string)
            step_id: Step ID to move (REQUIRED - 32-character hex string)
            position: New position for the step (REQUIRED - 1-BASED integer >= 1;
                the first step is position 1, not 0)

        Returns:
            Updated step object with new position
        """
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            result = sdk.templates.reorder_step(org_id, template_id, step_id, position)
            return ToolResult(
                content=serialize_dataclass(result),
                structured_content=None
            )

    @mcp.tool(
        name="get_template_permissions",
        description="""Read who can view, edit, launch and duplicate a template, and who can see the processes launched from it. REQUIRED: template_id (32-character hex).

Returns, for each permission type (checklist_read, checklist_edit, process_launch, checklist_duplicate, process_read), whether it is open to everyone in the organization and the members and groups that hold it, by id and name, plus guest read access (guest emails and guest groups).

How to read it: a type with no member and no group is open to everyone in the organization. Once a member or group holds it, it is limited to them; administrators, the template's owner and its creator do not need it, except to view or edit with dual versions turned on. Anyone who may edit or launch a template may also view it. When only groups hold a type, Tallyfy lists the template's creator as its one member; that entry may only mark the type as limited, and the answer does not tell it from a grant. process_read applies to processes launched afterwards.

To change one type, use update_template_permissions.""",
        tags=["templates", "permissions", "read"],
        annotations=ToolAnnotations(
            title="Get template permissions",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("get_template_permissions")
    @handle_tallyfy_errors("get template permissions")
    def get_template_permissions(template_id: TemplateId) -> GenericDict:
        """
        Read who holds each permission type on a template, by id and name.

        Args:
            template_id: Template ID (REQUIRED - 32-character hex string)

        Returns:
            Each permission type's holders, guest read access, and how to read them
        """
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            permissions = _read_template_permissions(sdk, org_id, template_id, changing=False)
            try:
                content = view(permissions, template_id, _holder_names(sdk, org_id, permissions))
            except TallyfyError as e:
                if not names_refused(e):
                    raise
                logger.warning(f"Names for the permissions of template {template_id} could not be read: {e}")
                content = view(permissions, template_id, Names(members={}, groups={}))
                content["note"] = "Some member or group names could not be read, so only ids are shown."
            return ToolResult(content=content, structured_content=None)

    @mcp.tool(
        name="update_template_permissions",
        description=f"""Add or remove members or groups on ONE permission type of ONE template, without touching anyone else's access. REQUIRED: template_id and permission (checklist_read, checklist_edit, process_launch, checklist_duplicate or process_read), plus at least one of add_member_ids, remove_member_ids, add_group_ids, remove_group_ids. Member ids come from get_organization_users, group ids from get_groups.

The first call {FIRST_CALL} That second call changes only the named type, sends every other type, group and guest back as they were (less anyone who has left the organization), and reads the result back. It returns that type before and after, a summary, and notices, which must be passed on to the user. Make one call at a time on a template.

Tallyfy lists a template's creator as the one member of a type held only by groups; sending that back may store a real grant, which matters only with dual versions on, and then the result says so.

Open to everyone: a type that no member or group holds is open to everyone in the organization. A change that would leave a type with nobody is refused, and nothing is sent, unless you pass open_to_everyone=true after the user has confirmed it. Adding the first member or group to an open type limits it to them; administrators, the template's owner and its creator do not need it, except to view or edit with dual versions on. Anyone who may edit or launch may also view. process_read applies to processes launched afterwards.

Many templates at once, such as every template in a folder: list them with get_all_templates(folder=...) and read every page. Take five at a time: get a preview for each, ask for one yes to them all, make the second calls, and report each summary and refusal.

A Light member, or someone who cannot edit the template, is refused and nothing changes.""",
        tags=["templates", "permissions", "write"],
        annotations=ToolAnnotations(
            title="Update template permissions",
            readOnlyHint=False,
            destructiveHint=True,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("update_template_permissions")
    @handle_tallyfy_errors("update template permissions")
    def update_template_permissions(
        template_id: TemplateId,
        permission: TemplatePermissionType,
        add_member_ids: AddPermissionMemberIds = None,
        remove_member_ids: RemovePermissionMemberIds = None,
        add_group_ids: AddPermissionGroupIds = None,
        remove_group_ids: RemovePermissionGroupIds = None,
        open_to_everyone: OpenToEveryone = False,
        confirmation_id: ConfirmationId = None,
    ) -> GenericDict:
        """
        Change one permission type on a template and leave every other list as it was.

        api-v2's PUT replaces every list (ChecklistPermissionService::editPermissions),
        so this reads the whole state, changes one type, sends the whole state, and
        reads it back. utils/template_permissions.py holds the change and its rules.

        Args:
            template_id: Template ID (REQUIRED - 32-character hex string)
            permission: The one permission type to change (REQUIRED)
            add_member_ids: Member ids to give it
            remove_member_ids: Member ids to take it from
            add_group_ids: Group ids to give it
            remove_group_ids: Group ids to take it from
            open_to_everyone: True only when the user confirmed opening it to everyone
            confirmation_id: The id the preview returned (utils/confirmations.py)

        Returns:
            Notices first when there are any, then the summary, and the type before and after.
            With no confirmation_id, the preview instead.
        """
        # In one order, so the call that confirms may list the same ids in another.
        add_members, remove_members = sorted(add_member_ids or []), sorted(remove_member_ids or [])
        add_groups, remove_groups = sorted(add_group_ids or []), sorted(remove_group_ids or [])
        if not (add_members or remove_members or add_groups or remove_groups):
            raise Refusal(
                "Nothing was sent: say what to change with add_member_ids, remove_member_ids, "
                "add_group_ids or remove_group_ids."
            )
        both = [i for i in add_members if i in remove_members] + [g for g in add_groups if g in remove_groups]
        if both:
            raise Refusal(f"Nothing was sent: {both} is both added and removed in one call. Pass each id once.")

        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk, \
                one_change_at_a_time(org_id, template_id):
            before = _read_template_permissions(sdk, org_id, template_id, changing=True)
            creator_id, dual_versions, title = _creator_dual_versions_and_title(sdk, org_id, template_id)
            names = _holder_names(sdk, org_id, before, [*add_members, creator_id], add_groups)
            unknown = [m for m in add_members if m not in names.members] + [
                g for g in add_groups if g not in names.groups]
            if unknown:
                raise Refusal(
                    f"Nothing was sent: {unknown} is not a current member or group of this "
                    f"organization. Member ids come from get_organization_users and group ids "
                    f"from get_groups."
                )
            change = plan_change(before, permission, add_members, remove_members, add_groups,
                                 remove_groups, names.members, creator_id, dual_versions)
            if change.creator_unclear:
                raise Refusal(creator_unclear_refusal(change, template_id, names))
            if not change.changed:
                return ToolResult(content=unchanged_result(change, template_id, names), structured_content=None)
            if change.opens_elsewhere:
                raise Refusal(elsewhere_refusal(change, template_id))
            if change.opens and not open_to_everyone:
                raise Refusal(open_refusal(change, template_id, names))
            preview = preview_first(
                "update_template_permissions", org_id,
                {"template_id": template_id, "permission": permission,
                 "add_members": add_members, "remove_members": remove_members,
                 "add_groups": add_groups, "remove_groups": remove_groups, "open_to_everyone": open_to_everyone},
                planned(change, named_template(title, template_id), names), confirmation_id,
            )
            if preview:
                return preview

            try:
                sdk.templates.update_template_permissions(org_id, template_id, change.payload)
            except TallyfyError as e:
                raise refusal(e, template_id, changing=True) or e
            try:
                stored = sdk.templates.get_template_permissions(org_id, template_id)
            except TallyfyError as e:
                raise unconfirmed_read(e, template_id) from e
            unread = unread_lists(stored)
            if unread:
                raise unconfirmed(template_id, f"Tallyfy's answer left out {', '.join(unread)}.")
            return ToolResult(
                content=changed_result(change, stored, template_id, names),
                structured_content=None
            )


def _read_template_permissions(sdk, org_id: str, template_id: str, changing: bool):
    """A template's permissions with all twelve lists, or a ToolError a person can act on."""
    try:
        permissions = sdk.templates.get_template_permissions(org_id, template_id)
    except TallyfyError as e:
        raise refusal(e, template_id, changing) or e
    unread = unread_lists(permissions)
    if unread:
        raise Fault(
            f"Tallyfy's answer for the permissions of template {template_id} left out "
            f"{', '.join(unread)}, so they cannot be shown or changed safely. Nothing was changed."
        )
    return permissions


def _creator_dual_versions_and_title(sdk, org_id: str, template_id: str) -> tuple[int, bool, str | None]:
    """Who created the template, whether dual versions are on, where the creator has no pass, and its title.

    Not knowing either of the first two could drop or store the creator's access unseen, so nothing is sent then.
    """
    try:
        # The three fields come with every read, so this one asks for no steps.
        template = sdk.templates.get_template(org_id, template_id=template_id, with_="prerun")
    except TallyfyError as e:
        raise refusal(e, template_id, changing=True) or e
    if template is None or template.created_by is None or template.dual_version_enabled is None:
        raise Fault(
            f"Tallyfy's answer for template {template_id} did not say who created it or whether "
            f"dual versions are on, so its permissions cannot be changed safely. Nothing was changed."
        )
    return template.created_by, template.dual_version_enabled, template.title


def _member_named(sdk, org_id: str, member_id: int) -> str:
    """A member by name and address, for a preview. By id alone when this login may not read members,
    because ``update_template`` does not need that right."""
    try:
        names = Names.from_rows(members_by_id(sdk, org_id, [member_id]), [])
        if not names.members:
            raise Refusal(f"Nothing was changed: {member_id} is not a member of this organization. "
                          f"Member ids come from get_organization_users.")
    except TallyfyError as e:
        if not names_refused(e):
            raise
        names = Names(members={}, groups={})
    return names.with_addresses().phrase([member_id], [])


def _holder_names(
    sdk, org_id: str, permissions, members: Iterable[int] = (), groups: Iterable[str] = ()
) -> Names:
    """The names of everyone who holds a right on the template, and of ``members`` and ``groups``.

    It asks for these ids alone, and the answer is never cached. So an id that
    comes back with no name is not a current member or group of the organization.
    """
    return Names.from_rows(
        members_by_id(sdk, org_id, held_member_ids(permissions).union(members)),
        groups_by_id(sdk, org_id, held_group_ids(permissions).union(groups)),
    )
