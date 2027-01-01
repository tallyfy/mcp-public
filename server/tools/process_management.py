"""
Process Management Tools
Tools for managing processes and runs
"""

import re
from datetime import datetime, timezone
from functools import partial
from typing import Annotated, Any, Dict, List, Literal, Optional, Union

from fastmcp.exceptions import ToolError
from fastmcp.tools import ToolResult
from mcp.types import ToolAnnotations
from pydantic import Field
from tallyfy import (
    TallyfyError,
    TallyfyPayloadError,
    TallyfyProbeAcceptedError,
)
from tallyfy.models import RecurringJob, RecurringJobType

from constants import DEFAULT_PAGE_SIZE
from metrics import track_tool_execution
from utils import query_engine, scheduled_jobs as sj
from utils.auth_context import TALLYFY_API_BASE_URL, get_authenticated_credentials
from utils.date_utils import organization_timezone
from utils.fastmcp_errors import (
    UNREADABLE_ANSWER_ERROR_TYPES,
    Fault,
    Refusal,
    _extract_api_message,
    _in_place_of_the_text,
    _is_login_problem_403,
    classify_tool_error,
    classify_upstream_status,
    handle_tallyfy_errors,
    is_no_fault,
    is_refused_login,
    is_unreadable_answer,
    tag_error_class,
)
from utils.fastmcp_types import (
    GenericDict,
    OptionalBool,
    OptionalInt,
    OptionalString,
    PageNumber,
    PageOffset,
    ProcessId,
    TemplateId,
)
from utils.field_value_encoding import coerce_field_values_safely
from utils.guest_assignment import (
    build_guest_task_overrides,
    normalize_guest_emails,
    resolve_run_starter_user_id,
)
from utils.kickoff_encoding import normalize_keyed_payload
from utils.pagination import fetch_single_page
from utils.query_engine import member_id
from utils.query_lists import find_members
from utils.sdk_client import TallyfySDK
from utils.sdk_serializer import serialize_dataclass


def _is_tallyfy_id(value: str) -> bool:
    """Return True if value looks like a 32-char hex Tallyfy ID."""
    return bool(re.fullmatch(r'[0-9a-f]{32}', value.lower()))


def _unread_run_assignee_bucket(exc: Exception) -> Optional[str]:
    """The bucket ``update_process`` refused to guess, or None for any other error.

    Why the SDK reads first. RunService::editRun (app/Services/RunService.php:135)
    unconditionally calls
      saveAssignees(Assignees::newFromArray(Arr::only($data, ['users','groups'])))
    and BaseAssignees::newFromArray (app/Domain/Owners/BaseAssignees.php:24)
    reads ``$data['users'] ?? []``, so an ABSENT key becomes an EMPTY SET, not
    "leave alone". Assignees::modify then calls every current member and group
    "removed" and AssignableTrait::saveAssignees (app/Models/Concerns/
    AssignableTrait.php:115-124) detaches them. Proven live on production
    2026-07-21: a run holding {"users":[10013],"groups":["53a4..."]} was PUT
    with {"name":"renamed"}, returned HTTP 200, and read back
    {"users":[],"groups":[]}.

    SDK 4.0's ``update_process`` reads the process and re-sends both lists
    with the change. RunTransformer.php:85-86 emits both unconditionally, so a
    missing one means the read failed, and the SDK raises
    ``TallyfyUnexpectedResponseError`` with ``missing_fields`` ``["users"]`` or
    ``["groups"]`` before any PUT is sent (tallyfy/sdk#167). This tool keeps
    its own refusal wording for that case. Any other unreadable answer, the
    PUT's own included (``missing_fields`` ``["id"]`` or ``["data"]``), is
    not this refusal and keeps the handler's re-read hint.
    """
    if not UNREADABLE_ANSWER_ERROR_TYPES or not isinstance(exc, UNREADABLE_ANSWER_ERROR_TYPES):
        return None
    missing = getattr(exc, "missing_fields", None) or []
    return next((field for field in missing if field in ("users", "groups")), None)


def _resolve_folder_name_to_id(sdk, org_id: str, folder_name: str) -> str:
    """Resolve a folder name to its ID by searching process folders. Returns original value if no match found."""
    try:
        folders = sdk.folders.get_folders(org_id, folder_type='run')
        if folders:
            for f in folders:
                if hasattr(f, "name") and f.name and f.name.lower() == folder_name.lower():
                    return str(f.id)
        raise Refusal(
            f"Folder '{folder_name}' not found. Use get_process_folders to see available process folders."
        )
    except ToolError:
        raise
    except Exception as e:
        # The chat host knows a refused login by this whole text (host/client/login_refusal.py).
        kind = Refusal if is_no_fault(e) and not is_refused_login(e) else Fault
        raise kind(
            f"Could not look up folder '{folder_name}': {_in_place_of_the_text(e) or e}. "
            f"Provide a folder ID directly, or use get_process_folders to list available folders."
        )


def register_process_management_tools(mcp):
    """Register all process management tools with the MCP server"""

    @mcp.tool(
        name="get_organization_runs",
        description="""Get workflow processes (runs) in the organization. All parameters are optional. Call with no parameters to get all runs, or use filters to narrow results.

FILTERS: status, archived, starred, checklist_id (template_id), tag, folder, groups, owners, run_type, me (bool)
RUN STATUS VALUES: "active", "problem", "delayed", "complete", "improvement", "starred", "archived"
ARCHIVED: archived="only" returns archived processes. status="archived" also works: this tool
translates it to archived="only" for you.
RUN TYPE VALUES: "procedure", "form", "document"
FOLDER: Pass folder ID or folder name (name is auto-resolved to ID).
OWNERS: Pass numeric user IDs. Filters by collaborator presence (run owner OR task assignee), NOT by strict process creator/started_by. Use owners= to find runs the user is involved in, not runs they personally launched.

ROWS: each process carries at least id, name, checklist_id, checklist_title, status, progress
(complete, total, percent), started_by, owner_id, starred, started_at, last_updated, due_date
and type. For everything about one process, call get_process. with_data or
form_fields_values returns the full records with what they name.

PAGINATION: Returns 20 results per page. Use page=2, page=3, etc. to retrieve subsequent pages.
meta.total_pages shows how many pages exist. meta.total shows the real count.
A page far down the list takes longer, so narrow a long list with a filter, or use search_for_processes.""",
        tags={"processes", "workflow", "runs", "read-only"},
        annotations=ToolAnnotations(
            title="Get organization runs",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("get_organization_runs")
    @handle_tallyfy_errors("get organization runs")
    def get_organization_runs(
        with_data: OptionalString = None,
        form_fields_values: OptionalBool = None,
        owners: OptionalString = None,
        task_status: OptionalString = None,
        groups: OptionalString = None,
        status: OptionalString = None,
        folder: OptionalString = None,
        checklist_id: OptionalString = None,
        starred: OptionalBool = None,
        run_type: OptionalString = None,
        tag: OptionalString = None,
        sort: OptionalString = "-created_at",
        archived: OptionalString = None,
        page: PageNumber = 1,
        page_offset: PageOffset = 0,
    ) -> GenericDict:
        """
        Get all processes (runs) in the organization.

        Args:
            with_data: Comma-separated data to include (e.g., 'checklist,tasks,assets,tags')
            form_fields_values: Include form field values
            owners: Filter by numeric user IDs (comma-separated). Matches run owner OR task assignees.
            task_status: Filter by task status ('all', 'in-progress', 'completed')
            groups: Filter by group IDs
            status: Filter by process status ('active', 'problem', 'delayed', 'complete',
                'improvement', 'starred', 'archived'). 'archived' is translated to
                archived='only' below.
            folder: Filter by folder ID or folder name (names are auto-resolved to IDs)
            checklist_id: Filter by template ID
            starred: Filter by starred status
            run_type: Filter by type ('procedure', 'form', 'document')
            tag: Filter by tag ID
            sort: Sort order for results (default: '-created_at' for newest first)
            archived: Filter archived processes ('only' = archived only, 'true' = include archived with active)

        Returns:
            Dict with 'data' (list of runs) and 'meta' (pagination info)
        """
        # Translate status="archived" to the correct API parameter
        if status == "archived":
            archived = "only"
            status = None

        # Validate run_type values upfront so the LLM gets a clear error rather
        # than a silent passthrough that returns misleading results (issue #160).
        if run_type is not None and run_type not in ("procedure", "document", "form"):
            raise Refusal(
                f"Invalid run_type '{run_type}'. Valid values: 'procedure', 'document', 'form'."
            )

        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            # Resolve folder name to ID if a non-ID value was passed
            if folder and not _is_tallyfy_id(folder):
                folder = _resolve_folder_name_to_id(sdk, org_id, folder)

            # Read through the table query engine when the call translates
            # exactly, and answer from GET runs otherwise or when the engine
            # cannot answer (#1660, utils/query_engine.py).
            plan = query_engine.runs_query(
                with_data=with_data,
                form_fields_values=form_fields_values,
                owners=owners,
                task_status=task_status,
                groups=groups,
                status=status,
                folder=folder,
                checklist_id=checklist_id,
                starred=starred,
                run_type=run_type,
                tag=tag,
                sort=sort,
                archived=archived,
                page=page,
                per_page=DEFAULT_PAGE_SIZE,
            )
            engine = None if plan is None else partial(
                query_engine.engine_listing,
                sdk, org_id, "runs",
                columns=query_engine.RUN_COLUMNS,
                sort=plan["sort"],
                filter_tree=plan["filter_tree"],
                row_mapper=query_engine.run_row,
                page=plan["page"], per_page=DEFAULT_PAGE_SIZE,
                page_offset=page_offset or 0,
                compact_fields=["prerun"],
            )
            # The classic list stays: runs_query names the filters the engine
            # cannot express, and it is the fallback when the engine cannot answer.
            classic = partial(
                fetch_single_page,
                sdk.tasks.get_organization_runs,
                org_id,
                page=page, page_offset=page_offset or 0,
                compact_fields=["prerun"],
                with_data=with_data,
                form_fields_values=form_fields_values,
                owners=owners,
                task_status=task_status,
                groups=groups,
                status=status,
                folder=folder,
                checklist_id=checklist_id,
                starred=starred,
                run_type=run_type,
                tag=tag,
                sort=sort,
                archived=archived,
            )
            return ToolResult(
                content=query_engine.engine_or_classic("get_organization_runs", engine, classic),
                structured_content=None
            )

    @mcp.tool(
        name="launch_process",
        meta={
            "openai/toolInvocation/invoking": "Launching your process...",
            "openai/toolInvocation/invoked": "Process launched",
        },
        description="""Launch a new workflow process (run) from a template.

REQUIRED: 'template_id' and 'name'. Name it after the template plus the
real-world thing it tracks. Generate it; ask only if they want to pick. Launch
ONE process per real-world thing (per hire, per order). At volume the fix is
less LAUNCHING WORK, not fewer processes: repeat this call once per row of
their list, instead of them launching each one by hand.

PEOPLE: 'users' takes member IDs, 'guests' takes EMAILS - never swap them, and
pass both in ONE call. A guest cannot be a member of a process, so 'guests'
assigns them to its TASKS instead.

TWO FORM SURFACES:

  - `prerun` (optional): KICKOFF fields, collected BEFORE the workflow starts.
    Call `get_kickoff_fields(template_id)` for field IDs, types and options.

    ONE OBJECT keyed by each field's `timeline_id` - not a list, not labels:
      prerun={"a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6": "Acme Corp"}

    Values follow the field type. Bare scalar for text/textarea/date/email. For
    dropdown/radio/multiselect pass the option's id OR its exact text
    (multiselect: a list of them) - this tool resolves each, so
    never hand-build {"id","text"} or "selected":true. table: one entry
    per column. file: a list of objects, each with "filename" plus
    id/full_url/url. assignees_form: {"users":[id],"guests":["email"]}.

  - Step-level fields (NOT here): filled DURING execution via `update_task`
    with `taskdata={field_id: value}`.

CORRECT:
  launch_process(template_id="abc...", name="Onboarding - Jane Doe")
  launch_process(template_id="abc...", name="Onboarding - Acme",
    users=[12345], guests=["jane@acme.com"])

WRONG:
  launch_process(template_id="abc...")  <- no name, fails
  launch_process(..., users=["jane@acme.com"])  <- an EMAIL is a guest: guests=[..]
  launch_process(..., prerun={"Customer name": "Acme"})  <- LABEL not timeline_id:
    matches no field, so it is DROPPED - a 201 with an empty kickoff form""",
        tags={"processes", "workflow", "runs", "write", "create", "launch"},
        annotations=ToolAnnotations(
            title="Launch process",
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=False,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("launch_process")
    @handle_tallyfy_errors("launch process")
    def launch_process(
        template_id: TemplateId,
        name: str,
        summary: OptionalString = None,
        owner_id: OptionalInt = None,
        # Union, not bare Dict: FastMCP validates this signature with Pydantic
        # BEFORE the function body runs, so a bare Dict makes a legacy list
        # payload fail at the schema layer and the normalizer below never
        # executes. Callers built against the old list schema would stay broken.
        # The description steers callers to the object; this only stops a list
        # from being rejected before it can be converted.
        prerun: Optional[Union[Dict[str, Any], List[Any]]] = None,
        tags: Optional[List[str]] = None,
        folders: Optional[List[str]] = None,
        users: Optional[List[int]] = None,
        # Guests are identified by EMAIL, never by a member id, so this cannot
        # be folded into `users` (List[int]) -- Pydantic rejects the email at the
        # schema layer before any tool code runs, which is what made a mixed
        # member-and-guest launch impossible and produced the "different member
        # IDs" answer a customer was given. See utils/guest_assignment.py for
        # why it is not sent as a top-level `guests` key.
        guests: Optional[List[str]] = None,
        groups: Optional[List[str]] = None,
        is_public: OptionalBool = None,
        tasks: Optional[Dict[str, Any]] = None,
        roles: Optional[Union[Dict[str, Any], List[Any]]] = None,
        parent_id: OptionalString = None,
    ) -> GenericDict:
        """
        Launch a new workflow process from a template.

        Args:
            template_id: Template ID to launch from (REQUIRED - 32-character hex string)
            name: Name for the new process run (REQUIRED)
            summary: Optional process description
            owner_id: Optional numeric user ID to set as process owner
            prerun: Optional kickoff field values as ONE object keyed by the field's
                    timeline_id, e.g. {"<timeline_id>": "value"}. A legacy list of
                    single-key objects is accepted and folded into that object.
            tags: Optional list of tag IDs to attach
            folders: Optional list of folder IDs to place the process in
            users: Optional list of NUMERIC member IDs to assign to the process
            guests: Optional list of guest EMAIL ADDRESSES, e.g.
                    ["jane@acme.com"]. Guests are identified by email and never
                    by a member id. A guest cannot be a member of a process
                    (api-v2 has no runs-guests relation at all), so these are
                    assigned to the process's TASKS instead, on every step whose
                    allow_guest_owners is true, alongside whoever the template
                    already assigns. Refused if the template has no steps or no
                    step accepts guest owners, rather than returning a 201 for a
                    process the guest was never put on.
            groups: Optional list of group IDs to assign to the process
            is_public: Whether the process is publicly accessible (optional)
            tasks: Task assignment overrides dict (optional), keyed by step
                   timeline_id. WARNING: api-v2 creates tasks ONLY for the steps
                   named here when this is non-empty, so a partial map launches a
                   truncated process. When 'guests' is set this tool expands the
                   map to cover every step for exactly that reason.
            roles: Optional role assignments as an object keyed by org role ID,
                   e.g. {"<role_id>": {"users": [12345], "guests": [], "groups": []}}
            parent_id: Parent process ID for sub-processes (optional)

        Returns:
            Launched process (run) object with ID, name, status, and task details
        """
        if not name or not name.strip():
            raise Refusal("name cannot be empty")

        # Refuse a malformed address before anything is created, naming the
        # value. api-v2's ValidGuestEmail stays the authority on whether a
        # well-formed address is acceptable (banned host, bot, already a member,
        # SSO domain); this only catches what is obviously not an email.
        guest_emails = normalize_guest_emails(guests, "guests")

        # POST /runs keys both of these by ID; a list silently loses every value.
        prerun = normalize_keyed_payload(prerun, "prerun")
        roles = normalize_keyed_payload(roles, "roles")

        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            if guest_emails:
                # One extra GET, and only when guests were actually supplied.
                # The steps carry both the ids every entry must name and the
                # assignees each entry has to re-send.
                # Not query_template_steps: its rows leave out each step's guest settings.
                tasks = build_guest_task_overrides(
                    sdk.templates.get_template_steps(org_id, template_id),
                    guest_emails,
                    tasks,
                    # Lazy on purpose. Most templates have no step that assigns
                    # the launcher, and this costs a round trip, so it is only
                    # called when a step actually needs it.
                    run_starter_resolver=lambda: resolve_run_starter_user_id(
                        sdk, org_id, template_id
                    ),
                )
            # Correct container, wrong VALUES is a separate 422 class: dropdown
            # needs {"id","text"}, radio the bare text, multiselect a list of
            # objects carrying `selected`. Resolve them against the template's
            # own option lists so an option id or its text both work. Costs one
            # extra GET, and only when kickoff values were actually supplied.
            prerun = coerce_field_values_safely(
                prerun,
                lambda: getattr(
                    sdk.templates.get_template(
                        org_id, template_id=template_id, with_="prerun"
                    ),
                    "prerun",
                    None,
                ),
            )

            result = sdk.tasks.launch_process(
                org_id=org_id,
                template_id=template_id,
                name=name.strip(),
                summary=summary,
                owner_id=owner_id,
                prerun=prerun,
                tags=tags,
                folders=folders,
                users=users,
                groups=groups,
                is_public=is_public,
                tasks=tasks,
                roles=roles,
                parent_id=parent_id,
            )
            return ToolResult(
                content=serialize_dataclass(result) if result else {},
                structured_content=None
            )

    @mcp.tool(
        name="get_process",
        description="Get full details for a single process (run) by ID. REQUIRED: 'run_id'.",
        tags={"processes", "workflow", "runs", "read-only"},
        annotations=ToolAnnotations(
            title="Get process",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("get_process")
    @handle_tallyfy_errors("get process")
    def get_process(run_id: ProcessId) -> GenericDict:
        """
        Get full details for a single process (run).

        Args:
            run_id: Process (run) ID (REQUIRED - 32-character hex string)

        Returns:
            Process object with full details including tasks, status, and metadata
        """
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            result = sdk.tasks.get_process(org_id, run_id)
            return ToolResult(
                content=serialize_dataclass(result) if result else {},
                structured_content=None
            )

    @mcp.tool(
        name="update_process",
        description="""Update a process name, summary, or starred status.

Only those properties change: this tool reads the process first and re-sends its
existing members and groups, which the API would otherwise detach from the
running process on an update that omits them.

REQUIRED: 'run_id' plus at least one of: 'name', 'summary', or 'starred'.""",
        tags={"processes", "workflow", "runs", "write"},
        annotations=ToolAnnotations(
            title="Update process",
            readOnlyHint=False,
            # destructiveHint (#1020, per #653's rule): name and summary overwrite the stored values, with no history and no undo.
            destructiveHint=True,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("update_process")
    @handle_tallyfy_errors("update process")
    def update_process(
        run_id: ProcessId,
        name: OptionalString = None,
        summary: OptionalString = None,
        starred: OptionalBool = None,
    ) -> GenericDict:
        """
        Update a process's name, summary, or starred status.

        Args:
            run_id: Process (run) ID (REQUIRED - 32-character hex string)
            name: New process name (optional)
            summary: New process description (optional)
            starred: Star or unstar the process (optional)

        Returns:
            Updated process object
        """
        if name is None and summary is None and starred is None:
            raise Refusal("At least one of name, summary, or starred must be provided")

        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            # The SDK reads the process and re-sends its current users and
            # groups with the change, so the update detaches nobody; see
            # _unread_run_assignee_bucket.
            try:
                result = sdk.tasks.update_process(
                    org_id, run_id, name=name, summary=summary, starred=starred
                )
            except TallyfyError as exc:
                bucket = _unread_run_assignee_bucket(exc)
                if bucket is None:
                    raise
                raise Fault(
                    f"Process {run_id} did not return its current '{bucket}', so "
                    f"updating it would detach every member and group from a "
                    f"running process. Nothing was sent."
                ) from exc
            return ToolResult(content=serialize_dataclass(result), structured_content=None)

    @mcp.tool(
        name="archive_process",
        description="Archive a completed process (run). REQUIRED: 'run_id'. CAUTION: Archived processes are HIDDEN from default views but NOT deleted. All data, tasks, comments, and form-field captures are preserved. Use reactivate_process(run_id) to restore an archived process to active status. To permanently delete a process you must use the universal write fallback (tallyfy_api_write) since no first-class delete tool is exposed. Archived processes can be retrieved via get_organization_runs(archived='only').",
        tags={"processes", "workflow", "runs", "write", "archive"},
        annotations=ToolAnnotations(
            title="Archive process",
            readOnlyHint=False,
            destructiveHint=True,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("archive_process")
    @handle_tallyfy_errors("archive process")
    def archive_process(run_id: ProcessId) -> bool:
        """
        Archive a process (run).

        Args:
            run_id: Process (run) ID to archive (REQUIRED - 32-character hex string)

        Returns:
            True if archived successfully
        """
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            return ToolResult(
                content=sdk.tasks.archive_process(org_id, run_id),
                structured_content=None
            )

    @mcp.tool(
        name="reactivate_process",
        description="Reactivate an archived process (run) to make it active again. REQUIRED: 'run_id'.",
        tags={"processes", "workflow", "runs", "write"},
        annotations=ToolAnnotations(
            title="Reactivate process",
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("reactivate_process")
    @handle_tallyfy_errors("reactivate process")
    def reactivate_process(run_id: ProcessId) -> GenericDict:
        """
        Reactivate an archived process (run).

        Args:
            run_id: Process (run) ID to reactivate (REQUIRED - 32-character hex string)

        Returns:
            Updated process object with active status
        """
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            result = sdk.tasks.reactivate_process(org_id, run_id)
            return ToolResult(
                content=serialize_dataclass(result) if result else {},
                structured_content=None
            )

    @mcp.tool(
        name="reopen_kickoff_form",
        description=(
            "Reopen a completed kickoff form, which UN-COMPLETES the process: it takes an "
            "already-finished run back out of its finished state, not just 'allow edits' on it. "
            "That can shift SLA/deadline calculations and re-trigger completion-based automations. "
            "REQUIRED: 'run_id' (32-char hex process ID)."
        ),
        tags={"processes", "kickoff", "write"},
        annotations=ToolAnnotations(
            title="Reopen kickoff form",
            readOnlyHint=False,
            destructiveHint=True,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("reopen_kickoff_form")
    @handle_tallyfy_errors("reopen kickoff form")
    def reopen_kickoff_form(run_id: ProcessId) -> GenericDict:
        """
        Reopen a completed kickoff form, un-completing the process it belongs to.

        This reverts an already-completed process out of its finished state, with real
        workflow consequences: SLA/deadline recalculation and any automations that fire on
        completion. It is not merely "allow edits" on an otherwise-unaffected process.

        Args:
            run_id: Process (run) ID (REQUIRED - 32-character hex string)

        Returns:
            Updated process object
        """
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            result = sdk.tasks.reopen_kickoff_form(org_id, run_id)
            return ToolResult(
                content=serialize_dataclass(result) if result else {},
                structured_content=None
            )

    _register_scheduled_job_tools(mcp)


# ---------------------------------------------------------------------------
# Scheduled jobs: launching a template on a schedule (tallyfy/mcp#1603)
#
# Every api-v2 call below is a public SDK 4.0 method on sdk.recurring_jobs
# (tallyfy/sdk#199, tallyfy/mcp#1545), and every job read is a typed
# RecurringJob. A failure is a TallyfyError with api-v2's status_code and its
# parsed body in response_data; a 2xx the SDK cannot read as a job is a
# TallyfyUnexpectedResponseError (is_unreadable_answer).
# ---------------------------------------------------------------------------

# A job's id is core.recurring_jobs.id, a bigint, and the routes carry
# whereNumber('recurring_job').
ScheduledJobId = Annotated[int, Field(
    ge=1,
    description=(
        "Scheduled job ID, a whole number such as 168, from get_scheduled_jobs or "
        "schedule_process_launch. Not a template or process ID."
    ),
    examples=[168],
)]

# api-v2#11639 takes {"user_id": <int>}. An email is resolved to that id here, so
# the model can pass whichever it holds. Union, not str: a bare number arrives as
# an int, and a string of digits is read as an id too (scheduled_jobs.parse_new_owner).
ScheduledJobNewOwner = Annotated[Union[int, str], Field(
    description=(
        "The person the job should run as: their email, or their numeric user ID "
        "from get_organization_users. A member of this organization, not a guest."
    ),
    examples=["jane@example.com", 27425],
)]

_HISTORY_SHOWN = 20
_JOBS_PER_PAGE = 25


def _utc_now() -> datetime:
    """Now, as an aware UTC instant. A function so tests can fix the clock."""
    return datetime.now(timezone.utc)


def _job_types(sdk, org_id: str) -> List[RecurringJobType]:
    return sdk.recurring_jobs.get_recurring_job_types(org_id)


def _job_keys_by_id(types: List[RecurringJobType]) -> Dict[int, str]:
    """{type id: job_key}. The id is a string on a type and an integer on a job."""
    keys: Dict[int, str] = {}
    for job_type in types:
        try:
            keys[int(job_type.id)] = str(job_type.job_key)
        except (TypeError, ValueError):
            continue
    return keys


def _launch_type_id(types: List[RecurringJobType]) -> int:
    """The launch-process type's id, found by job_key because the ids differ by
    environment: read 2026-10-14, production "2" and staging "3"."""
    for job_id, key in _job_keys_by_id(types).items():
        if key == sj.LAUNCH_JOB_KEY:
            return job_id
    raise Fault(
        "This organization's Tallyfy offers no launch-process scheduled job, so a "
        "launch cannot be scheduled."
    )


def _schedule_reading(sdk, org_id: str) -> str:
    """Which clock this API reads start_date and start_time on (utils/scheduled_jobs.py).

    First from any job the caller can see, which costs one read: the SDK keeps
    whether api-v2 sent next_occurrence (next_occurrence_sent). Only when there is
    none, from the SDK's supports_days_of_week, a create that can never be saved:
    it has no `name`, which both readings require, so both answer 422 before
    anything is written. Anything else is refused rather than guessed, because a
    guess moves every run by the organization's UTC offset and nothing errors.
    """
    listed = sdk.recurring_jobs.get_recurring_jobs(org_id, page=1, per_page=1)
    first = listed.data[0] if listed.data else None
    # next_occurrence_sent is None only on an object no response built: unknown.
    if first is not None and first.schedule is not None and first.next_occurrence_sent is not None:
        return sj.reading_from_job(first)
    try:
        supported = sdk.recurring_jobs.supports_days_of_week(org_id)
    except TallyfyProbeAcceptedError as exc:
        # api-v2 answered the no-name create with a 2xx: a job may have been saved.
        # An upstream fault, classed as handle_tallyfy_errors classes this error.
        raise tag_error_class(
            Fault(
                "Tallyfy accepted a scheduled job request that has no name, which it should "
                "always refuse, so nothing was scheduled. Check get_scheduled_jobs for a job "
                "with no name and delete it."
            ),
            classify_tool_error(exc, None),
        ) from exc
    except TallyfyError as exc:
        raise Fault(
            "Could not tell whether this Tallyfy server reads schedule times in UTC or in "
            "the organization's time zone, so nothing was scheduled. "
            f"Tallyfy answered: {_extract_api_message(exc)}"
        ) from exc
    return sj.READING_ORGANIZATION if supported else sj.READING_UTC


def _read_job(sdk, org_id: str, job_id: int) -> RecurringJob:
    try:
        return sdk.recurring_jobs.get_recurring_job(org_id, job_id)
    except TallyfyError as exc:
        if is_unreadable_answer(exc):
            raise Fault(
                f"Scheduled job {job_id} did not come back as a job, so nothing was changed."
            ) from exc
        raise


def _put_status(sdk, org_id: str, job: RecurringJob, status: str) -> RecurringJob:
    """Send the job back as read with a new status (the SDK's set_recurring_job_status)."""
    saved: Optional[RecurringJob]
    try:
        saved = sdk.recurring_jobs.set_recurring_job_status(org_id, job, status)
    except TallyfyPayloadError as exc:
        # Refused before sending: the job read back lacks a key the PUT requires.
        raise Fault(
            f"Scheduled job {job.id} did not come back whole, so it was not changed: {exc}"
        ) from exc
    except TallyfyError as exc:
        if not is_unreadable_answer(exc):
            raise
        saved = None
    if saved is None or saved.status != status:
        got = saved.status if saved is not None else None
        raise Fault(
            f"Tallyfy answered the change but scheduled job {job.id} reads back with "
            f"status {got!r}, not {status!r}. Read it with get_scheduled_job."
        )
    return saved


def _read_job_to_change(sdk, org_id: str, job_id: int) -> RecurringJob:
    """Read a job before changing it, answering a missing one in plain words."""
    try:
        return _read_job(sdk, org_id, job_id)
    except TallyfyError as exc:
        if getattr(exc, "status_code", None) == 404:
            raise tag_error_class(
                Refusal(
                    f"Scheduled job {job_id} was not found, or this account cannot see it, "
                    "so nothing was changed. get_scheduled_jobs lists the jobs it can see."
                ),
                classify_upstream_status(404),
            ) from exc
        raise


def _member_by_email(sdk, org_id: str, email: str) -> Dict[str, Any]:
    """The organization member with this email, as ``{id, full_name, email}``.

    Only that member is asked for, as resolve_user_ids in task_management.py
    does. A guest is never a member, and a guest cannot own a scheduled job, so
    an email that matches no member is refused here, before anything is sent.
    """
    for member in find_members(sdk, org_id, emails=[email]):
        return {"id": member_id(member.id), "full_name": member.name, "email": member.email}
    raise Refusal(
        f"No member of this organization has the email {email!r}, so nothing was changed. "
        "A scheduled job's owner must be a member, not a guest. get_organization_users "
        "lists the members."
    )


def _resume_refusal(exc: TallyfyError, job: RecurringJob) -> BaseException:
    """What to raise when api-v2 refuses to resume a job: plain words when it runs
    once and its time has passed, and otherwise the error as it came."""
    body = getattr(exc, "response_data", None)
    errors = body.get("errors") if isinstance(body, dict) else None
    if (
        getattr(exc, "status_code", None) == 422
        and job.max_occurrences == 1
        and isinstance(errors, dict)
        and "start_date" in errors
    ):
        return Refusal(
            f"Scheduled job {job.id} runs once and its time has passed, so it "
            "cannot be resumed. Schedule a new one with schedule_process_launch, "
            "then delete this one with delete_scheduled_job. Tallyfy said: "
            f"{'; '.join(str(m) for m in errors['start_date'])}"
        )
    return exc


def _owner_change_refusal(exc: TallyfyError, job_id: int, new_owner: str, current: str) -> BaseException:
    """What to raise when api-v2 refuses PUT recurring-jobs/{id}/owner
    (sdk.recurring_jobs.change_recurring_job_owner).

    403, 422 and the two 404s get their own words. Anything else, a 401 or a
    403 about the login included, goes back to handle_tallyfy_errors as it came,
    so the re-authentication path still runs. All but the missing route are
    normal answers (``Refusal``). That one means an API that is too old.
    """
    status = getattr(exc, "status_code", None)
    if status == 403 and not _is_login_problem_403(exc):
        message = sj.OWNER_ADMIN_ONLY
        reason = _extract_api_message(exc)
        if reason:
            message += f" Tallyfy said: {reason}"
        return tag_error_class(Refusal(message), classify_upstream_status(status))
    if status == 422:
        return tag_error_class(
            Refusal(
                f"Tallyfy refused {new_owner} as the owner of scheduled job {job_id}, so "
                f"nothing was changed: {_extract_api_message(exc)}"
            ),
            classify_upstream_status(status),
        )
    if status == 404:
        which = sj.owner_route_answer(getattr(exc, "response_data", None))
        if which == sj.OWNER_404_ROUTE:
            return tag_error_class(
                Fault(f"{sj.OWNER_ROUTE_MISSING} Scheduled job {job_id} still runs as {current}."),
                classify_upstream_status(status),
            )
        if which == sj.OWNER_404_JOB:
            return tag_error_class(
                Refusal(
                    f"Scheduled job {job_id} was not found when the owner was changed, so "
                    "nothing was changed. It may have just been deleted: read it with "
                    "get_scheduled_jobs."
                ),
                classify_upstream_status(status),
            )
    return exc


def _register_scheduled_job_tools(mcp):
    """Register the scheduled launch tools (tallyfy/mcp#1603) with the server.

    Called from register_process_management_tools, so they sit in the Process
    Management category: a scheduled launch is a process launch at a later time.
    """

    @mcp.tool(
        name="get_scheduled_job_types",
        description="""List the kinds of scheduled job this organization's Tallyfy offers, and the organization's time zone.

A scheduled job runs on its own at a set time, once or on a repeat. launch-process starts a process from a template: schedule one with schedule_process_launch. create-task makes a one-off task and cannot be scheduled through these tools yet.

Each kind lists the fields its data takes ('validations').

Give every time to schedule_process_launch in the organization's local time, the zone this tool reports. That tool works out how Tallyfy stores it.""",
        tags={"processes", "scheduled-jobs", "read-only"},
        annotations=ToolAnnotations(
            title="Get scheduled job types",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("get_scheduled_job_types")
    @handle_tallyfy_errors("get scheduled job types")
    def get_scheduled_job_types() -> GenericDict:
        """
        List the kinds of scheduled job, and the organization's time zone.

        Returns:
            {"job_types": [{id, job_key, name, description, validations}],
             "organization_time_zone": str or None, "note": str}
        """
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            types = _job_types(sdk, org_id)
            zone = organization_timezone(sdk, org_id)
        return ToolResult(
            content={
                "job_types": [
                    {
                        "id": job_type.id,
                        "job_key": job_type.job_key,
                        "name": job_type.name,
                        "description": job_type.description,
                        "validations": job_type.validations,
                    }
                    for job_type in types
                ],
                "organization_time_zone": zone,
                "note": (
                    "Give schedule_process_launch the day and time that a clock in "
                    f"{zone or 'UTC'} shows. The tool does not convert them."
                ),
            },
            structured_content=None
        )

    @mcp.tool(
        name="get_scheduled_jobs",
        description="""List the organization's scheduled jobs: what each launches or creates, when it runs, and whether it is active, paused or completed.

A member sees only the jobs they created and the launch jobs for templates they can launch; an admin sees all. Set mine=true for only the caller's own jobs.

Each job says which zone its start_date and schedule.start_time are read in (times_are_read_in) and, where Tallyfy reports it, its next run in UTC and local time. For a launch job, data.checklist_id is the template and data.name the name each launched process gets.

owner is the person the job runs as: id, full_name and email, or only the id where Tallyfy sends no name. change_scheduled_job_owner changes it.

PAGINATION: 25 jobs per page. Use page=2, page=3 and so on; meta.total_pages says how many pages exist.""",
        tags={"processes", "scheduled-jobs", "read-only"},
        annotations=ToolAnnotations(
            title="Get scheduled jobs",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("get_scheduled_jobs")
    @handle_tallyfy_errors("get scheduled jobs")
    def get_scheduled_jobs(page: PageNumber = 1, mine: OptionalBool = None) -> GenericDict:
        """
        List scheduled jobs, 25 per page.

        Args:
            page: Page number, starting from 1.
            mine: true lists only the jobs the caller created (api-v2 created_by=me).

        Returns:
            {"data": [job], "meta": {total, count, current_page, total_pages}}
        """
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            listed = sdk.recurring_jobs.get_recurring_jobs(
                org_id, page=page or 1, per_page=_JOBS_PER_PAGE, created_by="me" if mine else None
            )
            keys = _job_keys_by_id(_job_types(sdk, org_id))
            zone = organization_timezone(sdk, org_id)
        return ToolResult(
            content={
                "data": [sj.describe_job(job, tz_name=zone, job_keys=keys) for job in listed.data],
                "meta": {
                    key: getattr(listed.meta, key)
                    for key in ("total", "count", "current_page", "total_pages")
                },
            },
            structured_content=None
        )

    @mcp.tool(
        name="get_scheduled_job",
        description="""Read one scheduled job with its run history. REQUIRED: 'job_id' (a whole number, from get_scheduled_jobs).

Returns the job (status, owner, schedule, the zone its times are read in, its next run where Tallyfy reports it) and its newest 20 runs, newest first, each with success, message and when it ran. A failed run's message says why. A one-time job whose run failed is left paused.

owner is the person the job runs as: id, full_name and email, or only the id where Tallyfy sends no name.

A job the caller may not see answers not found, the same as a job that does not exist.""",
        tags={"processes", "scheduled-jobs", "read-only"},
        annotations=ToolAnnotations(
            title="Get scheduled job",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("get_scheduled_job")
    @handle_tallyfy_errors("get scheduled job")
    def get_scheduled_job(job_id: ScheduledJobId) -> GenericDict:
        """
        Read one scheduled job and its newest runs.

        Args:
            job_id: Scheduled job ID (a whole number).

        Returns:
            The job, with "history" (newest 20 runs) and "history_total".
        """
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            job = _read_job(sdk, org_id, job_id)
            history = sdk.recurring_jobs.get_recurring_job_history(org_id, job_id)
            keys = _job_keys_by_id(_job_types(sdk, org_id))
            zone = organization_timezone(sdk, org_id)
        runs = [sj.history_row(run) for run in history]
        runs.sort(key=lambda row: str(row.get("created_at") or ""), reverse=True)
        described = sj.describe_job(job, tz_name=zone, job_keys=keys)
        described["history"] = runs[:_HISTORY_SHOWN]
        described["history_total"] = len(runs)
        return ToolResult(content=described, structured_content=None)

    # The REQUIRED line names its parameters without quotes. A quoted 'start_date'
    # is how test_tool_descriptions.py finds the STEP start_date, whose
    # is_soft_start_date gate does not exist here: this start_date is the day a
    # job first runs. Writing that gate into this description would teach a key
    # the recurring-jobs API does not take (root CLAUDE.md, rule 25).
    @mcp.tool(
        name="schedule_process_launch",
        meta={
            "openai/toolInvocation/invoking": "Scheduling your launch...",
            "openai/toolInvocation/invoked": "Launch scheduled",
        },
        description="""Schedule a template to launch a process on its own, once or on a repeat. REQUIRED: template_id, process_name, repeat, start_date, time.

Confirm the schedule with the user before calling it.

WHEN, in the organization's LOCAL time (get_scheduled_job_types gives the zone). Do not convert to UTC:
  start_date: day of the first run, YYYY-MM-DD. The first run must still be ahead.
  time: HH:MM, 24 hour.
  repeat: once, hourly, daily, weekly, monthly or yearly.
    weekly runs on start_date's weekday, or on days_of_week (1 Monday to 7 Sunday).
      Every 2 or more weeks counts whole weeks from Monday. When the days fall in two such weeks, schedule one job for each week, each with its own start_date. Copy any end_date, and split any max_occurrences: 6 runs over Sunday, Tuesday and Wednesday are 2 for the Sunday job and 4 for the other.
    monthly runs on start_date's day of the month, or the last day of a shorter month; yearly on its month and day.
  interval: every N hours, days, weeks, months or years (default 1).
  end_date or max_occurrences: when a repeat stops. Not for once.

WHAT: process_name is the name every launched process gets, so name it after what it tracks. prerun optionally fills kickoff fields, keyed by field id as in launch_process.

The reply says which zone Tallyfy reads the time in, the first run in local time, and the next run. The tool creates nothing when Tallyfy does not confirm that it reads the time in the organization's zone.

To change a schedule, schedule a new job and delete the old one.

CORRECT:
  schedule_process_launch(template_id="abc...", process_name="Annual Equipment Review", repeat="yearly", start_date="2027-03-01", time="09:00")
  schedule_process_launch(template_id="abc...", process_name="Q4 Audit", repeat="once", start_date="2026-11-02", time="14:30")

WRONG:
  time="2pm"  <- write 14:00
  repeat="yearly" with a month or day argument  <- both come from start_date""",
        tags={"processes", "scheduled-jobs", "write", "create", "launch"},
        annotations=ToolAnnotations(
            title="Schedule a process launch",
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=False,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("schedule_process_launch")
    @handle_tallyfy_errors("schedule process launch")
    def schedule_process_launch(
        template_id: TemplateId,
        process_name: str,
        repeat: Literal["once", "hourly", "daily", "weekly", "monthly", "yearly"],
        start_date: str,
        time: str,
        interval: Annotated[Optional[int], Field(ge=1)] = None,
        days_of_week: Optional[List[int]] = None,
        end_date: OptionalString = None,
        max_occurrences: Annotated[Optional[int], Field(ge=1)] = None,
        job_name: OptionalString = None,
        description: OptionalString = None,
        # Union, not bare Dict, for the same reason as launch_process: FastMCP
        # validates the signature before the body runs, so a legacy list would
        # be refused before it could be folded into the object.
        prerun: Optional[Union[Dict[str, Any], List[Any]]] = None,
    ) -> GenericDict:
        """
        Schedule a template launch, once or on a repeat.

        Args:
            template_id: Template to launch (32-character hex ID).
            process_name: Name every launched process gets, up to 300 characters.
                Required and not blank, because a job with no name can launch
                processes with a blank name.
            repeat: once, hourly, daily, weekly, monthly or yearly.
            start_date: Day of the first run, YYYY-MM-DD, in the organization's local time.
            time: Time of day, HH:MM 24 hour, in the organization's local time.
            interval: Every N hours, days, weeks, months or years. Default 1.
            days_of_week: Weekly only. Days to run on, 1 Monday to 7 Sunday.
                Default: start_date's weekday.
            end_date: Repeats only. Last day a run may happen, YYYY-MM-DD.
            max_occurrences: Repeats only. Stop after this many runs.
            job_name: Name of the scheduled job itself, up to 50 characters.
                Default: process_name, cut to 50 characters.
            description: Note on the scheduled job, up to 500 characters.
            prerun: Kickoff field values for each launch, ONE object keyed by
                each field's id, the same shape as launch_process takes.

        Returns:
            The stored job, with first_run_local, times_are_read_in and notes.
        """
        name = (process_name or "").strip()
        if not name:
            raise Refusal(
                "process_name cannot be blank. Every launched process takes this name, and "
                "a job with none launches processes with a blank name."
            )
        if len(name) > sj.PROCESS_NAME_MAX:
            raise Refusal(f"process_name is {len(name)} characters; Tallyfy takes up to {sj.PROCESS_NAME_MAX}.")
        label = (job_name or "").strip() or name[: sj.JOB_NAME_MAX].strip()
        if len(label) > sj.JOB_NAME_MAX:
            raise Refusal(f"job_name is {len(label)} characters; Tallyfy takes up to {sj.JOB_NAME_MAX}.")
        note = (description or "").strip() or None
        if note is not None and len(note) > sj.DESCRIPTION_MAX:
            raise Refusal(f"description is {len(note)} characters; Tallyfy takes up to {sj.DESCRIPTION_MAX}.")
        kickoff = normalize_keyed_payload(prerun, "prerun")

        planning = dict(
            repeat=repeat,
            start_date=start_date,
            time_of_day=time,
            interval=interval,
            days_of_week=days_of_week,
            end_date=end_date,
            max_occurrences=max_occurrences,
        )
        # Refuse a malformed schedule before any call.
        try:
            sj.plan_schedule(**planning, tz_name=None)
        except sj.ScheduleInputError as exc:
            raise Refusal(str(exc)) from exc

        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            # Create only where api-v2 reads the time in the organization's zone
            # (owner decision 2026-10-15, utils/scheduled_jobs.py). Nothing is
            # converted to UTC, so on the UTC reading nothing is created. A Fault:
            # staging and production both have the organization reading (api-v2#8974).
            if _schedule_reading(sdk, org_id) != sj.READING_ORGANIZATION:
                raise Fault(sj.ZONE_NOT_CONFIRMED)
            zone = organization_timezone(sdk, org_id)
            try:
                plan = sj.plan_schedule(**planning, tz_name=zone, now=_utc_now())
            except sj.ScheduleInputError as exc:
                raise Refusal(str(exc)) from exc
            types = _job_types(sdk, org_id)
            type_id = _launch_type_id(types)

            data: Dict[str, Any] = {"checklist_id": template_id, "name": name}
            if kickoff:
                # A scheduled launch does not pass POST /runs' RunRequestValidator:
                # RunService::startRun hands prerun straight to updateCaptureValues.
                # So the values are put in the shape each field needs here, against
                # the template's own options, as launch_process does.
                data["prerun"] = coerce_field_values_safely(
                    kickoff,
                    lambda: getattr(
                        sdk.templates.get_template(
                            org_id, template_id=template_id, with_="prerun"
                        ),
                        "prerun",
                        None,
                    ),
                )

            try:
                job = sdk.recurring_jobs.create_recurring_job(
                    org_id,
                    name=label,
                    start_date=plan.start_date,
                    recurring_job_type_id=type_id,
                    schedule=plan.schedule,
                    data=data,
                    description=note,
                    end_date=plan.end_date,
                    max_occurrences=plan.max_occurrences,
                )
            except TallyfyError as exc:
                if is_unreadable_answer(exc):
                    raise Fault(
                        "Tallyfy answered the request but returned no job. Check get_scheduled_jobs "
                        "before scheduling again, so the launch is not scheduled twice."
                    ) from exc
                raise
        keys = _job_keys_by_id(types)

        warnings: List[str] = []
        stored = job.data if isinstance(job.data, dict) else {}
        if stored.get("name") != name:
            warnings.append(
                f"The job stored the process name {stored.get('name')!r}, not {name!r}."
            )
        if stored.get("checklist_id") != template_id:
            warnings.append(
                f"The job stored template {stored.get('checklist_id')!r}, not {template_id!r}."
            )
        if repeat == "once" and job.next_occurrence_sent:
            if sj.same_minute(job.next_occurrence, plan.first_run_local) is False:
                warnings.append(
                    "Tallyfy's next run is not the time asked for: "
                    f"{sj.local_string(job.next_occurrence, zone)} against "
                    f"{plan.first_run_local.strftime('%Y-%m-%d %H:%M')} ({plan.zone_name})."
                )

        described = sj.describe_job(job, tz_name=zone, job_keys=keys)
        described["first_run_local"] = (
            f"{plan.first_run_local.strftime('%Y-%m-%d %H:%M')} ({plan.zone_name})"
        )
        described["notes"] = plan.notes
        if warnings:
            described["warnings"] = warnings
        return ToolResult(content=described, structured_content=None)

    @mcp.tool(
        name="pause_scheduled_job",
        description="""Pause a scheduled job so it does not run until it is resumed. REQUIRED: 'job_id'.

Only the status changes; the schedule and what the job launches stay as they are. resume_scheduled_job starts it again. A completed job has finished and cannot be paused.

Returns the job as Tallyfy stored it, with status paused and no next run.""",
        tags={"processes", "scheduled-jobs", "write"},
        annotations=ToolAnnotations(
            title="Pause a scheduled job",
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("pause_scheduled_job")
    @handle_tallyfy_errors("pause scheduled job")
    def pause_scheduled_job(job_id: ScheduledJobId) -> GenericDict:
        """
        Pause a scheduled job. PUT takes the whole job, so it is read first and
        sent back as stored with status paused (set_recurring_job_status).

        Args:
            job_id: Scheduled job ID (a whole number).

        Returns:
            The stored job.
        """
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            job = _read_job(sdk, org_id, job_id)
            status = job.status
            if status == "completed":
                raise Refusal(sj.FINISHED_MESSAGE)
            changed = status != "paused"
            if changed:
                job = _put_status(sdk, org_id, job, "paused")
            keys = _job_keys_by_id(_job_types(sdk, org_id))
            zone = organization_timezone(sdk, org_id)
        described = sj.describe_job(job, tz_name=zone, job_keys=keys)
        if not changed:
            described["notes"] = ["The job was already paused, so nothing was changed."]
        return ToolResult(content=described, structured_content=None)

    @mcp.tool(
        name="resume_scheduled_job",
        description="""Resume a paused scheduled job. REQUIRED: 'job_id'.

A repeating job picks up at its next run after now; runs it missed while paused are skipped, not made up. A one-time job whose time has passed cannot be resumed: schedule a new one with schedule_process_launch, then delete this one. A completed job has finished and cannot be resumed.

Returns the job as Tallyfy stored it, with its next run where Tallyfy reports it.""",
        tags={"processes", "scheduled-jobs", "write"},
        annotations=ToolAnnotations(
            title="Resume a scheduled job",
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("resume_scheduled_job")
    @handle_tallyfy_errors("resume scheduled job")
    def resume_scheduled_job(job_id: ScheduledJobId) -> GenericDict:
        """
        Resume a paused scheduled job. Read first, then sent back as stored
        with status active.

        Args:
            job_id: Scheduled job ID (a whole number).

        Returns:
            The stored job.
        """
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            job = _read_job(sdk, org_id, job_id)
            status = job.status
            if status == "completed":
                raise Refusal(sj.FINISHED_MESSAGE)
            changed = status != "active"
            if changed:
                try:
                    job = _put_status(sdk, org_id, job, "active")
                except TallyfyError as exc:
                    refusal = _resume_refusal(exc, job)
                    if refusal is exc:
                        raise
                    raise refusal from exc
            keys = _job_keys_by_id(_job_types(sdk, org_id))
            zone = organization_timezone(sdk, org_id)
        described = sj.describe_job(job, tz_name=zone, job_keys=keys)
        if not changed:
            described["notes"] = ["The job was already active, so nothing was changed."]
        return ToolResult(content=described, structured_content=None)

    @mcp.tool(
        name="change_scheduled_job_owner",
        description="""Change who a scheduled job runs as. REQUIRED: 'job_id' (from get_scheduled_jobs) and 'new_owner' (the person's email, or their numeric user ID).

A scheduled job runs as its owner, at first the person who made it, and every launch happens as that person. Use this when the owner leaves or hands the job over. Only an organization admin can change an owner. The new owner must be an active member, not a guest, allowed to do what the job does, such as launch its template.

Confirm the job and the new owner with the user before calling it.

Only the owner changes. The schedule, the status and the run history stay as they are, so a paused job stays paused. Afterwards the previous owner can see and manage the job only if they are an admin or, for a launch job, may launch its template. The reply reads the job back from Tallyfy and names the new owner and the previous one. Giving the current owner again changes nothing.

When Tallyfy refuses, the reply says why and nothing changes: only admins may do this, or the person cannot own this job. A Tallyfy server that cannot change owners yet says so.""",
        tags={"processes", "scheduled-jobs", "write"},
        annotations=ToolAnnotations(
            title="Change a scheduled job's owner",
            readOnlyHint=False,
            # Destructive under rule 4 of test_annotation_policy.py: it replaces
            # data.created_by, the person every later run acts as, and the previous
            # owner loses the access owning the job gave them.
            destructiveHint=True,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("change_scheduled_job_owner")
    @handle_tallyfy_errors("change scheduled job owner")
    def change_scheduled_job_owner(job_id: ScheduledJobId, new_owner: ScheduledJobNewOwner) -> GenericDict:
        """
        Change who a scheduled job runs as, through api-v2#11639's
        PUT recurring-jobs/{id}/owner (change_recurring_job_owner), then read
        the job back.

        Args:
            job_id: Scheduled job ID (a whole number).
            new_owner: The new owner's email, or their numeric user ID. An email
                is looked up among the organization's members first.

        Returns:
            The stored job with "owner" and "previous_owner" ({id, full_name, email})
            and a note naming both.
        """
        try:
            user_id, email = sj.parse_new_owner(new_owner)
        except sj.ScheduleInputError as exc:
            raise Refusal(str(exc)) from exc

        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            job = _read_job_to_change(sdk, org_id, job_id)
            previous = sj.job_owner(job)
            # Every read the reply needs is made before the write, so a failure
            # in one of them can still truthfully say nothing was changed.
            keys = _job_keys_by_id(_job_types(sdk, org_id))
            zone = organization_timezone(sdk, org_id)
            member: Optional[Dict[str, Any]] = None
            if email is not None:
                member = _member_by_email(sdk, org_id, email)
                user_id = member["id"]
            wanted = sj.owner_label(member) if member else f"user {user_id}"

            try:
                sdk.recurring_jobs.change_recurring_job_owner(org_id, job_id, user_id)
            except TallyfyError as exc:
                # A 2xx whose body is not a job still changed the owner; the read
                # below is the evidence either way.
                if not is_unreadable_answer(exc):
                    refusal = _owner_change_refusal(exc, job_id, wanted, sj.owner_label(previous))
                    if refusal is exc:
                        raise
                    raise refusal from exc

            # Round trip: the owner is reported from a fresh read, never from the
            # PUT's own answer (root CLAUDE.md, rule 12).
            try:
                saved = sdk.recurring_jobs.get_recurring_job(org_id, job_id)
            except TallyfyError as exc:
                if is_unreadable_answer(exc):
                    raise Fault(
                        f"Tallyfy answered the owner change, but scheduled job {job_id} did not read "
                        "back as a job, so the new owner is not confirmed. Read it with get_scheduled_job."
                    ) from exc
                raise Fault(
                    f"Tallyfy answered the owner change, but reading scheduled job {job_id} "
                    f"back failed, so the new owner is not confirmed: {_extract_api_message(exc)}"
                ) from exc

        owner = sj.job_owner(saved)
        if owner is None or not sj.same_user(owner.get("id"), user_id):
            raise Fault(
                f"Tallyfy answered the owner change, but scheduled job {job_id} reads back "
                f"owned by {sj.owner_label(owner)}, not {wanted}. Read it with get_scheduled_job."
            )
        if member is not None and not owner.get("full_name") and not owner.get("email"):
            # An api-v2 that sends no owner object still told us who this is.
            owner = dict(member)

        described = sj.describe_job(saved, tz_name=zone, job_keys=keys)
        described["owner"] = owner
        described["previous_owner"] = previous
        if previous is not None and sj.same_user(previous.get("id"), user_id):
            note = f"Scheduled job {job_id} already ran as {sj.owner_label(owner)}, so nothing changed."
        elif previous is not None:
            note = (
                f"Scheduled job {job_id} now runs as {sj.owner_label(owner)}. It ran as "
                f"{sj.owner_label(previous)} before. Tallyfy refuses to move it back if that "
                "person can no longer own the job."
            )
        else:
            note = f"Scheduled job {job_id} now runs as {sj.owner_label(owner)}."
        described["notes"] = [note]
        return ToolResult(content=described, structured_content=None)

    @mcp.tool(
        name="delete_scheduled_job",
        description="""Delete a scheduled job so it never runs again. REQUIRED: 'job_id'.

Confirm with the user before calling it: these tools cannot bring a deleted job back. Processes the job already launched are not touched. The tool reads the job back afterwards and reports it deleted only when Tallyfy no longer finds it.

To stop a job for a while instead, use pause_scheduled_job.""",
        tags={"processes", "scheduled-jobs", "write", "delete"},
        annotations=ToolAnnotations(
            title="Delete a scheduled job",
            readOnlyHint=False,
            destructiveHint=True,
            # A repeat call finds nothing to delete and answers not found, so it
            # changes nothing further, the same as delete_standalone_task.
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("delete_scheduled_job")
    @handle_tallyfy_errors("delete scheduled job")
    def delete_scheduled_job(job_id: ScheduledJobId) -> GenericDict:
        """
        Delete a scheduled job and read it back. DELETE answers 200 with the job,
        and a GET of it afterwards answers 404 (measured on staging 2026-10-14).

        Args:
            job_id: Scheduled job ID (a whole number).

        Returns:
            {"deleted": True, "job_id": job_id, "name": str or None}
        """
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            removed: Optional[RecurringJob]
            try:
                removed = sdk.recurring_jobs.delete_recurring_job(org_id, job_id)
            except TallyfyError as exc:
                # A 2xx whose body is not a job: the read-back below decides.
                if not is_unreadable_answer(exc):
                    raise
                removed = None
            # Gone only on a 404. A 2xx, even one whose body is not a job, means
            # something still answers for it.
            still_there = (
                f"Tallyfy answered the delete, but scheduled job {job_id} still reads back. "
                "Read it with get_scheduled_job before trying again."
            )
            try:
                sdk.recurring_jobs.get_recurring_job(org_id, job_id)
            except TallyfyError as exc:
                if is_unreadable_answer(exc):
                    raise Fault(still_there) from exc
                if getattr(exc, "status_code", None) != 404:
                    raise Fault(
                        f"Tallyfy answered the delete, but reading scheduled job {job_id} back "
                        f"failed, so whether it is gone is not known: {_extract_api_message(exc)}"
                    ) from exc
            else:
                raise Fault(still_there)
        return ToolResult(
            content={
                "deleted": True,
                "job_id": job_id,
                "name": removed.name if removed is not None else None,
            },
            structured_content=None
        )