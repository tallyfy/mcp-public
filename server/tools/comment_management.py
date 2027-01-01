"""
Comment Management Tools
Tools for reading and writing task comments/threads
"""

import logging
import re
from typing import List, Optional

from fastmcp.tools import ToolResult
from mcp.types import ToolAnnotations

from metrics import track_tool_execution
from utils.auth_context import TALLYFY_API_BASE_URL, get_authenticated_credentials
from utils.fastmcp_errors import Refusal, handle_tallyfy_errors, report_failed_part
from utils.fastmcp_types import (
    CommentId,
    GenericDict,
    GenericList,
    OptionalProcessId,
    OptionalString,
    TaskId,
    UserIdList,
)
from utils.query_engine import member_id
from utils.query_lists import find_members, one_member
from utils.sdk_client import TallyfySDK
from utils.sdk_serializer import compact_result, serialize_dataclass

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# @mention parsing (W-bug6 / issue #173)
# ---------------------------------------------------------------------------
#
# A MENTION NOTIFICATION IS FIRED ONLY BY ``@[...]`` MARKUP INSIDE THE STORED
# COMMENT BODY — and the id inside the brackets may be a USER id or a GROUP id.
#
# api-v2 parses mentions out of the stored content. ``atmentioned_users()``
# (app/Helpers/email.php) merges TWO sources, and this note used to name only
# the first:
#   - ``atmentioned_users_ids()``       ``preg_match_all('/@\[(\d+)]/', ...)``
#     digits only, so it matches user ids.
#   - ``atmentioned_group_user_ids()``  ``preg_match_all('/@\[([a-z0-9]+)]/', ...)``
#     the SAME bracket syntax, alphanumeric. It subtracts the digit-only ids it
#     just saw and treats the remainder as group ids, expanding each one to every
#     ``groups_members.user_id`` in the org.
# The union of both is what ``App\Messaging\Comment::postOn()`` dispatches
# ``users.at_mentioned`` for, so ``@[<group_id>]`` notifies every member of that
# group.
#
# No functional gap here: ``_MARKUP_MENTION_RE`` below is digit-only, so a
# 32-hex group mention already written by the caller passes through the rewrite
# untouched and reaches api-v2 intact. What this tool cannot do is RESOLVE a
# group by name into ``@[<group_id>]``; pass the group id yourself.
#
# There is NO request-side ``sent_to`` parameter. PostCommentRequest
# (app/Http/Requests/Tasks/PostCommentRequest.php) validates only
# content/state/label, and a repo-wide grep for ``sent_to`` finds it in just
# two @SWG doc annotations plus ThreadTransformer, where it is a RESPONSE
# field derived from ``$thread->participants``. A ``sent_to`` key in the
# request body is therefore read by nothing and notifies nobody.
#
# So the MCP layer resolves every mention shorthand to a user_id and then
# REWRITES THE BODY so each one is ``@[<user_id>]``. Rendering comes free:
# api-v2 turns ``@[id]`` back into ``<strong>Full Name</strong>`` on read.
#
# Recognised input formats (all normalised to ``@[<user_id>]``):
#   @[<numeric_id>]         e.g. @[20059]                    -> already canonical
#   @<numeric_id>           e.g. @20059                      -> by id
#   @<email>                e.g. @zurly@example.com          -> by email
#   @"Display Name"         e.g. @"Zurly Nike"               -> by full name
#   <span … data-id="…">    Froala mention HTML (id read, span left intact)
#
# The parser is lenient: malformed tokens (``@@invalid``) and tokens that
# resolve to nobody are silently left in the comment body unchanged, and so is
# a username (``@zurly``): GET users-list never sent one and the members query
# has no such column.
# Only an email or a quoted name costs an API call, and it asks for those
# members alone.

# HTML mention span (Froala tribute) — extract data-id attribute.
_HTML_MENTION_RE = re.compile(
    r'<span[^>]*\bdata-id\s*=\s*["\'](\d+)["\'][^>]*>',
    re.IGNORECASE,
)

# @"Display Name" — quoted multi-word identifier (run first so quoted spaces
# do not break subsequent token parsing).
_QUOTED_NAME_RE = re.compile(r'@"([^"\n]+)"')

# @<email>. Negative-lookbehind avoids matching the second @ in
# pre-tokens like ``user@example.com`` or already-extracted @[uid] markup.
_EMAIL_RE = re.compile(
    r'(?<![\w@])@([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})\b'
)

# @<numeric_id> — 4 to 10 digits (long enough to discourage matching small
# unrelated counts, short enough to stay within plausible user_id space).
_USER_ID_RE = re.compile(r'(?<![\w@])@(\d{4,10})\b')

# @[<user_id>] — the canonical markup api-v2 actually reads. None of the
# rewrite patterns above can match inside it (each requires the character
# after `@` to be a digit, letter or quote — never `[`), so already-canonical
# mentions survive the rewrite untouched.
_MARKUP_MENTION_RE = re.compile(r'@\[(\d+)]')

# A whole Froala mention element, opening tag through closing tag. Its inner
# text is a rendered display name like ``@Zurly Nike`` — running the plain-text
# rewrites over it would corrupt the label (``@[20059] Nike``) for no gain,
# since the id is already carried by data-id. Masked out during rewriting.
_MENTION_SPAN_ELEMENT_RE = re.compile(
    r'<span[^>]*\bdata-id\s*=\s*["\']\d+["\'][^>]*>.*?</span>',
    re.IGNORECASE | re.DOTALL,
)

# Placeholder for a masked span. Deliberately contains no '@' so none of the
# mention patterns can match it while it stands in for the real markup.
_MASK_TEMPLATE = "\x00mention-span-{}\x00"


def _mask_mention_spans(content: str) -> tuple:
    """Replace Froala mention elements with inert placeholders.

    Returns ``(masked_content, spans)``; pass both to :func:`_unmask_mention_spans`.
    """
    spans: List[str] = []

    def _stash(m):
        spans.append(m.group(0))
        return _MASK_TEMPLATE.format(len(spans) - 1)

    return _MENTION_SPAN_ELEMENT_RE.sub(_stash, content), spans


def _unmask_mention_spans(content: str, spans: List[str]) -> str:
    """Restore the elements removed by :func:`_mask_mention_spans`."""
    for i, original in enumerate(spans):
        content = content.replace(_MASK_TEMPLATE.format(i), original)
    return content


def mention_markup(user_id: int) -> str:
    """Render the one mention form the Tallyfy API notifies on."""
    return f"@[{user_id}]"


def _has_mention_token(content: str) -> bool:
    """Quick check: does the body contain any @-token worth resolving?"""
    if not content:
        return False
    if "@" not in content and "data-id" not in content.lower():
        return False
    return True


def _finish(content: str, spans: List[str], resolved: List[int]) -> str:
    """Restore masked spans, then guarantee every resolved id has @[id] markup."""
    return _ensure_mention_markup(_unmask_mention_spans(content, spans), resolved)


def _resolve_mentions(content: str, sdk, org_id: str) -> tuple:
    """Normalise every @mention in a comment body to ``@[<user_id>]`` markup.

    Returns ``(rewritten_content, resolved_ids)``. ``resolved_ids`` is a
    deduplicated list of integer user IDs in insertion order; every one of
    them is guaranteed to appear as ``@[<user_id>]`` in ``rewritten_content``,
    which is the only form api-v2 notifies on (app/Helpers/email.php:458-460).

    A failure to resolve any individual token is silent — the comment is
    posted with whatever IDs we did manage to resolve, and unresolved tokens
    remain in the body as plain text (matching native Tallyfy behaviour).

    A full name that several members have raises ToolError before anything is
    posted, because the mention would notify one of them by chance. When only one
    of them is not disabled, the name means that one (``one_member``). A member
    stored with a stray space between the names is not among them, see find_members.
    """
    if not _has_mention_token(content):
        return content, []

    resolved: List[int] = []

    def _add(uid: Optional[int]) -> None:
        if uid is not None and uid not in resolved:
            resolved.append(uid)

    # 1. HTML mention spans — `data-id` is a verbatim user_id, no lookup
    # needed. The span is then masked so the plain-text rewrites below cannot
    # corrupt its rendered display name; `_ensure_mention_markup` guarantees a
    # matching @[id] token exists so the notification still fires.
    for m in _HTML_MENTION_RE.finditer(content):
        try:
            _add(int(m.group(1)))
        except ValueError:
            continue

    content, _spans = _mask_mention_spans(content)

    # 2. Already-canonical @[<numeric_id>] markup — count it as resolved so
    # the trailing pass does not prepend a duplicate.
    for m in _MARKUP_MENTION_RE.finditer(content):
        try:
            _add(int(m.group(1)))
        except ValueError:
            continue

    # 3. @<numeric_id> — verbatim user_id, no lookup needed. Rewrite to markup.
    def _sub_user_id(m):
        try:
            uid = int(m.group(1))
        except ValueError:
            return m.group(0)
        _add(uid)
        return mention_markup(uid)

    content = _USER_ID_RE.sub(_sub_user_id, content)

    # The two remaining patterns name a member by email or by full name. Only
    # the members named are read, and only when there is such a token.
    emails = _EMAIL_RE.findall(content)
    names = _QUOTED_NAME_RE.findall(content)
    if not emails and not names:
        return _finish(content, _spans, resolved), resolved

    try:
        members = find_members(sdk, org_id, emails=emails, names=names)
    except Exception as exc:
        report_failed_part("look up the people a comment mentions", exc)
        logger.warning(
            "Failed to look up members for @mention resolution on org %s",
            org_id,
            exc_info=True,
        )
        return _finish(content, _spans, resolved), resolved

    by_email = {(member.email or "").lower(): member_id(member.id) for member in members}
    by_full_name: dict = {}
    for name in names:
        wanted = name.strip().lower()
        member = one_member(
            name,
            [m for m in members if m.name and m.name.lower() == wanted],
            "The comment was not saved. Ask the person which one they mean, then write "
            "@<email> or @[<id>] in place of the name.",
        )
        if member:
            by_full_name[wanted] = member_id(member.id)

    def _sub_from(index: dict, key_fn):
        """Build a re.sub callback that rewrites a resolvable token to markup."""

        def _repl(m):
            uid = index.get(key_fn(m.group(1)))
            if uid is None:
                # Unresolvable — leave the token exactly as the author wrote it.
                return m.group(0)
            _add(uid)
            return mention_markup(uid)

        return _repl

    # 4. @<email>
    content = _EMAIL_RE.sub(_sub_from(by_email, lambda t: t.lower()), content)

    # 5. @"Display Name"
    content = _QUOTED_NAME_RE.sub(
        _sub_from(by_full_name, lambda t: t.strip().lower()), content
    )

    return _finish(content, _spans, resolved), resolved


def _ensure_mention_markup(content: str, user_ids: List[int]) -> str:
    """Guarantee every resolved user_id appears as ``@[uid]`` in the body.

    Covers the ids that could not be rewritten in place — Froala
    ``<span data-id="…">`` markup, and ids supplied out-of-band by the
    caller. Without a literal ``@[uid]`` token api-v2 never sees the mention
    and no notification is sent.
    """
    if not user_ids:
        return content
    already = {int(m.group(1)) for m in _MARKUP_MENTION_RE.finditer(content)}
    missing = [uid for uid in user_ids if uid not in already]
    if not missing:
        return content
    prefix = " ".join(mention_markup(uid) for uid in missing)
    return f"{prefix} {content}".strip()


def _fetch_task_comments(sdk, org_id: str, task_id: str, run_id: Optional[str] = None):
    """Read a task's comments, whether or not the task belongs to a process.

    A process task is read on the run-scoped route, which needs its run_id; when the
    caller did not supply one it is looked up from the task. A standalone (one-off)
    task has no run at all, so it is read on the org-scoped route instead (#1316).
    Before that, a missing run_id raised "Could not resolve run_id", which is every
    standalone task, and fell back to ``checklist_id``, which is a TEMPLATE id and
    therefore built a runs/ URL that could only 404.

    Shared by ``get_task_comments`` and ``add_task_comment``'s resolve path, so the
    two cannot come to disagree about which task kinds have readable comments.
    """
    if run_id:
        return sdk.threads.get_task_comments(org_id, run_id, task_id)

    task = sdk.get_standalone_task(org_id, task_id)
    task_run_id = getattr(task, "run_id", None)
    if task_run_id:
        return sdk.threads.get_task_comments(org_id, task_run_id, task_id)
    return sdk.threads.get_standalone_task_comments(org_id, task_id)


def register_comment_management_tools(mcp):
    """Register all comment/thread management tools with the MCP server"""

    @mcp.tool(
        name="get_task_comments",
        description="""Get all comments (threads) on a task.

REQUIRED: 'task_id'.
Optional: 'run_id' (32-char hex process ID), provide it if you have it to avoid an extra lookup.

'run_id' identifies the PROCESS the task belongs to, so it is a DIFFERENT id from 'task_id'.
If you only have the task id, omit 'run_id' entirely rather than repeating the task id there.

If run_id is omitted, it is resolved automatically from the task.
Standalone (one-off) tasks have no run_id: omit it and their comments are read directly.""",
        tags=["tasks", "comments", "threads", "read-only", "collaboration"],
        annotations=ToolAnnotations(
            title="Get task comments",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("get_task_comments")
    @handle_tallyfy_errors("get task comments")
    def get_task_comments(task_id: TaskId, run_id: OptionalProcessId = None) -> GenericList:
        """
        Get all comments on a specific task.

        Args:
            task_id: Task ID to retrieve comments for (REQUIRED - 32-character hex string)
            run_id: Process (run) ID the task belongs to. Optional. If omitted, resolved
                automatically via a task lookup (costs one extra API call); a standalone
                task has no run, so its comments are read on the org-scoped route
                instead (#1316). Passing the task id here is treated as if run_id had
                been omitted (see #696).

        Returns:
            List of comment objects with content, author, and timestamps
        """
        api_key, org_id = get_authenticated_credentials()

        # #696: a caller that supplies the SAME value for both is telling us it has one id,
        # not two. This is the ONLY comment tool that forwards run_id into a URL path
        # (organizations/{org}/runs/{run_id}/tasks/{task_id}), so a task id in the run slot
        # produces a legitimate 404 that reaches the user as "Resource not found". Treating
        # the duplicate as absent hands the call to the resolver below, which looks the real
        # run_id up and lets the call SUCCEED. Recovering beats raising: the user gets their
        # comments instead of an error they cannot act on.
        if run_id is not None and run_id == task_id:
            logger.info(
                "get_task_comments: run_id matched task_id (%s), ignoring the duplicate "
                "and resolving run_id from the task instead",
                task_id,
            )
            run_id = None

        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            comments = _fetch_task_comments(sdk, org_id, task_id, run_id)
            return ToolResult(
                content=compact_result([serialize_dataclass(c) for c in comments]) if comments else [],
                structured_content=None
            )

    @mcp.tool(
        name="add_task_comment",
        description="""Add a comment to a task.

REQUIRED: 'task_id' and 'content' (comment text).

Optional:
- 'run_id': process/run ID, pass it if you have it; you'll need it to call 'get_task_comments' later
- 'label': "comment" (default) | "problem" | "resolve" | "improvement" | "advice" | "escalation"
- 'state': "hide-for-guests" (Tallyfy's default) | "open" | "collapsed".
  This server adds no default; omit it and guests will NOT see the comment.
- 'sent_to': numeric user IDs to @mention. Look up IDs via get_organization_users first.

@MENTIONS: notification fires ONLY on @[<id>] markup in the stored body; the id is of
a user or a group (a group notifies every member). 'sent_to' is rendered into the body as
that. In 'content', @[20059], @20059, @alice@acme.com and @"Alice Smith" all normalise to
@[20059]. A full name several members share means the only one not disabled, else nothing
is saved. An unknown one stays text and a bare username notifies nobody, so prefer an ID.
A mention only NOTIFIES and usually grants no access, so never report that it did;
a +email@domain mention DOES add an assignee.

LABEL='resolve' SEMANTICS:
- If the task HAS an unresolved label='problem' thread, this clears that flag via the resolve endpoint, matching the native app. Pass 'run_id' to avoid an extra lookup.
- If it has NO open problem flag, label='resolve' is cosmetic only. The comment is stored with the label but nothing is cleared.
- To clear a specific known problem thread without a separate comment, call resolve_task_issues(task_id, thread_id) directly: unambiguous, and returns the outcome.

CORRECT usage:
  add_task_comment(task_id="abc123...", content="Everything is on track")
  add_task_comment(task_id="abc123...", run_id="def456...", content="Blocked on approval", label="problem")
  add_task_comment(task_id="abc123...", run_id="def456...", content="Issue resolved", label="resolve")
  add_task_comment(task_id="abc123...", content="Please review", sent_to=[20059])""",
        tags=["tasks", "comments", "threads", "write", "collaboration"],
        annotations=ToolAnnotations(
            title="Add task comment",
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=False,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("add_task_comment")
    @handle_tallyfy_errors("add task comment")
    def add_task_comment(
        task_id: TaskId,
        content: str,
        run_id: OptionalString = None,
        label: Optional[str] = None,
        state: Optional[str] = None,
        sent_to: UserIdList = None,
    ) -> GenericDict:
        """
        Add a comment to a task.

        Args:
            task_id: Task ID to comment on (REQUIRED - 32-character hex string)
            content: Comment text (REQUIRED)
            run_id: Process/run ID, not used by this endpoint but accepted so callers retain
                it in context for a subsequent get_task_comments call (optional)
            label: Comment type: "comment" | "problem" | "resolve" | "improvement" | "advice" | "escalation" (default: "comment").
                "escalation" flags a late task to the people the comment mentions. Unlike
                "problem", it never blocks completion and never changes the process status.
                An automation's escalation action posts one.
            state: Visibility: "hide-for-guests" (default) | "open" | "collapsed".
                This server substitutes no default of its own: when the caller omits
                'state' it is forwarded as None and the value is chosen by api-v2,
                which falls back to Thread::HIDE ("hide-for-guests") in
                TasksMessagingService::postComment. Pass "open" explicitly when the
                comment must be visible to guests.
            sent_to: List of numeric user IDs to @mention (optional). Rendered into
                the body as @[<user_id>] markup — the API has no request-side
                sent_to parameter, body markup is what notifies.

        Returns:
            Created comment object
        """
        if not content or not content.strip():
            raise Refusal("content cannot be empty")

        effective_content = content.strip()

        # run_id is intentionally not forwarded — the write endpoint only needs task_id.
        # It is accepted here so callers (e.g. Claude) keep it in context for get_task_comments.
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            # W-bug6 / issue #173: resolve every @mention shorthand in the body
            # and rewrite it to @[uid]. Note what deliberately does NOT happen
            # here: `sent_to` is not forwarded to the API. PostCommentRequest
            # validates only content/state/label, and api-v2 never reads a
            # request-side `sent_to` — sending it notified nobody, which is why
            # mentions silently failed.
            effective_content, _mention_ids = _resolve_mentions(
                effective_content, sdk, org_id
            )
            # Seed markup for out-of-band `sent_to` ids AFTER resolving, not before.
            # _resolve_mentions already guarantees @[uid] for everything it found in
            # the body (including Froala spans, via its own tail call at :150). Doing
            # this first instead meant a user named BOTH ways — sent_to=[101] plus
            # "@john@example.com" in the body — got @[101] twice. This call is
            # idempotent against tokens already present, so ordering is the whole fix.
            effective_content = _ensure_mention_markup(
                effective_content, list(sent_to or [])
            )
            # When resolving, find open problem threads and resolve them using the
            # user's content directly. This avoids double-posting: the resolve
            # endpoint itself stores the comment, so we skip add_task_comment.
            # The first problem thread gets the user's text; any additional threads
            # get the default "Resolved" text.
            resolved_count = 0
            failed: List[Exception] = []
            if label == "resolve":
                try:
                    # #1316: a standalone task has no run, and this used to skip the
                    # lookup for it entirely, so its open problem flags were never
                    # cleared and the resolve comment was cosmetic.
                    comments = _fetch_task_comments(sdk, org_id, task_id, run_id)
                    problem_threads = [
                        c for c in (comments or [])
                        if (
                            getattr(c, "label", None) == "problem"
                            and not getattr(c, "resolve_id", None)
                        )
                    ]
                    for i, c in enumerate(problem_threads):
                        resolve_content = effective_content if i == 0 else "Resolved"
                        try:
                            sdk.threads.resolve_task_issues(
                                org_id, task_id, c.id,
                                content=resolve_content,
                                state=state,
                            )
                            resolved_count += 1
                        except Exception as exc:
                            failed.append(exc)
                            logger.warning(
                                "Failed to auto-resolve problem thread %s on task %s",
                                c.id,
                                task_id,
                            )
                    if resolved_count:
                        logger.info(
                            "Auto-resolved %d problem thread(s) on task %s",
                            resolved_count,
                            task_id,
                        )
                except Exception as exc:
                    failed.append(exc)
                    logger.warning(
                        "Failed to auto-resolve problems on task %s after resolve comment",
                        task_id,
                        exc_info=True,
                    )
            report_failed_part("resolve every problem of a task", *failed)

            # Fall back to add_task_comment when label != "resolve", or when no
            # problem threads were found to resolve (resolve label is then
            # cosmetic — see #172).
            if label == "resolve" and resolved_count == 0:
                # Path B at the API level: posting a comment with
                # label='resolve' on a task with no open problem flag does
                # NOT clear anything (it is just stored as a styled comment).
                # Surface this clearly in logs so the operator/developer
                # can see why nothing was unblocked. Call
                # resolve_task_issues(task_id, thread_id) for an explicit
                # clear when the resolve action is required.
                logger.warning(
                    "add_task_comment(label='resolve') on task %s found no "
                    "open problem threads; the comment will be stored as "
                    "cosmetic only — the task's problem flag is not cleared "
                    "because there is nothing to clear. Call "
                    "resolve_task_issues(task_id, thread_id) directly if you "
                    "need to clear a specific known problem thread.",
                    task_id,
                )

            if label != "resolve" or resolved_count == 0:
                result = sdk.threads.add_task_comment(
                    org_id, task_id, effective_content,
                    state=state, label=label,
                )
                serialized = serialize_dataclass(result) if result else {}
            else:
                serialized = {"resolved_problems": resolved_count}

            return ToolResult(
                content=serialized,
                structured_content=None
            )

    @mcp.tool(
        name="update_task_comment",
        description="Update an existing comment on a task. REQUIRED: 'task_id', 'comment_id', and 'content' (new text). Optional: 'run_id' (pass if available), 'label', 'state', 'sent_to' (list of numeric user IDs to @mention, rendered into the body as @[<user_id>] markup; you can also write @[20059] / @20059 / @alice@acme.com / @\"Alice Smith\" directly in 'content' and it is normalised for you, but a full name several members share means the only one not disabled, else nothing is saved, and a bare username notifies nobody). An edit usually does not notify the members it @mentions. A +email@domain mention still adds an assignee. To notify someone, use add_task_comment.",
        tags=["tasks", "comments", "threads", "write", "collaboration"],
        annotations=ToolAnnotations(
            title="Update task comment",
            readOnlyHint=False,
            # Destructive because 'content' is required and REPLACES the comment
            # body outright. This tool surfaces no revision history and offers no
            # undo, so the text the author wrote is gone. See #1013, the per-tool
            # pass #653 left unfinished.
            destructiveHint=True,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("update_task_comment")
    @handle_tallyfy_errors("update task comment")
    def update_task_comment(
        task_id: TaskId,
        comment_id: CommentId,
        content: str,
        run_id: OptionalString = None,
        label: Optional[str] = None,
        state: Optional[str] = None,
        sent_to: UserIdList = None,
    ) -> GenericDict:
        """
        Update an existing comment on a task.

        Args:
            task_id: Task ID (REQUIRED - 32-character hex string)
            comment_id: Comment ID to update (REQUIRED)
            content: New comment text (REQUIRED)
            run_id: Process/run ID, not used by this endpoint. Accepted for context continuity (optional)
            label: Comment type: "comment" | "problem" | "resolve" | "improvement" | "advice" | "escalation" (optional).
                "escalation" never blocks completion and never changes the process status.
            state: Visibility: "open" | "hide-for-guests" | "collapsed" (optional)
            sent_to: List of numeric user IDs to @mention (optional). Rendered into
                the body as @[<user_id>] markup, because the API has no request-side
                sent_to parameter. The API notifies a mentioned member of a new comment,
                and of an edit only when it changes the label to "improvement".

        Returns:
            Updated comment object
        """
        if not content or not content.strip():
            raise Refusal("content cannot be empty")

        effective_content = content.strip()

        # run_id intentionally not forwarded — write endpoint only needs task_id.
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            # Same contract and same ordering as add_task_comment: resolve the body
            # first, then seed out-of-band sent_to ids, so a user named both ways
            # does not get duplicate @[uid] markup.
            effective_content, _mention_ids = _resolve_mentions(
                effective_content, sdk, org_id
            )
            effective_content = _ensure_mention_markup(
                effective_content, list(sent_to or [])
            )
            result = sdk.threads.update_task_comment(
                org_id, task_id, comment_id, effective_content,
                state=state,
                label=label,
            )
            return ToolResult(
                content=serialize_dataclass(result) if result else {},
                structured_content=None
            )

    @mcp.tool(
        name="delete_task_comment",
        description="Delete a comment from a task. REQUIRED: 'task_id' and 'comment_id'. Optional: 'run_id' (pass if available). This action cannot be undone.",
        tags=["tasks", "comments", "threads", "write", "collaboration"],
        annotations=ToolAnnotations(
            title="Delete task comment",
            readOnlyHint=False,
            destructiveHint=True,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("delete_task_comment")
    @handle_tallyfy_errors("delete task comment")
    def delete_task_comment(task_id: TaskId, comment_id: CommentId, run_id: OptionalString = None) -> GenericDict:
        """
        Delete a comment from a task.

        Args:
            task_id: Task ID (REQUIRED - 32-character hex string)
            comment_id: Comment ID to delete (REQUIRED)
            run_id: Process/run ID, not used by this endpoint. Accepted for context continuity (optional)

        Returns:
            Result of the deletion operation
        """
        # run_id intentionally not forwarded — write endpoint only needs task_id.
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            result = sdk.threads.delete_task_comment(org_id, task_id, comment_id)
            return ToolResult(
                content=serialize_dataclass(result) if result else {},
                structured_content=None
            )

    @mcp.tool(
        name="report_task_issue",
        description="Report an issue on a task. REQUIRED: 'task_id' and 'content' (issue description). Optional: 'run_id' (pass if available). Creates a comment with 'problem' label.",
        tags=["tasks", "comments", "issues", "write", "collaboration"],
        annotations=ToolAnnotations(
            title="Report task issue",
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=False,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("report_task_issue")
    @handle_tallyfy_errors("report task issue")
    def report_task_issue(task_id: TaskId, content: str, run_id: OptionalString = None) -> GenericDict:
        """
        Report an issue on a task.

        Args:
            task_id: Task ID (REQUIRED - 32-character hex string)
            content: Issue description (REQUIRED)
            run_id: Process/run ID, not used by this endpoint. Accepted for context continuity (optional)

        Returns:
            Created issue comment object
        """
        if not content or not content.strip():
            raise Refusal("content cannot be empty")

        # run_id intentionally not forwarded — write endpoint only needs task_id.
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            result = sdk.threads.report_task_issue(org_id, task_id, content.strip())
            return ToolResult(
                content=serialize_dataclass(result) if result else {},
                structured_content=None
            )

    @mcp.tool(
        name="resolve_task_issues",
        description="Resolve a specific issue on a task. REQUIRED: 'task_id' and 'thread_id' (the issue comment ID returned by report_task_issue). Optional: 'run_id' (pass if available).",
        tags=["tasks", "comments", "issues", "write", "collaboration"],
        annotations=ToolAnnotations(
            title="Resolve task issues",
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        ),
        output_schema=None
    )
    @track_tool_execution("resolve_task_issues")
    @handle_tallyfy_errors("resolve task issues")
    def resolve_task_issues(task_id: TaskId, thread_id: CommentId, run_id: OptionalString = None) -> GenericDict:
        """
        Resolve an open issue on a task.

        Args:
            task_id: Task ID (REQUIRED - 32-character hex string)
            thread_id: Issue comment ID to resolve (REQUIRED - returned by report_task_issue)
            run_id: Process/run ID, not used by this endpoint. Accepted for context continuity (optional)

        Returns:
            Result of the resolution operation
        """
        # run_id intentionally not forwarded — write endpoint only needs task_id.
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            result = sdk.threads.resolve_task_issues(org_id, task_id, thread_id)
            return ToolResult(
                content=serialize_dataclass(result) if result else {},
                structured_content=None
            )
