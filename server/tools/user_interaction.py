"""
User Interaction Tools
Tools for asking structured questions, ranking choices, and binary
confirmations during conversations. Each tool returns a description of the
form it wants shown; it does not show anything itself:

  ask_user_question   -> fields, submit_label        -> tf-question-interaction
  ask_user_to_rank    -> interaction_type "ranking"  -> tf-ranking-interaction
  ask_user_to_confirm -> interaction_type "confirm"  -> tf-confirm-interaction

Only our own chat host draws these forms. It recognises the tool NAME
(host/client/interaction_payload.py, INTERACTION_TOOLS), pauses the turn, and
forwards the person's answer as their next message. Every other MCP client
receives the description as an ordinary tool result and shows no form, so each
result carries ``status`` and ``note`` saying that nobody has answered yet
(#1241). Before that, an external client read the result as a successful
answer that no person had given.

The ``__structured_question__`` / ``__structured_interaction__`` keys these
results used to carry were removed in #1241: nothing in the host or the client
read them.

  send_to_support     -> status preview, then sent    (tallyfy/mcp#1886)

``send_to_support`` is the one tool here that acts: it passes the user's
question to Tallyfy support, in two calls, so nothing is sent before the user
has seen the exact text and said yes. Everything but the tool itself is
in ``utils/support_handoff.py``. Each send it tries is one ``mcp_support_send``
event in the logging stack (``durable_event_log``).
"""

import logging
import time
from typing import Any, Dict, List

from fastmcp.server.dependencies import get_http_headers
from fastmcp.tools import ToolResult
from mcp.types import ToolAnnotations

from durable_event_log import (
    EVENT_SUPPORT_SEND,
    TRANSPORT_DIRECT,
    TRANSPORT_OAUTH,
    emit_from_any_thread,
)
from metrics import track_tool_execution
from utils import support_handoff
from utils.auth_context import (
    TALLYFY_API_BASE_URL,
    get_authenticated_credentials,
    get_mcp_scopes,
)
from utils.confirmations import CONFIRM_SECONDS
from utils.fastmcp_errors import handle_tallyfy_errors
from utils.sdk_client import TallyfySDK

logger = logging.getLogger(__name__)

#: Sent with every result of the three tools. An MCP client that does not draw
#: forms would otherwise read the result as the person's answer (#1241).
AWAITING_REPLY_STATUS = "awaiting_user_reply"
AWAITING_REPLY_NOTE = (
    "Not answered yet. This result describes the question; it is not the "
    "user's reply. The user's answer arrives as their next message. Do not act "
    "on the question until it does, and make sure your reply tells the user "
    "what you are asking."
)


def _support_result(status: str, **fields: Any) -> ToolResult:
    """One answer of send_to_support: its status and the fields that are set."""
    content = {"status": status, **{key: value for key, value in fields.items() if value is not None}}
    return ToolResult(content=content, structured_content=None)


def register_user_interaction_tools(mcp):
    """Register user interaction tools with the MCP server."""

    @mcp.tool(
        name="ask_user_question",
        description=(
            "Ask the user a structured question with form fields. "
            "Use when you need clarification, confirmation, or user input "
            "before proceeding. Returns a structured question that the UI "
            "renders as a form. The conversation pauses until the user responds.\n\n"
            "RESPONSE FORMAT: When the user submits the form, the host forwards "
            "their answers back to the agent as a synthetic user turn shaped like "
            "{submitted: bool, fields: {<field_label>: <user_answer>}} where each "
            "field_answer is typed per the field's `type`: string for text/textarea/"
            "select/radio, bool for checkbox/toggle, ISO-8601 string for date/datetime/"
            "timepicker, {start, end} object for daterange, or a file_id reference "
            "for file. If the user dismisses the form, `submitted` is false and `fields` "
            "is empty. The synthetic turn arrives in the conversation log as "
            "`[Answers to prior question (question_id=...)] key=value, key2=value2`."
        ),
        tags=["interaction", "question", "form", "user-input"],
        annotations=ToolAnnotations(
            title="Ask user a structured question",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
        output_schema=None
    )
    @track_tool_execution("ask_user_question")
    def ask_user_question(
        question: str,
        fields: List[Dict[str, Any]],
        submit_label: str = "Submit",
        header: str = "",
    ) -> Dict[str, Any]:
        """
        Present a structured question to the user with form fields.
        The conversation pauses until the user submits their response.

        Use this when:
        - Multiple valid interpretations exist and you need clarification
        - Creating/launching processes and need user to fill form fields
        - Parameters are ambiguous (e.g., multiple templates match a name)
        - You need user confirmation before a destructive action

        Args:
            question: The question text to display to the user
            fields: Array of form field configurations. Each field has:
                - type: "text"|"textarea"|"select"|"checkbox"|"toggle"|"radio"|
                        "datepicker"|"daterange"|"timepicker"|"datetime"|"file"
                - key: Unique field identifier (used as key in response data)
                - label: Display label for the field
                - required: Whether the field is required (default: false)
                - options: For select/radio, a list of {label, value, description?}
                - placeholder: Placeholder text for text inputs
                - validators: {required?, minLength?, maxLength?, pattern?}
                - visible: Whether to show the field (default: true)
                - gridColumn: Layout column span 1-12 (default: 12)
                - defaultValue: Default value for the field
            submit_label: Label for the submit button (default: "Submit")
            header: Short header/category label, max 12 chars (e.g., "Confirm", "Select")

        Returns:
            The question and its fields, plus ``status`` and ``note`` saying
            nobody has answered yet. Our chat host renders it as a form and
            pauses the conversation; other clients show no form.
        """
        # Validate fields have required properties
        validated_fields = []
        if fields:
            for i, field in enumerate(fields):
                if not isinstance(field, dict):
                    continue
                if "key" not in field or "type" not in field:
                    continue
                # Ensure label exists
                if "label" not in field:
                    field["label"] = str(field.get("key", "")).replace("_", " ").title()
                validated_fields.append(field)

        return ToolResult(
            content={
                "question": question,
                "header": header[:12] if header else "",
                "fields": validated_fields,
                "submit_label": submit_label or "Submit",
                "status": AWAITING_REPLY_STATUS,
                "note": AWAITING_REPLY_NOTE,
            },
            structured_content=None
        )

    @mcp.tool(
        name="ask_user_to_rank",
        description=(
            "Ask the user to drag-rank a list of options into a preferred "
            "order. Use when the agent has a candidate list (templates, "
            "tasks, options) whose ordering depends on the user's intent "
            "and a free-text answer would be lossy.\n\n"
            "RESPONSE FORMAT: When the user submits, the host forwards their "
            "ranked order back as a synthetic turn shaped like "
            "[Ranking answer (interaction_id=...) interaction_type=ranking] "
            "order=[id1, id2, id3]. The order reflects the user's drag "
            "arrangement; the items themselves are unchanged. If the user "
            "dismisses the form, a cancel_interaction frame fires and the "
            "agent receives [User cancelled prior interaction (interaction_id=...)]."
        ),
        tags=["interaction", "ranking", "user-input"],
        annotations=ToolAnnotations(
            title="Ask user to rank options",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
        output_schema=None,
    )
    @track_tool_execution("ask_user_to_rank")
    def ask_user_to_rank(
        question: str,
        items: List[Dict[str, Any]],
        submit_label: str = "Submit",
        header: str = "",
        cancelable: bool = True,
    ) -> Dict[str, Any]:
        """Present a drag-rank interaction to the user.

        The conversation pauses until the user submits the reordered list
        OR dismisses the form. Renders client-side as
        ``tf-ranking-interaction`` via the W22 generic interaction block.

        Args:
            question: The question text to display above the list
            items: Array of items to rank. Each item is ``{id, label,
                description?}``. ``id`` is what comes back in the
                submission's ``order`` array; ``label`` is what the user
                sees on the drag handle.
            submit_label: Label for the submit button (default "Submit")
            header: Short category label, max 12 chars (e.g. "Rank")
            cancelable: When False, hides the cancel button and forces
                the user to submit. Default True.

        Returns:
            Interaction object with ``interaction_type='ranking'``, plus
            ``status`` and ``note`` saying nobody has answered yet. Our chat
            host renders it as a drag-orderable list and the conversation
            pauses until the user submits or cancels.
        """
        # Validate items have required properties — drop bad entries silently
        validated_items: List[Dict[str, Any]] = []
        if items:
            for item in items:
                if not isinstance(item, dict):
                    continue
                if "id" not in item:
                    continue
                if "label" not in item:
                    item["label"] = str(item["id"])
                validated_items.append(item)

        return ToolResult(
            content={
                "interaction_type": "ranking",
                "question": question,
                "header": header[:12] if header else "",
                "schema": {"items": validated_items},
                "submit_label": submit_label or "Submit",
                "cancelable": bool(cancelable),
                "status": AWAITING_REPLY_STATUS,
                "note": AWAITING_REPLY_NOTE,
            },
            structured_content=None,
        )

    @mcp.tool(
        name="ask_user_to_confirm",
        description=(
            "Ask the user to confirm or decline a single binary choice. "
            "Use before any destructive or irreversible action (deleting a "
            "template, archiving a process, sending an invitation), or "
            "when an action's effect is non-obvious and the user should "
            "explicitly opt in.\n\n"
            "RESPONSE FORMAT: When the user submits, the host forwards their "
            "decision as a synthetic turn shaped like "
            "[Confirmation answer (interaction_id=...) interaction_type=confirm] "
            "confirmed=true|false. If the user dismisses the form, a "
            "cancel_interaction frame fires and the agent receives "
            "[User cancelled prior interaction (interaction_id=...)]."
        ),
        tags=["interaction", "confirmation", "user-input"],
        annotations=ToolAnnotations(
            title="Ask user to confirm an action",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
        output_schema=None,
    )
    @track_tool_execution("ask_user_to_confirm")
    def ask_user_to_confirm(
        question: str,
        confirm_label: str = "Confirm",
        cancel_label: str = "Cancel",
        header: str = "",
        cancelable: bool = True,
    ) -> Dict[str, Any]:
        """Present a binary confirm/decline interaction.

        The conversation pauses until the user submits a decision or
        dismisses the form. Renders client-side as
        ``tf-confirm-interaction`` via the W22 generic interaction block.

        Args:
            question: The question text (e.g. "Delete template 'Onboarding'?")
            confirm_label: Affirmative button label (default "Confirm")
            cancel_label: Negative button label (default "Cancel"). When
                ``cancelable`` is False, the cancel button is hidden
                regardless of this value.
            header: Short category label, max 12 chars (e.g. "Confirm")
            cancelable: When False, the user must confirm. There is no decline
                path. Default True. Use sparingly: forcing confirmation
                without a decline option is a UX anti-pattern except when
                the agent's earlier turn explicitly framed the prompt as
                "click to acknowledge".

        Returns:
            Interaction object with ``interaction_type='confirm'``, plus
            ``status`` and ``note`` saying nobody has answered yet. Our chat
            host renders it as a confirm/cancel button pair.
        """
        return ToolResult(
            content={
                "interaction_type": "confirm",
                "question": question,
                "header": header[:12] if header else "",
                "schema": {
                    "confirm_label": confirm_label or "Confirm",
                    "cancel_label": cancel_label or "Cancel",
                },
                "cancelable": bool(cancelable),
                "status": AWAITING_REPLY_STATUS,
                "note": AWAITING_REPLY_NOTE,
            },
            structured_content=None,
        )

    @mcp.tool(
        name="send_to_support",
        description=(
            "Pass the user's question to a person at Tallyfy support, who replies to them by email. "
            "Offer it only when the user asks for a person or for support, when the request needs "
            "something you cannot do (billing, plan, account or data recovery), or after two failed "
            "tries. Never for a question you can answer from the docs or the tools.\n\n"
            "TWO CALLS. First call it with `summary` only: plain text for a support person saying "
            "what the user wanted, what was tried, what is still wrong, any error text, and links to "
            "the Tallyfy objects involved. Never a password, key or card number. It sends nothing and "
            "returns the exact text and a `confirmation_id`. Show the user that text and ask for a yes "
            "(in our chat with ask_user_to_confirm). Only after their yes, call it again with the same "
            "`summary` and that `confirmation_id`; that call sends. The server adds the user's email, "
            "organization and user id itself."
        ),
        tags=["interaction", "support", "escalation"],
        annotations=ToolAnnotations(
            title="Send a question to Tallyfy support",
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=False,
            openWorldHint=True,
        ),
        output_schema=None,
    )
    @track_tool_execution("send_to_support")
    @handle_tallyfy_errors("send a question to Tallyfy support")
    def send_to_support(summary: str, confirmation_id: str = "") -> Dict[str, Any]:
        """Preview, then send, a plain text summary to Tallyfy support (tallyfy/mcp#1886).

        Args:
            summary: Plain text for a support person, at most 4000 characters.
            confirmation_id: Empty on the first call. On the second call, the id the
                preview returned, after the user said yes to that exact text.

        Returns:
            ``status`` ``preview`` with ``text`` and ``confirmation_id``; ``sent``;
            ``refused`` with ``message``; or ``not_sent`` with ``message`` naming
            support@tallyfy.com and holding the text.
        """
        problem = support_handoff.summary_problem(summary)
        if problem:
            return _support_result("refused", message=problem)
        if not support_handoff.sender_ready():
            # While this server cannot send, say so at once, so the person is
            # never asked for a yes to a send that cannot happen.
            return _support_result("not_sent", message=support_handoff.not_sent_message(summary, maybe=False))
        api_key, org_id = get_authenticated_credentials()
        with TallyfySDK(api_key=api_key, base_url=TALLYFY_API_BASE_URL) as sdk:
            me = sdk.users.get_current_user_info(org_id)
        email = str(getattr(me, "email", "") or "").strip()
        user_id = str(getattr(me, "id", "") or "").strip()
        if not email or not user_id:
            return _support_result("refused", message=support_handoff.not_sent_message(summary, maybe=False))
        person = f"{org_id}:{user_id}"
        now = time.time()
        desk = support_handoff.DESK
        if not confirmation_id:
            limit = desk.limit_problem(person, summary, now)
            if limit:
                return _support_result("refused", message=limit)
            return _support_result(
                "preview", text=summary.strip(), reply_to=email,
                confirmation_id=desk.preview(person, summary, now),
                expires_in_seconds=CONFIRM_SECONDS,
                note=("Nothing was sent. Show the user this text and who support will reply to, and ask "
                      "for a yes. Send only after the yes, with the same summary and this confirmation_id."),
            )
        mismatch = desk.take(person, summary, confirmation_id, now)
        if mismatch:
            return _support_result("refused", message=mismatch)
        name = " ".join(str(getattr(me, part, "") or "").strip() for part in ("first_name", "last_name")).strip()
        surface = support_handoff.surface_of(get_mcp_scopes())
        headers = get_http_headers()
        client = support_handoff.clean_client(headers.get("x-client-type"))
        thread_id = support_handoff.clean_thread_id(headers.get(support_handoff.THREAD_HEADER))
        payload = support_handoff.ticket_payload(
            summary, email=email, name=name, org_id=org_id, user_id=user_id, surface=surface, client=client,
            thread_id=thread_id)
        limit = desk.reserve(person, summary, now)
        if limit:
            return _support_result("refused", message=limit)
        # Until the post answers, the ticket may have been filed: an error here
        # keeps the reserved send, so a retry cannot file a second ticket.
        went = True
        try:
            result = support_handoff.send_ticket(payload)
            went = result.sent or result.maybe_sent
        finally:
            desk.finish(person, summary, now, sent=went)
        emit_from_any_thread(
            EVENT_SUPPORT_SEND, org_id=org_id, user_id=user_id, tool_name="send_to_support",
            client_type=client or None,
            transport=TRANSPORT_OAUTH if surface == support_handoff.SURFACE_EXTERNAL else TRANSPORT_DIRECT,
            outcome="sent" if result.sent else ("maybe_sent" if result.maybe_sent else "not_sent"),
            error_message=result.why or None,
        )
        if result.sent:
            return _support_result("sent", ticket=result.ticket, reply_to=email,
                                   message=f"Sent. A person at Tallyfy support will reply to {email}.")
        logger.warning("send_to_support did not send | org=%s | user=%s | why=%s", org_id, user_id, result.why)
        return _support_result("not_sent", message=support_handoff.not_sent_message(summary, result.maybe_sent))
