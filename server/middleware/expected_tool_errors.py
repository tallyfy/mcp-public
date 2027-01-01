"""Report a tool that broke, and tell the client which errors this server expected or reported (#729, #2052).

FastMCP sends a raised ToolError as its text and nothing else, so a client cannot
tell "that task does not exist" from "Tallyfy answered 500". This server can, and
logs the first at WARNING and the second at ERROR. The chat host could not, so it
logged both at ERROR, and a wrong id from the model became a Sentry event there
(MCP-HOST-2).

This FastMCP TOOL middleware sends a ``Refusal`` as the same error result with one
``_meta`` key more. The text and ``isError`` are what FastMCP would have sent, so no
other client sees a change. An unknown tool passes through untouched. The one ``Fault`` that goes with the key is a tool's own words for a
staging API that was away: nobody has to mend that, whichever tool met it (#2001).

Any other ``Fault`` makes one report, and this server makes it: most clients have no
chat host that could. ``handle_tallyfy_errors`` has written the line for a failure
it met, and ``_report`` writes it for the rest. A key of its own then tells the chat
host to make no second one. What any client can cause is not reported here, such as a
refused login or the name of a tool that is gone. It goes without the key, and the chat
host reports it, because there it is our own mistake (#2052).

A ``Fault`` with a ``reason`` goes with the reason in a key of its own. The account
setup of the chat host reads it to choose its next step (#2019).

A call that FastMCP refuses for its arguments, before the tool starts, goes with another
key: the names of those arguments. It is no expected error, because it can mean that a
client no longer agrees with this server on the tools, so the chat host reports it. The
text quotes the refused values, and a report must not (#2015).

It is added first in ``server.py``, so it is outermost and also sees what the other
middlewares refuse (#2001).
"""

import logging
import traceback
from pathlib import Path

import pydantic
import sentry_sdk
from fastmcp.exceptions import ToolError, ValidationError
from fastmcp.server.middleware import Middleware
from fastmcp.tools import ToolResult

from constants import (
    EXPECTED_TOOL_ERROR_META_KEY,
    FAULT_REASON_META_KEY,
    REFUSED_ARGUMENTS_META_KEY,
    REPORTED_META_KEY,
)
from utils.fastmcp_errors import (
    Fault,
    Refusal,
    is_no_fault,
    is_refused_login,
    is_staging_tunnel_down,
)

logger = logging.getLogger(__name__)

# The folder of this server's own code.
SERVER_CODE = Path(__file__).resolve().parents[1]


def _place(error: BaseException) -> str:
    """The last place in our own code that the error came through, without a line number, which every release moves."""
    ours = [
        frame for frame in traceback.extract_tb(error.__traceback__)
        if SERVER_CODE in Path(frame.filename).parents and "site-packages" not in frame.filename
    ]
    return f"{Path(ours[-1].filename).name} in {ours[-1].name}" if ours else "no place in our code"


def _report(tool: str, error: ToolError) -> None:
    """Write the line that makes the Sentry event of a failure.

    It has none of the words of the error, because they can hold what a person typed (#1996). Our own
    record of failed calls has them (``middleware/request_logging.py``).
    """
    # FastMCP puts an error of its own over a bug in a tool, and the bug is the cause.
    broke = error if isinstance(error, Fault) else error.__cause__ or error
    behind = broke.__context__ if isinstance(broke, Fault) else broke
    status, place = getattr(behind, "status_code", None), _place(broke)
    with sentry_sdk.new_scope() as scope:
        # ``scrub_tool_arguments`` makes a group for each operation and kind.
        scope.set_tag("operation", tool)
        scope.set_tag("error_type", "tool_fault")
        # Always, or the event shows the status of an earlier call.
        scope.set_tag("http_status", str(status))
        logger.error(
            f"{tool} could not do its work, in {place}. "
            f"Behind it: {type(behind).__name__ if behind else 'no other error'}, status {status}"
        )


def _refused_arguments(error: ValidationError) -> list[str]:
    """The names of the arguments a call was refused for, without the path inside one.

    For an argument that the tool does not have, it is the name the caller wrote.
    """
    cause = error.__cause__
    if not isinstance(cause, pydantic.ValidationError):
        return []
    return sorted({str(detail["loc"][0]) for detail in cause.errors() if detail["loc"]})


class ExpectedToolErrorsMiddleware(Middleware):
    """Send a ``Refusal`` as expected, a ``Fault`` as reported, and refused arguments with their names."""

    async def on_call_tool(self, context, call_next):
        try:
            return await call_next(context)
        except ToolError as error:
            # Python keeps the SDK's error that the tool was handling as the context.
            behind = error.__context__
            refused_login = is_refused_login(behind)
            # ``handle_tallyfy_errors`` never meets the error of an async tool, so nobody has given it a kind yet.
            no_kind = not isinstance(error, (Fault, Refusal))
            meta: dict[str, object] = {}
            if (
                isinstance(error, Refusal)
                or is_staging_tunnel_down(getattr(behind, "status_code", None))
                or no_kind and behind is not None and is_no_fault(behind) and not refused_login
            ):
                meta[EXPECTED_TOOL_ERROR_META_KEY] = True
            elif not refused_login and not getattr(error, "callers_doing", False):
                if not getattr(error, "reported", False):
                    _report(context.message.name, error)
                if sentry_sdk.is_initialized():
                    meta[REPORTED_META_KEY] = True
            if isinstance(error, Fault) and error.reason:
                meta[FAULT_REASON_META_KEY] = error.reason
            if not meta:
                raise
            return ToolResult(content=str(error), is_error=True, meta=meta)
        except ValidationError as error:
            return ToolResult(
                content=str(error),
                is_error=True,
                meta={REFUSED_ARGUMENTS_META_KEY: _refused_arguments(error)},
            )
