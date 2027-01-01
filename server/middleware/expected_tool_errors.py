"""Tell the client when this server expected a tool error (#729).

FastMCP sends a raised ToolError as its text and nothing else, so a client cannot
tell "that task does not exist" from "Tallyfy answered 500". This server can, and
logs the first at WARNING and the second at ERROR. The chat host could not, so it
logged both at ERROR, and a wrong id from the model became a Sentry event there
(MCP-HOST-2).

This FastMCP TOOL middleware sends a ``Refusal`` as the same error result with one
``_meta`` key more. The text and ``isError`` are what FastMCP would have sent, so no
other client sees a change. A ``Fault`` passes through untouched, and so does an
error FastMCP raises before the tool runs, such as an unknown tool. The one ``Fault``
that goes with the key is a tool's own words for a staging API that was away: nobody
has to mend that, whichever tool met it (#2001).

It is added first in ``server.py``, so it is outermost and also sees what the other
middlewares refuse (#2001).
"""

from fastmcp.exceptions import ToolError
from fastmcp.server.middleware import Middleware
from fastmcp.tools import ToolResult

from constants import EXPECTED_TOOL_ERROR_META_KEY
from utils.fastmcp_errors import Refusal, is_staging_tunnel_down


class ExpectedToolErrorsMiddleware(Middleware):
    """Send a ``Refusal`` as an error result that says this server expected it."""

    async def on_call_tool(self, context, call_next):
        try:
            return await call_next(context)
        except ToolError as error:
            # Python keeps the SDK's error that the tool was handling as the context.
            tallyfys_status = getattr(error.__context__, "status_code", None)
            if not isinstance(error, Refusal) and not is_staging_tunnel_down(tallyfys_status):
                raise
            return ToolResult(
                content=str(error),
                is_error=True,
                meta={EXPECTED_TOOL_ERROR_META_KEY: True},
            )
