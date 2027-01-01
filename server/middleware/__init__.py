"""
Middleware modules for MCP Server

Available middleware:
- RequestLoggingMiddleware: Logs request/response details with session tracking
- AuthErrorMiddleware: Transforms auth errors to OAuth 2.1 compliant format
- RateLimitMiddleware: Limits requests with no token for each address, and
  tokens that keep failing for each address and for the whole server (#1894)
- DownstreamAuthChallengeMiddleware: Rewrites a 2xx MCP response into a 401
  challenge when a tool's Tallyfy API call came back 401, so the client
  re-runs its OAuth flow instead of being told the call succeeded (#652).
- ToolScopeEnforcementMiddleware: Enforces the token's mcp_scopes per tool.
  A FastMCP tool middleware, NOT an ASGI one -- it is added with
  mcp.add_middleware(), not app.add_middleware(), because it needs the tool
  name that only exists inside the JSON-RPC body.
- RemovedToolHintsMiddleware: Answers the 7 tool names removed in #492 with
  a ToolError naming the current path, instead of a bare unknown-tool error.
  Also a FastMCP tool middleware, registered above scope enforcement.
- ExpectedToolErrorsMiddleware: Writes a mark into the result of a tool error
  this server expected, so the chat host does not report it to Sentry (#729).
  Also a FastMCP tool middleware, registered first, so it sees every refusal.
- DiscoverWithoutAuth: Wraps the transport ENDPOINT, not the app. Lets a
  no-token, single, exact `server/discover` reach the unwrapped transport and
  sends every other request through RequireAuthMiddleware unchanged (#1317).
- ConnectMembershipCheck: Installed on RequireAuthMiddleware's .app, so it
  sees only verified requests. On the first request a new MCP OAuth token
  makes, asks api-v2 once whether the token's user is still an active member
  of the token's workspace, and answers a transport 401 if not (#1135).
"""

from middleware.auth_error import AuthErrorMiddleware
from middleware.connect_membership import ConnectMembershipCheck
from middleware.discover_without_auth import DiscoverWithoutAuth
from middleware.downstream_auth_challenge import DownstreamAuthChallengeMiddleware
from middleware.expected_tool_errors import ExpectedToolErrorsMiddleware
from middleware.rate_limit import RateLimitMiddleware
from middleware.removed_tool_hints import RemovedToolHintsMiddleware
from middleware.request_logging import RequestLoggingMiddleware
from middleware.tool_scope_enforcement import ToolScopeEnforcementMiddleware

__all__ = [
    "RequestLoggingMiddleware",
    "AuthErrorMiddleware",
    "RateLimitMiddleware",
    "DownstreamAuthChallengeMiddleware",
    "ToolScopeEnforcementMiddleware",
    "RemovedToolHintsMiddleware",
    "ExpectedToolErrorsMiddleware",
    "DiscoverWithoutAuth",
    "ConnectMembershipCheck",
]
