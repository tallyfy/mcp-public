"""
OAuth 2.1 Proxy and Discovery Endpoints for MCP Server

Provides OAuth 2.1 compatibility for external clients (ChatGPT, Claude Desktop).
Implements RFC 9728 (Protected Resource Metadata) and OpenID Connect Discovery.

Key Endpoints:
- Discovery:
  - /.well-known/oauth-protected-resource: Resource metadata (RFC 9728)
  - /.well-known/openid-configuration: Authorization server metadata
  - /.well-known/oauth-authorization-server: OAuth 2.0 AS metadata (RFC 8414)

- OAuth Proxy (forwards to Tallyfy Authorization Server):
  - POST /mcp/oauth/register: Dynamic Client Registration (RFC 7591)
  - GET  /mcp/oauth/authorize: Authorization endpoint
  - POST /mcp/oauth/token: Token endpoint

Environment Support:
- TALLYFY_ENVIRONMENT=staging|production controls which Tallyfy endpoints are used
- Individual endpoint overrides available via environment variables
"""

import base64
import json
import logging
import re
from typing import Any, Dict, Optional, Tuple
from urllib.parse import parse_qs, unquote_plus, urlencode

import httpx
from starlette.responses import JSONResponse, RedirectResponse, Response

from constants import (
    MCP_ALLOWED_HOSTS,
    MCP_DOCS_URL,
    MCP_PROXY_SHARED_SECRET,
    MCP_RESOURCE_URL,
    OAUTH_PROXY_TIMEOUT,
    TALLYFY_AUTH_SERVER,
    TALLYFY_ENVIRONMENT,
    TALLYFY_ISSUER,
    TALLYFY_JWKS_BASE,
    TALLYFY_PUBLIC_KEY,
)
from utils.client_ip import resolve_forwardable_client_ip

logger = logging.getLogger(__name__)

# Log the OAuth configuration on module load
logger.info(
    f"OAuth configuration: environment={TALLYFY_ENVIRONMENT}, "
    f"auth_server={TALLYFY_AUTH_SERVER}, issuer={TALLYFY_ISSUER}"
)

# Scopes supported by this MCP server (provided by Tallyfy Authorization Server)
SUPPORTED_SCOPES = [
    "mcp.users.read",
    "mcp.users.write",
    "mcp.tasks.read",
    "mcp.tasks.write",
    "mcp.processes.read",
    "mcp.processes.write",
    "mcp.templates.read",
    "mcp.templates.write",
    "mcp.forms.read",
    "mcp.forms.write",
    "mcp.automation.read",
    "mcp.automation.write",
]

# Valid host[:port] pattern. Only alphanumeric chars, dots, hyphens, and an
# optional numeric port are allowed. This rejects URL-special characters
# (@, /, ?, #, \) that can cause RFC 3986 authority-confusion attacks such as
# "mcp.tallyfy.com:@evil.com" — which passes a naive split(":")[0] hostname
# check but is parsed by RFC 3986 clients as host=evil.com (see issue #217).
_SAFE_HOST_RE = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9.\-]*(:\d{1,5})?$')


def _get_base_url(request) -> str:
    """
    Get the base URL for this MCP server from the request.

    SECURITY (issue #217): An attacker can supply an ``X-Forwarded-Host`` or
    ``Host`` header pointing at a hostile server. The OAuth discovery document
    is served unauthenticated and downstream OAuth clients may treat the
    reflected ``issuer`` / ``authorization_endpoint`` as authoritative. To
    block that, we only honor header-derived hosts that:

      1. Match ``_SAFE_HOST_RE`` — rejects any host containing ``@``, ``/``,
         ``?``, ``#``, ``\\`` etc. that could cause RFC 3986 authority confusion
         (e.g. ``mcp.tallyfy.com:@evil.com`` passes a naive hostname split but
         encodes ``evil.com`` as the actual host).
      2. Appear in the ``MCP_ALLOWED_HOSTS`` allowlist (see ``constants.py``).

    Anything else falls back to ``MCP_RESOURCE_URL``.

    Only the host portion is validated — scheme is locked to https in
    production configurations because the MCP_RESOURCE_URL default is https.
    """
    try:
        raw_host = request.headers.get("x-forwarded-host") or request.headers.get("host") or ""
        # Take only the first value if a list came through (some proxies append).
        first_host = raw_host.split(",")[0].strip()
        # Reject hosts containing URL-special characters before any further
        # processing. This prevents authority-confusion via e.g.
        # "mcp.tallyfy.com:@evil.com" which passes split(":")[0] but encodes
        # evil.com as the RFC 3986 host.
        if not _SAFE_HOST_RE.match(first_host):
            if first_host:
                logger.warning(
                    "Host header with invalid characters rejected | header=%r",
                    first_host,
                )
            return MCP_RESOURCE_URL
        # Strip port suffix for allowlist comparison (allowlist carries hostnames only).
        hostname = first_host.split(":")[0]
        if hostname and hostname in MCP_ALLOWED_HOSTS:
            scheme = request.headers.get("x-forwarded-proto", request.url.scheme)
            # Defensive scheme allowlist — never reflect non-http(s) schemes.
            if scheme not in ("http", "https"):
                scheme = "https"
            return f"{scheme}://{first_host}"
        if hostname:
            logger.warning(
                "Unrecognized host header ignored | header=%r | allowlist=%s",
                first_host,
                sorted(MCP_ALLOWED_HOSTS),
            )
    except Exception as e:
        logger.debug("Host resolution exception (falling back to MCP_RESOURCE_URL): %s", e)
    return MCP_RESOURCE_URL


# ---------------------------------------------------------------------------
# RFC 6749 section 5.2 error normalisation (issue #849)
# ---------------------------------------------------------------------------
#
# The token endpoint is a proxy in front of Tallyfy's authorization server, and
# that server answers a failed grant with a Laravel-shaped body:
#
#     {"error": true, "message": "...", "code": "...", "errors": {...}}
#
# ``error`` is a BOOLEAN there. RFC 6749 section 5.2 requires it to be one of a
# fixed set of error CODE strings, so an OAuth client reading that body finds no
# error code at all. Worse, Laravel renders HTML and 302s back to the login page
# whenever the request does not explicitly ask for JSON, and this proxy used to
# forward the caller's ``Accept`` header verbatim. Measured 2026-08-15 against
# production, same request body, only the Accept header varied:
#
#     Accept: */*               -> 500 text/html      (HTML error page)
#     Accept: */*               -> 302 text/html      (redirect to the login page)
#     Accept: application/json  -> 500 application/json  {"error": true, ...}
#     Accept: application/json  -> 422 application/json  {"error": true, ...}
#
# So the two fixes are: always ask upstream for JSON, and rewrite anything that
# is not already an RFC 6749 error object.

# RFC 6749 section 5.1 requires these on every token endpoint response, success
# or failure, so no client or intermediary caches a credential.
_NO_STORE_HEADERS = {"Cache-Control": "no-store", "Pragma": "no-cache"}

# Sent upstream instead of the caller's Accept header. The token and
# registration endpoints are JSON-only by specification, so there is no content
# negotiation to honour, and honouring it is what produced the HTML pages above.
_JSON_ONLY_ACCEPT = "application/json"

# Cap on how much upstream prose is echoed back in error_description.
_MAX_DESCRIPTION_CHARS = 500

# An organization's AI turned off (#1896, tallyfy/api-v2#12984). api-v2 refuses a
# token request with this code while an administrator has paused AI, and keeps the
# refresh token so the connector works again once AI is back on.
_AI_PAUSED_CODE = "ai_paused"
# The owner's sentence that is true for everyone (decision 900), used only if a
# paused refusal ever arrives without its own sentence.
_AI_PAUSED_FALLBACK = "An administrator has turned off AI for your organization."
# A person lifts a pause in Settings, so a retry is worth minutes, not seconds.
_AI_PAUSED_RETRY_AFTER_SECONDS = 300
# Support's switch (use_generative_ai off). api-v2 builds this code from the
# sentence and cuts it to 25 characters, so either one names the refusal.
_AI_SUPPORT_OFF_MESSAGE = "AI is not enabled for this organization."
_AI_SUPPORT_OFF_CODE = "AI_IS_NOT_ENABLED_FOR_THI"


def _oauth_error_response(
    error: str,
    description: str,
    status_code: int,
    *,
    code: str = "",
    retry_after: int = 0,
) -> JSONResponse:
    """Build an RFC 6749 section 5.2 error response.

    Args:
        error: An OAuth error CODE (a string such as ``invalid_grant``).
        description: Human-readable detail. Empty string omits the key.
        status_code: HTTP status to answer with.
        code: Tallyfy's own code for the refusal, kept beside the OAuth one so a
            client can tell the reason apart. Empty string omits the key.
        retry_after: Seconds for a ``Retry-After`` header. Zero omits it.

    Returns:
        A JSONResponse carrying ``application/json`` and the no-store headers.
    """
    body: Dict[str, Any] = {"error": error}
    if description:
        body["error_description"] = description[:_MAX_DESCRIPTION_CHARS]
    if code:
        body["code"] = code
    headers = dict(_NO_STORE_HEADERS)
    if retry_after:
        headers["Retry-After"] = str(retry_after)
    return JSONResponse(body, status_code=status_code, headers=headers)


def _decode_json_object(content: bytes) -> Optional[Dict[str, Any]]:
    """Parse an upstream body as a JSON object, or return None.

    Returns None for an HTML page, an empty body, malformed JSON, or a JSON
    value that is not an object.
    """
    try:
        parsed = json.loads(content)
    except Exception:
        return None
    return parsed if isinstance(parsed, dict) else None


def _is_oauth_error_object(payload: Optional[Dict[str, Any]]) -> bool:
    """True when the upstream body is ALREADY an RFC 6749 error object.

    The discriminator is that ``error`` holds a non-empty STRING. Tallyfy puts a
    boolean there, so this is exactly what separates a compliant body from a
    Laravel one, and it must not be relaxed to a truthiness check.
    """
    if not payload:
        return False
    error = payload.get("error")
    return isinstance(error, str) and error != ""


def _upstream_description(payload: Optional[Dict[str, Any]], fallback: str) -> str:
    """Pull the most useful human-readable line out of an upstream error body."""
    if payload:
        for key in ("error_description", "message", "code"):
            value = payload.get(key)
            if isinstance(value, str) and value:
                return value
    return fallback


def _upstream_code(payload: Optional[Dict[str, Any]]) -> str:
    """Tallyfy's own ``code`` in an upstream error body, or an empty string."""
    code = payload.get("code") if payload else None
    return code if isinstance(code, str) else ""


def _is_support_ai_off(payload: Optional[Dict[str, Any]]) -> bool:
    """True when api-v2 refused because support turned AI off for the organization."""
    if not payload:
        return False
    message = payload.get("message")
    return _upstream_code(payload) == _AI_SUPPORT_OFF_CODE or (
        isinstance(message, str) and message.strip() == _AI_SUPPORT_OFF_MESSAGE
    )


def _names_field(payload: Optional[Dict[str, Any]], field: str) -> bool:
    """True when a Laravel validation body blames ``field``."""
    if not payload:
        return False
    errors = payload.get("errors")
    return isinstance(errors, dict) and field in errors


def _requested_grant_type(body: bytes, content_type: str) -> str:
    """Best-effort read of the caller's ``grant_type``. Never raises.

    Used to tell "no grant type was supplied" (RFC 6749 ``invalid_request``)
    from "the supplied grant type was rejected" (``unsupported_grant_type``).
    Deciding from the REQUEST avoids parsing the upstream's English validation
    prose, which would break the moment Laravel rewords a message.
    """
    try:
        if "json" in (content_type or "").lower():
            payload = _decode_json_object(body)
            value = payload.get("grant_type") if payload else None
            return value if isinstance(value, str) else ""
        parsed = parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
        values = parsed.get("grant_type") or []
        return values[0] if values else ""
    except Exception:  # pragma: no cover - defensive, must never break the proxy
        return ""


def _basic_client_credentials(authorization: str) -> Optional[Tuple[str, str]]:
    """Decode client credentials from an ``Authorization: Basic`` header.

    RFC 6749 section 2.3.1: the client id and secret are each
    form-urlencoded, joined with a colon and base64 encoded, so both halves
    are url-decoded here (``+`` is a space), as api-v2 does with urldecode().

    Returns ``(client_id, client_secret)``, or None when the header is not
    Basic or does not decode to ``id:secret`` with a non-empty id. None means
    "do not guess": the caller forwards the request unchanged and the
    authorization server answers it.
    """
    scheme, _, token = (authorization or "").strip().partition(" ")
    if scheme.lower() != "basic":
        return None
    try:
        decoded = base64.b64decode(token.strip(), validate=True).decode("utf-8")
    except ValueError:  # binascii.Error and UnicodeDecodeError are both ValueErrors
        return None
    raw_id, colon, raw_secret = decoded.partition(":")
    if not colon:
        return None
    client_id = unquote_plus(raw_id)
    if not client_id:
        return None
    return client_id, unquote_plus(raw_secret)


def _with_client_credentials(
    body: bytes, content_type: str, client_id: str, client_secret: str
) -> bytes:
    """Add ``client_id``, and ``client_secret`` when absent, to a token request body.

    Issue #1661: api-v2 validates ``client_id`` in the body before it reads
    any Basic header, so a client that authenticates with
    ``client_secret_basic`` (which discovery advertises) and sends no body
    ``client_id`` was refused with a 422. The header itself is still
    forwarded, because api-v2 reads it for ``client_secret_basic`` clients.

    A body that already names ``client_id`` is returned unchanged, secret
    included. A form body is extended by appending, so the caller's own
    bytes are forwarded as they were. A body this cannot read (not UTF-8,
    not a JSON object, or another content type) is returned unchanged.
    """
    content_type = (content_type or "").lower()
    if "json" in content_type:
        payload = _decode_json_object(body)
        if payload is None or "client_id" in payload:
            return body
        payload["client_id"] = client_id
        if client_secret and "client_secret" not in payload:
            payload["client_secret"] = client_secret
        return json.dumps(payload).encode("utf-8")

    if "application/x-www-form-urlencoded" not in content_type:
        return body
    try:
        fields = parse_qs(body.decode("utf-8"), keep_blank_values=True)
    except UnicodeDecodeError:
        return body
    if "client_id" in fields:
        return body
    extra = {"client_id": client_id}
    if client_secret and "client_secret" not in fields:
        extra["client_secret"] = client_secret
    separator = b"&" if body and not body.endswith(b"&") else b""
    return body + separator + urlencode(extra).encode("ascii")


def _normalize_token_error(status_code: int, content: bytes, grant_type: str) -> JSONResponse:
    """Map an upstream token-endpoint failure onto RFC 6749 section 5.2.

    Mapping, derived from what production actually answers rather than guessed:

    ======  ==================================================  ===============
    status  upstream shape                                      answer
    ======  ==================================================  ===============
    3xx     HTML redirect to the login page                     502 server_error
    4xx     ``code`` is ``ai_paused`` (an administrator paused  503 temporarily_unavailable
            AI for the organization)
    401/403 support turned AI off for the organization          400 invalid_grant
    401/403 anything else not already OAuth-shaped              401 invalid_client
    422     Laravel validation, ``errors.grant_type`` present   400 unsupported_grant_type
    422     any other Laravel validation failure                400 invalid_request
    4xx     anything else                                       same invalid_request
    5xx     ``{"error": true, "message": "Internal error..."}`` same server_error
    ======  ==================================================  ===============

    A body that is already an RFC 6749 error object is passed through unchanged
    apart from the headers, because rewriting a compliant upstream code would
    lose information the authorization server took care to send.

    The two AI rows keep api-v2's sentence and its ``code`` (#1896). api-v2 keeps
    the refresh token through a pause, and temporarily_unavailable is the one
    answer the MCP TypeScript SDK keeps its tokens on without a new sign-in: it
    drops them on invalid_client, unauthorized_client and invalid_grant, and asks
    the person to sign in again on server_error. The 503 is the status OAuth 2.1
    implies for a temporary refusal from an endpoint that answers directly.
    Support's switch is the opposite case: api-v2 revokes that refresh token
    before it answers, so invalid_grant, which Claude's connector docs ask for
    when a refresh token is no longer valid.
    """
    payload = _decode_json_object(content)

    if _is_oauth_error_object(payload):
        # 3xx and 422 are still not legal token-endpoint statuses even when the
        # body is well formed, so normalise those; keep everything else.
        out_status = status_code
        if status_code < 400:
            out_status = 502
        elif status_code == 422:
            out_status = 400
        return JSONResponse(payload, status_code=out_status, headers=dict(_NO_STORE_HEADERS))

    if status_code < 400:
        return _oauth_error_response(
            "server_error",
            "The authorization server answered the token request with an HTTP "
            f"{status_code} redirect, which is not a valid token endpoint response.",
            502,
        )

    if status_code < 500 and _upstream_code(payload) == _AI_PAUSED_CODE:
        return _oauth_error_response(
            "temporarily_unavailable",
            _upstream_description(payload, _AI_PAUSED_FALLBACK),
            503,
            code=_AI_PAUSED_CODE,
            retry_after=_AI_PAUSED_RETRY_AFTER_SECONDS,
        )

    if status_code in (401, 403) and _is_support_ai_off(payload):
        return _oauth_error_response(
            "invalid_grant",
            _upstream_description(payload, _AI_SUPPORT_OFF_MESSAGE),
            400,
            code=_upstream_code(payload),
        )

    if status_code in (401, 403):
        # 401 is what RFC 6749 section 5.2 requires when the client authenticated
        # through the Authorization header, and our discovery document advertises
        # client_secret_basic, so this must stay a 401 rather than becoming a 400.
        #
        # middleware/auth_error.py passes a 401 or 403 from this route through
        # untouched (OAUTH_PROXY_PATHS, #1690), so the invalid_client built here is
        # what the caller sees. Until #1690 that middleware rewrote it to
        # invalid_token.
        return _oauth_error_response(
            "invalid_client",
            _upstream_description(payload, "Client authentication failed."),
            401,
        )

    if status_code == 422:
        if grant_type and _names_field(payload, "grant_type"):
            return _oauth_error_response(
                "unsupported_grant_type",
                _upstream_description(payload, "The requested grant type is not supported."),
                400,
            )
        return _oauth_error_response(
            "invalid_request",
            _upstream_description(payload, "The token request failed validation."),
            400,
        )

    if status_code >= 500:
        return _oauth_error_response(
            "server_error",
            _upstream_description(
                payload, "The authorization server failed to process the token request."
            ),
            status_code,
        )

    return _oauth_error_response(
        "invalid_request",
        _upstream_description(payload, "The token request was rejected."),
        status_code,
    )


def _normalize_registration_error(status_code: int, content: bytes) -> JSONResponse:
    """Same treatment for Dynamic Client Registration (RFC 7591 section 3.2.2).

    The registration endpoint already rewrote Laravel-shaped JSON, but an HTML
    body fell through to a raw passthrough carrying ``Content-Type: text/html``,
    which an OAuth client can no more read here than on the token endpoint.
    """
    payload = _decode_json_object(content)

    if _is_oauth_error_object(payload):
        return JSONResponse(payload, status_code=status_code, headers=dict(_NO_STORE_HEADERS))

    description = _upstream_description(payload, "Client registration failed.")
    # 4xx keeps the pre-existing ``invalid_request``. A 5xx is not a client
    # metadata problem, and calling it one sends the caller off fixing a
    # correct registration request.
    error = "server_error" if status_code >= 500 else "invalid_request"
    logger.warning("DCR upstream returned non-OAuth error body; normalized: %s", description)
    return _oauth_error_response(error, description, status_code)


def _proxy_identity_headers(request) -> dict:
    """Headers telling api-v2 who the real caller is (issue #863).

    Without these, every DCR and token request arriving through this proxy
    reaches api-v2 from one address -- our own egress IP -- so all of them
    share a single `throttle:5,60` bucket. Measured over 90 days: 37 legitimate
    registrations were rejected with HTTP 429, 18 of them on 2026-08-07 alone.

    Returns {} -- send nothing -- unless BOTH hold:
      * we could establish a caller IP we are entitled to assert (the peer is a
        trusted proxy and actually carried a forwarding header), and
      * a shared secret is configured.

    Sending nothing is the safe failure: api-v2 falls back to its own view of
    the socket, which is precisely today's behaviour. Never send a bare IP with
    no secret -- an unauthenticated forwarded IP is a bucket-selection primitive.

    NOTE we use a private header, not X-Forwarded-For. Cloudflare rewrites
    CF-Connecting-IP / True-Client-IP on the account.tallyfy.com hop and appends
    to XFF, and api-v2's TrustProxies is '**' so Laravel already consumes that
    chain. A private header is the only value that survives the hop intact.
    """
    if not MCP_PROXY_SHARED_SECRET:
        return {}
    client_ip = resolve_forwardable_client_ip(request)
    if not client_ip:
        return {}
    return {
        "X-Tallyfy-Client-IP": client_ip,
        "X-Tallyfy-Proxy-Auth": MCP_PROXY_SHARED_SECRET,
    }


# ---------------------------------------------------------------------------
# JWKS (issue #1140)
# ---------------------------------------------------------------------------
#
# `jwks_uri` in both discovery documents points at THIS server's
# /.well-known/jwks.json, and that route proxies TALLYFY_JWKS_BASE. The proxy
# used to forward the upstream status and body whatever they were, while
# copying only Content-Type and Cache-Control. Measured 2026-09-09, one
# invocation, both hosts, with a per-run fabricated .well-known path as the
# negative control (404 on both, so the probe discriminates):
#
#   staging.mcp.tallyfy.com/.well-known/jwks.json  302  text/html  no keys
#   mcp.tallyfy.com/.well-known/jwks.json          200  json       keys: 1
#
# The 302 had NO Location header, because the proxy never copied one, so a
# client following staging's own discovery document got an unfollowable
# redirect instead of a key set and could not verify a signature at all.
#
# ROOT CAUSE, and it is not in this repo: staging's upstream
# https://staging.account.tallyfy.com is behind Cloudflare Access, so every
# path on it answers 302 to tallyfy.cloudflareaccess.com. Measured the same
# day. Note the upstream's own controls do NOT separate there: a real path and
# a fabricated one both return 302, so from outside the gate you cannot tell
# whether that host would serve keys at all. Production's upstream
# https://account.tallyfy.com returns 200 with one RSA key,
# kid "tallyfy-mcp-key".
#
# So the fix is ordered upstream first, pinned key second, honest failure
# third:
#
#   1. Upstream 200 carrying a non-empty `keys` array wins and is forwarded
#      verbatim. Production is therefore byte for byte unchanged.
#   2. Otherwise, if TALLYFY_PUBLIC_KEY is pinned, publish THAT key. This is
#      not a workaround dressed as a feature: the pinned key is the key this
#      server actually verifies tokens against, so it is a more truthful
#      answer to "what key verifies a token from here" than an upstream
#      document we merely relay. Both deployments report
#      auth:verification-key = "pinned" on /health, measured 2026-09-09, so
#      the material is present on staging today.
#   3. Otherwise 502 with a JSON error object. Never a bodiless redirect.
#
# Nothing here branches on TALLYFY_ENVIRONMENT. The trigger is "the upstream
# did not give us keys", which is a property of the response, so this cannot
# be satisfied by special-casing one environment.

_PINNED_JWK_KID = "tallyfy-mcp-key"
"""Key id for the pinned-key fallback.

Read off production's own published JWKS on 2026-09-09, where it is the fixed
string "tallyfy-mcp-key" rather than a thumbprint. A `kid` that disagrees with
the one in a token header would make a strict client fail to select the key, so
matching what the upstream publishes is the point. NOT VERIFIED: staging's
upstream kid is unreadable from outside Cloudflare Access, so this is production
evidence applied to staging on the strength of the value being an environment
independent literal.
"""


def _upstream_key_set(response) -> Optional[Dict[str, Any]]:
    """Return the upstream's key set, or None if it did not give us one.

    "Gave us one" means HTTP 200 and a JSON object with a non-empty `keys`
    list. A 302, an HTML error page, or a 200 carrying `{"keys": []}` all
    answer None, because a client cannot verify a signature with any of them.
    """
    if getattr(response, "status_code", None) != 200:
        return None
    try:
        payload = json.loads(response.content)
    except (ValueError, TypeError):
        return None
    if not isinstance(payload, dict):
        return None
    keys = payload.get("keys")
    if not isinstance(keys, list) or not keys:
        return None
    return payload


def _pinned_key_set() -> Optional[Dict[str, Any]]:
    """Build a JWKS from TALLYFY_PUBLIC_KEY, or None if that is not possible.

    Returns None rather than raising when the key is unset, unparseable, or
    the crypto libraries are missing, so a broken pin degrades to the 502 in
    the caller rather than to a 500 from inside a discovery endpoint.
    """
    if not TALLYFY_PUBLIC_KEY:
        return None
    try:
        from cryptography.hazmat.primitives import serialization
        from jwt.algorithms import RSAAlgorithm

        public_key = serialization.load_pem_public_key(TALLYFY_PUBLIC_KEY.encode("utf-8"))
        jwk = json.loads(RSAAlgorithm.to_jwk(public_key))
    except Exception as e:  # noqa: BLE001 - any failure here means "no pinned key"
        logger.error("Could not build a JWKS from TALLYFY_PUBLIC_KEY: %s", e)
        return None

    jwk.setdefault("use", "sig")
    jwk.setdefault("alg", "RS256")
    jwk.setdefault("kid", _PINNED_JWK_KID)
    # RSAAlgorithm.to_jwk also emits "key_ops". RFC 7517 section 4.3 says `use`
    # and `key_ops` SHOULD NOT appear together, and production's own published
    # JWKS carries exactly {kty, use, alg, kid, n, e} and no key_ops (read
    # 2026-09-09). Matching that shape keeps a picky client from having to
    # reconcile two overlapping declarations of the same thing.
    jwk.pop("key_ops", None)
    return {"keys": [jwk]}


def register_oauth_routes(mcp):
    """Register OAuth 2.1 discovery endpoints with the MCP server."""

    @mcp.custom_route("/.well-known/oauth-protected-resource", methods=["GET"])
    async def oauth_protected_resource(request):
        """
        Protected Resource Metadata (RFC 9728).

        This is the FIRST endpoint ChatGPT queries to discover:
        1. The resource identifier (this MCP server's canonical URL)
        2. Which authorization server(s) can issue tokens for this resource
        3. What scopes this resource supports

        ChatGPT uses this to:
        - Identify the resource for the 'resource' parameter in OAuth requests
        - Discover the authorization server to authenticate with
        - Understand what permissions are available

        Reference: https://datatracker.ietf.org/doc/html/rfc9728
        """
        # Get base URL - MCP server acts as both resource and auth server (proxy)
        base_url = _get_base_url(request)

        return JSONResponse({
            # Canonical identifier for this protected resource (REQUIRED)
            "resource": base_url,

            # Authorization servers - point to MCP server which proxies to Tallyfy (REQUIRED)
            "authorization_servers": [base_url],

            # Scopes this resource understands (RECOMMENDED)
            "scopes_supported": SUPPORTED_SCOPES,

            # Human-readable documentation
            "resource_documentation": MCP_DOCS_URL,

            # Bearer token is the only supported method
            "bearer_methods_supported": ["header"],

            # Resource signing algorithms (for token binding)
            "resource_signing_alg_values_supported": ["RS256"],
        })

    @mcp.custom_route("/.well-known/openid-configuration", methods=["GET"])
    async def openid_configuration(request):
        """
        OpenID Connect Discovery metadata.

        This endpoint advertises the MCP server's OAuth proxy endpoints.
        All OAuth traffic is proxied through this server to Tallyfy's
        Authorization Server.

        Architecture:
        - MCP Server: Proxies OAuth requests to Tallyfy
        - Tallyfy API: Handles actual OAuth 2.1 logic
        - ChatGPT/Claude Desktop: Connects to MCP Server for all OAuth
        """
        # Get base URL from request or use configured MCP_RESOURCE_URL
        base_url = _get_base_url(request)

        return JSONResponse({
            # Issuer identifier (REQUIRED) - use MCP server as issuer for proxy
            "issuer": base_url,

            # OAuth 2.1 endpoints - point to MCP server proxy (REQUIRED)
            "authorization_endpoint": f"{base_url}/mcp/oauth/authorize",
            "token_endpoint": f"{base_url}/mcp/oauth/token",

            # Dynamic Client Registration (REQUIRED for ChatGPT)
            "registration_endpoint": f"{base_url}/mcp/oauth/register",

            # JWKS for token validation - proxy through MCP server
            "jwks_uri": f"{base_url}/.well-known/jwks.json",

            # Supported OAuth flows
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],

            # Client authentication methods supported by the upstream Tallyfy
            # authorization server (see api-v2 OAuthController::SUPPORTED_AUTH_METHODS).
            # "none" = public PKCE clients (Claude Code, ChatGPT, Cursor, Gemini CLI).
            # "client_secret_post" / "client_secret_basic" = confidential clients
            # (Gemini Enterprise Custom MCP Server data store requires one of these).
            "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],

            # PKCE support (REQUIRED - ChatGPT enforces S256)
            "code_challenge_methods_supported": ["S256"],

            # Scopes this authorization server supports
            "scopes_supported": SUPPORTED_SCOPES,

            # Documentation
            "service_documentation": MCP_DOCS_URL,
        })

    @mcp.custom_route("/.well-known/oauth-authorization-server", methods=["GET"])
    async def oauth_authorization_server(request):
        """
        OAuth 2.0 Authorization Server Metadata (RFC 8414).

        This endpoint provides OAuth 2.0 authorization server metadata.
        Points to MCP server's proxy endpoints.

        Reference: https://datatracker.ietf.org/doc/html/rfc8414
        """
        base_url = _get_base_url(request)

        return JSONResponse({
            # Issuer identifier (REQUIRED)
            "issuer": base_url,

            # OAuth 2.1 endpoints - point to MCP server proxy (REQUIRED)
            "authorization_endpoint": f"{base_url}/mcp/oauth/authorize",
            "token_endpoint": f"{base_url}/mcp/oauth/token",

            # Dynamic Client Registration (RFC 7591)
            "registration_endpoint": f"{base_url}/mcp/oauth/register",

            # JWKS for token validation - proxy through MCP server
            "jwks_uri": f"{base_url}/.well-known/jwks.json",

            # Supported OAuth flows
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],

            # Client authentication methods supported by the upstream Tallyfy
            # authorization server (see api-v2 OAuthController::SUPPORTED_AUTH_METHODS).
            # "none" = public PKCE clients (Claude Code, ChatGPT, Cursor, Gemini CLI).
            # "client_secret_post" / "client_secret_basic" = confidential clients
            # (Gemini Enterprise Custom MCP Server data store requires one of these).
            "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],

            # PKCE support (REQUIRED - RFC 7636)
            "code_challenge_methods_supported": ["S256"],

            # Scopes this authorization server supports
            "scopes_supported": SUPPORTED_SCOPES,

            # Documentation
            "service_documentation": MCP_DOCS_URL,
        })

    @mcp.custom_route("/token/.well-known/openid-configuration", methods=["GET"])
    async def openid_configuration_token_path(request):
        """
        OpenID Connect Discovery at non-standard path.

        Some OAuth clients construct the discovery URL by appending
        /.well-known/openid-configuration to the token endpoint URL.
        This redirects to the correct location.
        """
        logger.info("Client requested OIDC discovery at non-standard path /token/.well-known/openid-configuration - redirecting to standard path")
        return RedirectResponse(url="/.well-known/openid-configuration", status_code=307)

    # =========================================================================
    # OAuth 2.1 Proxy Endpoints
    # These endpoints proxy OAuth requests to Tallyfy's Authorization Server
    # =========================================================================

    @mcp.custom_route("/.well-known/jwks.json", methods=["GET"])
    async def jwks_proxy(request):
        """Serve the key set a client needs to verify a token from this server.

        Upstream first, pinned key second, honest failure third. See
        ``_upstream_key_set`` and ``_pinned_key_set`` for why (issue #1140).
        """
        upstream_url = f"{TALLYFY_JWKS_BASE}/.well-known/jwks.json"
        logger.info(f"Proxying JWKS request to {upstream_url}")

        response = None
        try:
            async with httpx.AsyncClient(timeout=OAUTH_PROXY_TIMEOUT) as client:
                response = await client.get(upstream_url)
        except httpx.RequestError as e:
            logger.error(f"JWKS proxy error: {e}")

        if response is not None and _upstream_key_set(response) is not None:
            # The upstream answered with a usable key set. Forward it verbatim,
            # which is byte for byte what production has always served.
            return Response(
                content=response.content,
                status_code=response.status_code,
                headers={
                    "Content-Type": response.headers.get("Content-Type", "application/json"),
                    "Cache-Control": response.headers.get("Cache-Control", "public, max-age=3600"),
                },
            )

        pinned = _pinned_key_set()
        if pinned is not None:
            logger.warning(
                "JWKS upstream %s did not return a usable key set (status=%s); "
                "serving the pinned verification key instead",
                upstream_url,
                getattr(response, "status_code", "no response"),
            )
            return JSONResponse(
                pinned,
                headers={"Cache-Control": "public, max-age=3600"},
            )

        logger.error(
            "JWKS unavailable: upstream %s gave status=%s and no TALLYFY_PUBLIC_KEY is pinned",
            upstream_url,
            getattr(response, "status_code", "no response"),
        )
        return JSONResponse(
            {"error": "server_error", "error_description": "Failed to fetch JWKS"},
            status_code=502,
        )

    @mcp.custom_route("/mcp/oauth/register", methods=["POST"])
    async def oauth_register_proxy(request):
        """
        Proxy Dynamic Client Registration (RFC 7591) to Tallyfy.

        This endpoint receives DCR requests from OAuth clients and forwards
        them to Tallyfy's Authorization Server.
        """
        upstream_url = f"{TALLYFY_AUTH_SERVER}/mcp/oauth/register"
        logger.info(f"Proxying DCR request to {upstream_url}")

        try:
            # Read request body
            body = await request.body()

            # Forward headers (filter sensitive ones). Accept is deliberately
            # NOT forwarded, for the same reason as the token endpoint below:
            # registration is JSON-only per RFC 7591, and a caller sending "*/*"
            # got an HTML error page back.
            headers = {
                "Content-Type": request.headers.get("Content-Type", "application/json"),
                "Accept": _JSON_ONLY_ACCEPT,
            }
            # Tell api-v2 who actually sent this, so its per-IP registration
            # throttle buckets real callers apart instead of lumping every
            # client in the estate onto our egress IP (issue #863).
            headers.update(_proxy_identity_headers(request))

            async with httpx.AsyncClient(timeout=OAUTH_PROXY_TIMEOUT) as client:
                response = await client.post(
                    upstream_url,
                    content=body,
                    headers=headers,
                    follow_redirects=False,
                )

            logger.info(f"DCR response status: {response.status_code}")
            # On error responses, normalize to RFC 7591 / OAuth 2.1 error format.
            # Tallyfy may return non-standard bodies like {"error": true, "message": "..."}
            # but OAuth clients (e.g. Claude Code) expect {"error": "<string>"}.
            # An HTML body used to fall through to the raw passthrough below,
            # which is the same defect as issue #849 on a sibling endpoint.
            if response.status_code >= 400:
                return _normalize_registration_error(response.status_code, response.content)

            return Response(
                content=response.content,
                status_code=response.status_code,
                headers={
                    "Content-Type": response.headers.get("Content-Type", "application/json"),
                },
            )
        except httpx.RequestError as e:
            logger.error(f"DCR proxy error: {e}")
            return _oauth_error_response(
                "server_error", "Failed to reach the authorization server.", 502
            )

    # Known/trusted redirect_uri domains for OAuth clients.
    # NOTE: This set is for *logging-only* warnings — it does NOT block
    # registration (DCR is proxied to TALLYFY_AUTH_SERVER which validates
    # upstream). Add domains here to silence unknown-client warnings when
    # known third-party MCP clients (Claude, ChatGPT, etc.) register.
    # Refs Anthropic Connectors Directory submission (#419, #120).
    _KNOWN_OAUTH_DOMAINS = {
        "tallyfy.com",
        "chatgpt.com",
        "chat.openai.com",
        "claude.ai",
        "claude.com",  # Anthropic — used by https://claude.com/api/mcp/auth_callback
        "anthropic.com",
        "localhost",
        "127.0.0.1",
    }

    @mcp.custom_route("/mcp/oauth/authorize", methods=["GET"])
    async def oauth_authorize_proxy(request):
        """
        Proxy Authorization endpoint to Tallyfy.

        This redirects the user to Tallyfy's authorization page with all
        query parameters preserved.
        """
        # Build upstream URL with query parameters
        query_string = str(request.url.query)
        upstream_url = f"{TALLYFY_AUTH_SERVER}/mcp/oauth/authorize"
        if query_string:
            upstream_url = f"{upstream_url}?{query_string}"

        # Log unknown OAuth client redirect_uri domains at WARNING level
        redirect_uri = request.query_params.get("redirect_uri", "")
        client_id = request.query_params.get("client_id", "")
        if redirect_uri:
            try:
                from urllib.parse import urlparse
                parsed = urlparse(redirect_uri)
                domain = parsed.hostname or ""
                # Check if domain matches any known domain (including subdomains)
                is_known = any(
                    domain == known or domain.endswith(f".{known}")
                    for known in _KNOWN_OAUTH_DOMAINS
                )
                if not is_known:
                    logger.warning(
                        f"Unknown OAuth client | redirect_uri={redirect_uri} | "
                        f"client_id={client_id} | domain={domain}"
                    )
            except Exception:
                pass

        logger.info(f"Redirecting authorization request to {upstream_url}")

        # Redirect to Tallyfy's authorization endpoint
        return RedirectResponse(url=upstream_url, status_code=302)

    @mcp.custom_route("/mcp/oauth/token", methods=["POST"])
    async def oauth_token_proxy(request):
        """
        Proxy Token endpoint to Tallyfy.

        This endpoint handles token exchange requests (authorization code,
        refresh token) and forwards them to Tallyfy's Authorization Server.

        Every failure answer is rewritten into an RFC 6749 section 5.2 error
        object (issue #849). Nothing this endpoint returns is HTML, and nothing
        it returns is a 3xx, because an OAuth client can parse neither.
        """
        upstream_url = f"{TALLYFY_AUTH_SERVER}/mcp/oauth/token"
        logger.info(f"Proxying token request to {upstream_url}")

        try:
            # Read request body
            body = await request.body()
            request_content_type = request.headers.get(
                "Content-Type", "application/x-www-form-urlencoded"
            )

            # Forward headers. Accept is deliberately NOT forwarded: the token
            # endpoint is JSON-only per RFC 6749, and forwarding a caller's
            # "*/*" made the upstream render an HTML error page and 302 to the
            # login screen instead of answering with a body anyone can parse.
            headers = {
                "Content-Type": request_content_type,
                "Accept": _JSON_ONLY_ACCEPT,
            }
            headers.update(_proxy_identity_headers(request))

            # Add authorization header if present
            if "Authorization" in request.headers:
                headers["Authorization"] = request.headers["Authorization"]

            # A client using client_secret_basic may send its id only in the
            # header, and api-v2 requires it in the body (issue #1661). Copy
            # it across. Log the id, which is public, and never the secret.
            forwarded_body = body
            credentials = _basic_client_credentials(request.headers.get("Authorization", ""))
            if credentials is not None:
                forwarded_body = _with_client_credentials(
                    body, request_content_type, credentials[0], credentials[1]
                )
                if forwarded_body != body:
                    logger.info(
                        "Token request: client_id %r taken from the Basic Authorization header",
                        credentials[0],
                    )

            async with httpx.AsyncClient(timeout=OAUTH_PROXY_TIMEOUT) as client:
                response = await client.post(
                    upstream_url,
                    content=forwarded_body,
                    headers=headers,
                    follow_redirects=False,
                )

            logger.info(f"Token response status: {response.status_code}")

            if response.status_code >= 300:
                grant_type = _requested_grant_type(body, request_content_type)
                logger.warning(
                    "Token request failed upstream | status=%s | grant_type=%r",
                    response.status_code,
                    grant_type,
                )
                return _normalize_token_error(
                    response.status_code, response.content, grant_type
                )

            # Success path is unchanged apart from the no-store headers RFC 6749
            # section 5.1 requires on a response that carries a credential.
            success_headers = {
                "Content-Type": response.headers.get("Content-Type", "application/json"),
            }
            success_headers.update(_NO_STORE_HEADERS)
            return Response(
                content=response.content,
                status_code=response.status_code,
                headers=success_headers,
            )
        except httpx.RequestError as e:
            logger.error(f"Token proxy error: {e}")
            return _oauth_error_response(
                "server_error", "Failed to reach the authorization server.", 502
            )
