"""
Landing Page Route

Serves a public-facing HTML landing page at `GET /info` (with `/welcome`
and `/about` aliases) for humans who visit mcp.tallyfy.com in a browser.

Why a dedicated path instead of `GET /`: FastMCP's streamable-http MCP
transport at `path='/'` is registered before our `custom_route` handlers
in the Starlette app, so a route here can never win `GET /`. Putting the
landing under `/info` keeps the MCP transport untouched for clients
(Claude, ChatGPT, Cursor, etc.) while still giving humans a real page to
land on. `GET /` itself is served the same page by `RootLandingMiddleware`
in `server.py`, a recorded decision (#1240).

Closes #433.
"""

from starlette.responses import HTMLResponse, RedirectResponse

from constants import MCP_ALLOWED_HOSTS
from routes.health import _environment_label
from routes.page_look import LOGO_SVG, font_links, page_style

# The robots that draw the picture of a shared link may read the pages, because
# one that obeys robots.txt can show no picture of a page it may not read (#1873).
# Search engines and all other robots stay out.
LINK_PREVIEW_ROBOTS = (
    "Discordbot", "facebookexternalhit", "LinkedInBot", "Slackbot", "Slackbot-LinkExpanding", "TelegramBot",
    "Twitterbot", "WhatsApp",
)
ROBOTS_TXT = "\n".join(
    [*(f"User-agent: {robot}" for robot in LINK_PREVIEW_ROBOTS), "Allow: /", "", "User-agent: *", "Disallow: /", ""]
)


def register_landing_routes(mcp):
    """Register the public landing page route with the MCP server."""

    @mcp.custom_route("/info", methods=["GET"])
    async def landing_info(request):
        host = request.headers.get("host", "")
        return HTMLResponse(_render_landing_for_host(host))

    @mcp.custom_route("/welcome", methods=["GET"])
    async def landing_welcome(request):
        host = request.headers.get("host", "")
        return HTMLResponse(_render_landing_for_host(host))

    @mcp.custom_route("/about", methods=["GET"])
    async def landing_about(request):
        host = request.headers.get("host", "")
        return HTMLResponse(_render_landing_for_host(host))

    @mcp.custom_route("/tools", methods=["GET"])
    async def tools_page(request):
        """The public list of every tool, grouped by category (#1291).

        A customer asked on a call where he could see what his AI can do. There
        was no answer: the landing page badge said "100+ tools" and linked
        nowhere, no page anywhere named a single tool, and the two surfaces that
        DO produce a list are both gated (the ``tallyfy://tools`` MCP resource
        needs a session, ``GET /api/tool-names`` needs ``X-Internal-Key``).

        Built at request time from the live registry. Nothing here is a
        committed list and no count is written down, which is the point: a
        hand-maintained one is what put "110 tools across 15 categories" in
        front of directory reviewers while the server served 108 across 14.
        """
        host = request.headers.get("host", "")
        return HTMLResponse(_render_tools_page_for_host(host))

    @mcp.custom_route("/favicon.ico", methods=["GET"])
    async def favicon(request):
        # Browsers, Claude's connector UI, and Google show a generic globe for
        # mcp.tallyfy.com unless /favicon.ico resolves. Redirect to the canonical
        # Tallyfy icon so the server shows the Tallyfy logo in directory listings.
        return RedirectResponse("https://tallyfy.com/favicon.ico", status_code=301)


_GCP_BANNER = """
    <div class="gcp-banner" role="note">
        <strong>Google Cloud Run mirror.</strong>
        This endpoint (<code>mcp-gcp.tallyfy.com</code>) is the Tier-1 mirror for
        <strong>Google Gemini Enterprise</strong> deployments. Same tools, same OAuth.
        <a href="https://tallyfy.com/products/pro/integrations/mcp-server/google-gemini/">Gemini setup guide &rarr;</a>
    </div>
"""


_PROD_ENDPOINT = "https://mcp.tallyfy.com/"
_STAGING_ENDPOINT = "https://staging.mcp.tallyfy.com/"

# Every label a deployment can carry. `_badge` picks one from the deployment's
# environment, so the page says what /health says.
_PROD_BADGE = (
    '<span class="badge"><span class="dot"></span>'
    "Production &middot; live now</span>"
)
_STAGING_BADGE = (
    '<span class="badge"><span class="dot"></span>'
    "Staging &middot; for testing, not for production use</span>"
)
_TEST_BADGE = (
    '<span class="badge"><span class="dot"></span>'
    "Not production &middot; for testing only</span>"
)

_STAGING_NOTE = """
    <div class="gcp-banner" role="note">
        <strong>This is the staging server.</strong>
        It runs the next release and its data is test data. Point a real AI client at
        <code>mcp.tallyfy.com</code> instead. Use this one only to try a change before
        it ships.
    </div>
"""

# For any other deployment that is not production. It says less than the staging
# note on purpose: nothing here knows what such a server is running.
_TEST_NOTE = """
    <div class="gcp-banner" role="note">
        <strong>This is a test server.</strong>
        Its data is test data. Point a real AI client at
        <code>mcp.tallyfy.com</code> instead.
    </div>
"""


def _badge(environment: str) -> str:
    """The label for this deployment, from its environment and never its host.

    A check on the Host header could not match `dev.`, so that host called itself
    production while its own /health said staging (#1148). Only the production
    environment earns the production badge: an unset or unrecognized environment
    gets the test badge, because claiming production is the mistake that hurts.
    """
    if environment == "production":
        return _PROD_BADGE
    if environment == "staging":
        return _STAGING_BADGE
    return _TEST_BADGE


def _advertised_endpoint(host: str | None, environment: str) -> str:
    """The endpoint to print: the host being served, when it is on the allowlist.

    The Host header is caller input and this page is public, so it can only select
    a name already in MCP_ALLOWED_HOSTS. Nothing from an unlisted host reaches the
    page. The port is stripped because a Host header may carry one.

    An unlisted host falls back to the deployment's own environment, so a staging
    server never hands out production. The Cloud Run mirror is unlisted and takes
    the production endpoint this way.
    """
    hostname = (host or "").lower().split(":")[0]
    if hostname in MCP_ALLOWED_HOSTS:
        return f"https://{hostname}/"
    return _STAGING_ENDPOINT if environment == "staging" else _PROD_ENDPOINT


def _environment_note(environment: str, endpoint: str) -> str:
    """The note under the header. Production has none."""
    if environment == "production":
        return ""
    if environment == "staging" and endpoint == _STAGING_ENDPOINT:
        return _STAGING_NOTE
    return _TEST_NOTE


def _render_landing_for_host(host: str) -> str:
    """Render the landing HTML for the host that asked for it.

    Every substitution is ``str.replace`` and never ``str.format``: the template
    is full of literal CSS braces, so formatting it would raise.

    The staging arm exists because this page told visitors to connect to
    PRODUCTION while badging itself "Production, live now". It was byte-identical
    to the production page and contained the word "staging" zero times, so
    somebody sent a staging link to check a connector would copy the endpoint off
    the page and point a real client at production.

    The label and the note follow the deployment's environment and the endpoint
    follows the host, so every allowlisted host names itself (#1148).
    """
    environment = _environment_label()
    endpoint = _advertised_endpoint(host, environment)
    banner = (
        _GCP_BANNER
        if "mcp-gcp" in (host or "").lower()
        else _environment_note(environment, endpoint)
    )
    html = _LANDING_HTML.replace("{GEMINI_BANNER}", banner)
    html = html.replace("{MCP_ENDPOINT}", endpoint)
    html = html.replace("{ENV_BADGE}", _badge(environment))
    html = html.replace("{TOOL_COUNT}", str(_total_tools()))
    html = html.replace("{PROTOCOL_VERSION}", _served_protocol_version())
    return html


def _served_protocol_version() -> str:
    """The protocol revision the copy-paste example sends, read from the SDK.

    The example hardcoded ``2025-06-18`` and went stale when the FastMCP 4
    upgrade (#1236) moved us to the next revision, and under that revision a
    wrong version is a 400 rather than something ignored (#1240). Reading it
    from the SDK moves the example with the pin rather than with a hand edit.
    """
    from mcp.types import LATEST_PROTOCOL_VERSION

    return LATEST_PROTOCOL_VERSION


def _total_tools() -> int:
    """The live tool count, derived from what the modules register.

    Imported inside the function, not at module scope: ``routes.capabilities``
    imports ``routes.oauth``, and this module is imported by ``server.py``
    before the routes exist. A module-scope import here is an import cycle.
    """
    from routes.capabilities import category_breakdown

    return sum(count for _, count, _ in category_breakdown())


def _escape(value: str) -> str:
    """Minimal HTML escape for text taken from a tool description.

    Descriptions are ours rather than a caller's, so this is not a security
    boundary, but several of them legitimately contain ``<`` and ``&`` (the
    variable markup from #1292 among them) and an unescaped one would break the
    page it is being listed on.
    """
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def _render_tools_page_for_host(host: str) -> str:
    """Render the public tool list for the host that asked for it.

    Every number and every name is derived at request time. There is no
    committed list and no hardcoded count anywhere in this function, which is
    the whole requirement: the alternative has already gone wrong twice in this
    repo, once advertising 110 tools across 15 categories against a server
    serving 108 across 14, and once leaving ``server/CLAUDE.md`` claiming
    Automation had 6 tools when it had 8.
    """
    from routes.capabilities import category_tools

    categories = category_tools()
    total = sum(len(tools) for _, tools, _ in categories)

    sections = []
    for label, tools, description in categories:
        rows = "\n".join(
            "                <tr><td><code>{name}</code></td><td>{summary}</td></tr>".format(
                name=_escape(name), summary=_escape(summary)
            )
            for name, summary in tools
        )
        if not rows:
            # A category whose tools have all gone is reported rather than
            # silently omitted: an empty section is a visible defect, a missing
            # one reads as a category that never existed.
            rows = (
                '                <tr><td colspan="2"><em>No tools are registered '
                "in this category.</em></td></tr>"
            )
        noun = "tool" if len(tools) == 1 else "tools"
        sections.append(
            f"""    <h2 id="{_escape(label.lower().replace(' ', '-'))}">{_escape(label)}"""
            f""" <span class="count">{len(tools)} {noun}</span></h2>
    <p class="cat-desc">{_escape(description)}</p>
    <table>
        <thead><tr><th>Tool</th><th>What it does</th></tr></thead>
        <tbody>
{rows}
        </tbody>
    </table>
"""
        )

    environment = _environment_label()
    html = _TOOLS_HTML.replace("{SECTIONS}", "\n".join(sections))
    html = html.replace("{TOOL_COUNT}", str(total))
    html = html.replace("{CATEGORY_COUNT}", str(len(categories)))
    html = html.replace("{MCP_ENDPOINT}", _advertised_endpoint(host, environment))
    html = html.replace("{ENV_BADGE}", _badge(environment))
    return html


_LANDING_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Tallyfy MCP Server: Workflow Automation for AI Assistants</title>
    <meta name="description" content="Run your operations from your AI assistant. The Tallyfy MCP server exposes {TOOL_COUNT} tools for workflow automation across Claude, ChatGPT, Cursor, and more.">
    <meta property="og:title" content="Tallyfy MCP Server">
    <meta property="og:description" content="Workflow automation for AI assistants. Connect Tallyfy to Claude, ChatGPT, Cursor, and any MCP-compatible client.">
    <meta property="og:image" content="https://tallyfy.com/brand/v2/tallyfy-card-default-v2.png">
    <meta property="og:type" content="website">
    <meta property="og:url" content="{MCP_ENDPOINT}">
    <link rel="icon" href="https://tallyfy.com/brand/v1/tallyfy-favicon-v1.ico" sizes="32x32">
    <link rel="icon" href="https://tallyfy.com/brand/v1/tallyfy-icon-v1.svg" type="image/svg+xml">
    <link rel="apple-touch-icon" href="https://tallyfy.com/brand/v1/tallyfy-touch-180-v1.png">
    """ + font_links() + """
    <style>""" + page_style() + """
        .container { max-width: calc(var(--measure) + 2 * var(--side)); margin: 0 auto; padding: 48px var(--side) 96px; }
        /* the text keeps one column: a paragraph takes its heading's left edge and width */
        h1, h2, .lead, p, ul { max-width: var(--measure-text); }
        /* smaller text keeps the same left edge and the same count of characters a line */
        .gcp-banner, .carousel-hint { max-width: var(--measure-small); }
        h1 { margin-bottom: 24px; }
        .lead { font-size: var(--lead-size); line-height: 1.55; margin-bottom: 64px; }
        h2 { margin-top: 64px; margin-bottom: 20px; }
        p { margin-bottom: 16px; }
        ul { padding-left: 1.25em; margin-bottom: 16px; }
        li { margin-bottom: 8px; }
        li::marker { color: var(--ink-soft); }
        .gcp-banner { margin-bottom: 32px; }
        pre { margin-bottom: 0; }
        .endpoint {
            display: block;
            font-size: var(--endpoint-size);
            line-height: 1.5;
            color: var(--cream);
            background: var(--night);
            border-radius: var(--radius-box);
            padding: 24px;
            word-break: break-all;
        }
        .badges { display: flex; flex-wrap: wrap; align-items: center; gap: 12px 24px; }
        /* the prompts: one sheet with a hairline edge, grouped by space inside it */
        .prompts {
            list-style: none;
            padding: 12px 0;
            margin-bottom: 24px;
            background: var(--sheet);
            border: var(--line) solid var(--hair);
            border-radius: var(--radius-box);
        }
        .prompts li { margin: 0; padding: 12px 24px; line-height: 1.5; text-wrap: pretty; }
        /* two cards a row, so each card's words run more than 45 characters a line; one on a phone */
        .clients {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 16px;
        }
        .client {
            background: var(--sheet);
            border: var(--line) solid var(--hair);
            border-radius: var(--radius-box);
            padding: 24px;
        }
        .client h4 { font-size: var(--text-size); margin-bottom: 8px; }
        .client p { font-size: var(--small-size); line-height: 1.55; color: var(--ink-soft); margin: 0; }
        .client a { white-space: nowrap; }
        .carousel {
            position: relative;
            margin: 16px calc(-1 * var(--side)) 0;
            padding: 0 var(--side);
        }
        .carousel-track {
            display: flex;
            gap: 16px;
            overflow-x: auto;
            scroll-snap-type: x mandatory;
            scroll-behavior: smooth;
            scrollbar-width: thin;
            scrollbar-color: var(--edge) transparent;
            padding-bottom: 12px;
            /* each slide is as tall as its own picture and caption, with no empty sheet under it */
            align-items: flex-start;
        }
        .carousel-track::-webkit-scrollbar { height: 8px; }
        .carousel-track::-webkit-scrollbar-track { background: transparent; }
        .carousel-track::-webkit-scrollbar-thumb { background: var(--edge); border-radius: var(--radius-thumb); }
        /* a slide is one sheet with one hairline edge; the picture fills its top inside that edge */
        .carousel-slide {
            flex: 0 0 88%;
            max-width: 720px;
            scroll-snap-align: start;
            display: block;
            border: var(--line) solid var(--hair);
            border-radius: var(--radius-panel);
            overflow: hidden;
            background: var(--sheet);
        }
        .carousel-slide img {
            display: block;
            width: 100%;
            height: auto;
            background: var(--band);
            pointer-events: none;
            user-select: none;
        }
        .carousel-slide .caption {
            padding: 24px;
            font-size: var(--small-size);
            line-height: 1.55;
            color: var(--ink-soft);
            border-top: var(--line) solid var(--hair);
            text-wrap: pretty;
        }
        .carousel-slide .caption strong {
            display: block;
            font-family: var(--heading);
            font-weight: var(--strong-weight);
            line-height: var(--subhead-line);
            color: var(--ink);
            font-size: var(--text-size);
            margin-bottom: 4px;
        }
        .carousel-hint {
            font-size: var(--tiny-size);
            color: var(--ink-soft);
            margin-bottom: 8px;
            text-wrap: pretty;
        }
        /* the arrows are a utility: soft words at rest, the sheet behind them on hover */
        .carousel-nav {
            display: flex;
            gap: 12px;
            justify-content: flex-end;
            margin-top: 8px;
        }
        .carousel-nav button {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            padding: 12px 20px;
            line-height: 1;
            border: 0;
            background: transparent;
            border-radius: var(--radius-control);
            color: var(--ink-soft);
            font-size: var(--arrow-size);
            font-weight: var(--medium-weight);
            cursor: pointer;
            font-family: inherit;
            transition: background-color 0.15s, transform 0.08s;
        }
        .carousel-nav button:hover { background: var(--sheet); color: var(--ink); }
        .carousel-nav button:active { transform: translateY(1px); }
        @media (min-width: 720px) {
            .carousel-slide { flex: 0 0 75%; }
        }
        @media (max-width: 639px) {
            .container { padding-top: 32px; padding-bottom: 64px; }
            .lead { font-size: var(--lead-size-phone); margin-bottom: 48px; }
            h2 { margin-top: 48px; margin-bottom: 16px; }
            .endpoint { font-size: var(--small-size); padding: 16px; }
            .prompts li { padding: 12px 16px; }
            .clients { grid-template-columns: minmax(0, 1fr); }
            .client, .carousel-slide .caption { padding: 16px; }
            .carousel-slide { flex: 0 0 92%; }
        }
    </style>
</head>
<body>

<div class="container">

    <header>
        """ + LOGO_SVG + """
        <div class="brand">Tallyfy MCP Server <span>&middot; for AI assistants</span></div>
    </header>

    {GEMINI_BANNER}

    <h1>Run your operations from your AI assistant.</h1>

    <p class="lead">
        Launch workflows, complete tasks, manage approvals, and update templates in
        <a href="https://tallyfy.com/">Tallyfy</a>, all from natural conversation
        with Claude, ChatGPT, Cursor, or any MCP-compatible AI client.
    </p>

    <h2 style="margin-top: 12px;">Try these once connected</h2>
    <ul class="prompts">
        <li>&ldquo;Turn this SOP document into a runnable Tallyfy template&rdquo;</li>
        <li>&ldquo;Launch our client-onboarding process for Acme Corp&rdquo;</li>
        <li>&ldquo;What did my team complete this week?&rdquo;</li>
        <li>&ldquo;Build a process for handling customer refunds and test it with me&rdquo;</li>
        <li>&ldquo;Ask 8 people to confirm their off-site attendance by Friday and track who has answered&rdquo;</li>
    </ul>

    <div class="badges">
        {ENV_BADGE}
        <a class="badge" href="https://registry.modelcontextprotocol.io/?q=tallyfy" target="_blank" rel="noopener">Listed on the Official MCP Registry</a>
        <a class="badge" href="/tools">{TOOL_COUNT} tools &middot; see the list</a>
        <span class="badge">Secure OAuth sign-in</span>
    </div>

    <h2>Endpoint</h2>
    <code class="endpoint">{MCP_ENDPOINT}</code>

    <h2>Connect from your AI client</h2>

    <div class="clients">
        <div class="client">
            <h4>Claude Desktop &middot; claude.ai &middot; Claude Code</h4>
            <p>Add as a remote connector. <a href="https://tallyfy.com/products/pro/integrations/mcp-server/claude-anthropic/">Setup guide &rarr;</a></p>
        </div>
        <div class="client">
            <h4>ChatGPT &middot; OpenAI Apps</h4>
            <p>Custom connector or installed app. <a href="https://tallyfy.com/products/pro/integrations/mcp-server/openai-chatgpt/">Setup guide &rarr;</a></p>
        </div>
        <div class="client">
            <h4>Cursor &middot; Cline &middot; Continue</h4>
            <p>Add via standard MCP server config. <a href="https://tallyfy.com/products/pro/integrations/mcp-server/">Docs &rarr;</a></p>
        </div>
        <div class="client">
            <h4>Google Gemini CLI &middot; Gemini Enterprise</h4>
            <p>Configure as a custom MCP data store. <a href="https://tallyfy.com/products/pro/integrations/mcp-server/google-gemini/">Setup guide &rarr;</a></p>
        </div>
        <div class="client">
            <h4>Microsoft Copilot Studio</h4>
            <p>Connector wizard with OAuth 2.1. <a href="https://tallyfy.com/products/pro/integrations/mcp-server/microsoft-copilot-studio/">Setup guide &rarr;</a></p>
        </div>
        <div class="client">
            <h4>MCP Inspector &middot; CLI tools</h4>
            <p>Use the standard streamable-http transport.</p>
        </div>
    </div>

    <h2>What it looks like in Claude</h2>

    <p class="carousel-hint">Real screenshots from claude.ai with the Tallyfy connector active. Use the arrows below or swipe to see all four.</p>

    <div class="carousel">
        <div class="carousel-track" id="carousel-track" tabindex="0" role="region" aria-label="Tallyfy MCP screenshots in Claude">
            <div class="carousel-slide">
                <img src="https://screenshots.tallyfy.com/tallyfy/pro/mcp-claude-template-creation.png" alt="Claude creating a 7-step Business Trip Request template in Tallyfy with 5 automation rules matching a flowchart" loading="lazy" />
                <div class="caption">
                    <strong>Build a workflow from a flowchart</strong>
                    Claude turns a dropped diagram into a 7-step template with 5 automation rules.
                </div>
            </div>
            <div class="carousel-slide">
                <img src="https://screenshots.tallyfy.com/tallyfy/pro/mcp-claude-clarifying-questions.png" alt="Claude using ask_user_question to clarify scope before querying pending tasks - Tallyfy connector shown as Connected" loading="lazy" />
                <div class="caption">
                    <strong>Confirm scope before pulling data</strong>
                    The <code>ask_user_question</code> tool clarifies ambiguous requests before any tools fire.
                </div>
            </div>
            <div class="carousel-slide">
                <img src="https://screenshots.tallyfy.com/tallyfy/pro/mcp-claude-process-review.png" alt="Claude reviewing a Client Onboarding process and confirming scope via a four-option ranked picker" loading="lazy" />
                <div class="caption">
                    <strong>Review an existing process</strong>
                    Claude uses <code>ask_user_to_rank</code> to pick suggest-only, edit-on-approval, or direct edits.
                </div>
            </div>
            <div class="carousel-slide">
                <img src="https://screenshots.tallyfy.com/tallyfy/pro/mcp-claude-overdue-analysis.png" alt="Claude chaining get_me, get_my_tasks, and counting with a progress sidebar showing 822 open tasks - 805 overdue and 17 auto-skipped" loading="lazy" />
                <div class="caption">
                    <strong>Multi-tool analysis with progress tracking</strong>
                    Claude chains <code>get_me</code>, <code>get_my_tasks</code>, plus counting and verification.
                </div>
            </div>
        </div>
        <div class="carousel-nav">
            <button type="button" aria-label="Previous screenshot" onclick="(function(t){t.scrollBy({left:-(t.querySelector('.carousel-slide').getBoundingClientRect().width+16),behavior:'smooth'})})(document.getElementById('carousel-track'))">&larr;</button>
            <button type="button" aria-label="Next screenshot" onclick="(function(t){t.scrollBy({left:(t.querySelector('.carousel-slide').getBoundingClientRect().width+16),behavior:'smooth'})})(document.getElementById('carousel-track'))">&rarr;</button>
        </div>
    </div>

    <h2>Try it from the command line</h2>

    <p>You'll need an OAuth-issued JWT token from <a href="https://go.tallyfy.com/">go.tallyfy.com</a>.
    List the tools. No session is needed: the <code>MCP-Protocol-Version</code> and
    <code>Mcp-Method</code> headers must match the body, or the server answers 400:</p>

    <pre><code>JWT="&lt;your token&gt;"
ORG="&lt;your org id&gt;"

curl -X POST {MCP_ENDPOINT} \\
  -H "Authorization: Bearer $JWT" \\
  -H "X-Tallyfy-Org-Id: $ORG" \\
  -H "Content-Type: application/json" \\
  -H "Accept: application/json, text/event-stream" \\
  -H "MCP-Protocol-Version: {PROTOCOL_VERSION}" \\
  -H "Mcp-Method: tools/list" \\
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list",
       "params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"{PROTOCOL_VERSION}",
                          "io.modelcontextprotocol/clientCapabilities":{}}}}'</code></pre>

    <h2>Authentication</h2>
    <p>OAuth 2.1 with Dynamic Client Registration (DCR), PKCE S256, and RS256-signed JWTs.
    Discovery metadata is exposed at:</p>
    <ul>
        <li><a href="/.well-known/oauth-protected-resource"><code>/.well-known/oauth-protected-resource</code></a></li>
        <li><a href="/.well-known/oauth-authorization-server"><code>/.well-known/oauth-authorization-server</code></a></li>
        <li><a href="/.well-known/jwks.json"><code>/.well-known/jwks.json</code></a></li>
    </ul>

    <h2>Status</h2>
    <p>
        Server health: <a href="/health"><code>/health</code></a> &middot;
        Privacy: <a href="/privacy"><code>/privacy</code></a> &middot;
        <a href="https://tallyfy.com/products/pro/integrations/mcp-server/">Documentation</a>
    </p>

    <div class="footer-links">
        <a href="https://tallyfy.com/products/pro/integrations/mcp-server/">Product docs</a>
        <a href="https://tallyfy.com/legal/privacy-policy/">Privacy policy</a>
        <a href="https://tallyfy.com/legal/">Terms</a>
        <a href="mailto:support@tallyfy.com">Support</a>
        <a href="https://tallyfy.com/">tallyfy.com</a>
    </div>

</div>

</body>
</html>
"""


# The tool list page. Deliberately a separate template rather than a variant of
# the landing one: this page is a long table and needs its own styling, and
# threading a "mode" flag through _render_landing_for_host would make one
# template answer two questions.
#
# Its values, shared rules, font links and logo come from routes/page_look.py,
# the same as the landing page's and the privacy page's, joined into the literal
# when this module loads (tallyfy/work-queue#5229). Until then each page carried
# its own copy, and the copies had drifted (two different logos and three
# title sizes). Only this page's own layout rules stay in the template below.
_TOOLS_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Tallyfy MCP Server: the full tool list</title>
    <meta name="description" content="Every tool the Tallyfy MCP server exposes to an AI assistant, grouped by category. Generated from the running server.">
    <meta property="og:title" content="Tallyfy MCP Server: the full tool list">
    <meta property="og:description" content="Every tool the Tallyfy MCP server exposes to an AI assistant, grouped by category.">
    <meta property="og:image" content="https://tallyfy.com/brand/v2/tallyfy-card-default-v2.png">
    <meta property="og:type" content="website">
    <meta property="og:url" content="{MCP_ENDPOINT}tools">
    <link rel="icon" href="https://tallyfy.com/brand/v1/tallyfy-favicon-v1.ico" sizes="32x32">
    <link rel="icon" href="https://tallyfy.com/brand/v1/tallyfy-icon-v1.svg" type="image/svg+xml">
    <link rel="apple-touch-icon" href="https://tallyfy.com/brand/v1/tallyfy-touch-180-v1.png">
    """ + font_links() + """
    <style>""" + page_style() + """
        .container { max-width: calc(var(--measure-table) + 2 * var(--side)); margin: 0 auto; padding: 48px var(--side) 96px; }
        h1, .lead { max-width: var(--measure-text); }
        .cat-desc, .note { max-width: var(--measure-small); }
        h1 { margin-bottom: 24px; }
        .lead { font-size: var(--lead-size); line-height: 1.55; margin-bottom: 32px; }
        h2 { margin-top: 64px; margin-bottom: 8px; scroll-margin-top: 16px; }
        h2 .count {
            font-family: var(--body);
            font-size: var(--tiny-size);
            font-weight: var(--medium-weight);
            letter-spacing: 0;
            color: var(--ink-soft);
            margin-left: 8px;
        }
        .cat-desc { color: var(--ink-soft); font-size: var(--small-size); margin-bottom: 16px; }
        table { font-size: var(--small-size); }
        th, td { line-height: 1.55; }
        td:first-child { width: 280px; }
        td code { font-size: var(--mono-size); }
        .badges { display: flex; flex-wrap: wrap; align-items: center; gap: 12px 24px; }
        .toc { margin: 0 0 12px; padding: 0; list-style: none;
               display: flex; flex-wrap: wrap; gap: 12px 24px; font-size: var(--small-size); }
        .note { margin-top: 32px; }
        @media (max-width: 639px) {
            .container { padding-top: 32px; padding-bottom: 64px; }
            .lead { font-size: var(--lead-size-phone); }
            h2 { margin-top: 48px; }
            /* each tool as one row: its name over its description, 14px from the row's hairlines
               and 20px from the table's sides, with 8px between the two */
            table, thead, tbody, tr, th, td { display: block; }
            thead tr { display: flex; border-bottom: var(--line) solid var(--hair); }
            th { border-bottom: 0; }
            tbody tr { border-bottom: var(--line) solid var(--hair); }
            tbody tr:last-child { border-bottom: 0; }
            td { border-bottom: 0; }
            td:first-child { width: auto; padding-bottom: 4px; }
            /* a long path in a description breaks rather than pushing the page sideways */
            td { overflow-wrap: anywhere; }
            td + td { padding-top: 4px; }
        }
    </style>
</head>
<body>

<div class="container">

    <header>
        """ + LOGO_SVG + """
        <div class="brand">Tallyfy <span>MCP Server</span></div>
    </header>

    <h1>Every tool, in full</h1>
    <p class="lead">
        These are the {TOOL_COUNT} tools this server gives an AI assistant, across
        {CATEGORY_COUNT} categories. Your AI can call any of them on your behalf,
        limited by your own Tallyfy permissions and by the scopes you approve when
        you connect.
    </p>

    <div class="badges">
        {ENV_BADGE}
        <a class="badge" href="/info">About this server</a>
        <a class="badge" href="https://registry.modelcontextprotocol.io/?q=tallyfy" target="_blank" rel="noopener">Listed on the Official MCP Registry</a>
    </div>

    <div class="note">
        This page is generated by the server you are reading it from, so it is
        always what that server actually exposes. Nothing here is a maintained
        list. Connect at <code>{MCP_ENDPOINT}</code>.
    </div>

{SECTIONS}

    <div class="footer-links">
        <a href="/info">About this server</a>
        <a href="https://tallyfy.com/products/pro/integrations/mcp-server/">Product docs</a>
        <a href="https://tallyfy.com/legal/privacy-policy/">Privacy policy</a>
        <a href="mailto:support@tallyfy.com">Support</a>
        <a href="https://tallyfy.com/">tallyfy.com</a>
    </div>

</div>

</body>
</html>
"""
