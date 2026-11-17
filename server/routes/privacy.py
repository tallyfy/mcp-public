"""
Privacy Policy Route

Serves the privacy policy page for the Tallyfy MCP server.
Required for public registry listings (Anthropic Claude Connectors,
OpenAI ChatGPT Apps, Google Gemini Enterprise, Smithery, MCP Registry).
"""

from starlette.responses import HTMLResponse

from routes.page_look import LOGO_SVG, font_links, page_style


def register_privacy_routes(mcp):
    """Register privacy policy route with the MCP server."""

    @mcp.custom_route("/privacy", methods=["GET"])
    async def privacy_policy(request):
        """Serve the privacy policy page."""
        return HTMLResponse(PRIVACY_HTML)


PRIVACY_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Privacy Policy (Tallyfy MCP Server)</title>
    """ + font_links() + """
    <style>""" + page_style() + """
        body { max-width: calc(var(--measure-text) + 2 * var(--side)); margin: 0 auto; padding: 48px var(--side) 96px; }
        h1 { margin-bottom: 12px; }
        h2 { margin-top: 64px; margin-bottom: 20px; }
        p, li { margin-bottom: 12px; }
        ul { padding-left: 1.25em; margin-bottom: 16px; }
        li::marker { color: var(--ink-soft); }
        .updated { color: var(--ink-soft); font-size: var(--small-size); margin-bottom: 48px; }
        table { margin: 24px 0 32px; font-size: var(--small-size); table-layout: fixed; }
        /* the columns: room enough for each purpose that no cell runs far longer than the others in
           its row; the head's cells set the widths, so each head stands over its own column */
        th:nth-child(1) { width: 22%; }
        th:nth-child(2) { width: 40%; }
        th:nth-child(3) { width: 38%; }
        th, td { line-height: 1.55; }
        .contact {
            background: var(--sheet);
            border: var(--line) solid var(--hair);
            border-radius: var(--radius-box);
            padding: 24px;
            margin-top: 64px;
        }
        .contact ul, .contact li:last-child { margin-bottom: 0; }
        /* each of at most three lines: no word alone on the last */
        .updated, .contact p { text-wrap: pretty; }
        @media (max-width: 639px) {
            body { padding-top: 32px; padding-bottom: 64px; }
            h2 { margin-top: 48px; margin-bottom: 16px; }
            /* each row as one block: its category over its data and its purpose, 14px from the
               row's hairlines and 20px from the table's sides, with 8px between the three */
            table, thead, tbody, tr, th, td { display: block; }
            thead tr { display: flex; flex-wrap: wrap; border-bottom: var(--line) solid var(--hair); }
            th { border-bottom: 0; }
            th:nth-child(n) { width: auto; }
            tbody tr { border-bottom: var(--line) solid var(--hair); }
            tbody tr:last-child { border-bottom: 0; }
            td { border-bottom: 0; padding-top: 4px; padding-bottom: 4px; }
            td:first-child { padding-top: 14px; font-weight: var(--strong-weight); color: var(--ink); }
            td:last-child { padding-bottom: 14px; }
            .contact { padding: 16px; }
        }
    </style>
</head>
<body>

<header>
    """ + LOGO_SVG + """
</header>

<h1>Privacy Policy</h1>
<p class="updated">Tallyfy MCP Server for AI assistants. Last updated: May 2026</p>

<p>This privacy policy explains how the Tallyfy MCP Server ("the Service") collects, uses, and protects your data when accessed through any AI assistant or MCP-compatible client, including Anthropic Claude (desktop and claude.ai), OpenAI ChatGPT, Google Gemini (including Gemini Enterprise), Microsoft Copilot Studio, Cursor, and other tools that speak the Model Context Protocol.</p>

<h2>1. Who We Are</h2>
<p>The Service is operated by <strong>Tallyfy, Inc.</strong> ("Tallyfy", "we", "us"). The Service provides workflow automation tools through the Model Context Protocol (MCP), enabling you to manage tasks, processes, templates, and team members in your Tallyfy organization via your chosen AI assistant.</p>

<p>The MCP endpoint is published at <code>https://mcp.tallyfy.com/</code> (primary) and <code>https://mcp-gcp.tallyfy.com/</code> (Google Cloud Run mirror, used for Google Gemini Enterprise compatibility). Both endpoints route to the same Tallyfy backend with the same authentication and data-handling rules described below.</p>

<h2>2. Data We Collect</h2>
<p>We collect only the minimum data necessary to fulfill your requests:</p>

<table>
    <thead>
        <tr><th>Category</th><th>Data</th><th>Purpose</th></tr>
    </thead>
    <tbody>
        <tr>
            <td>Authentication</td>
            <td>OAuth 2.1 token (JWT)</td>
            <td>Verify your identity and authorize access to your Tallyfy organization</td>
        </tr>
        <tr>
            <td>Organization context</td>
            <td>Organization ID</td>
            <td>Scope requests to your organization's data</td>
        </tr>
        <tr>
            <td>Tool inputs</td>
            <td>Parameters you provide per request (e.g., search queries, task descriptions, email addresses for invitations)</td>
            <td>Execute the specific action you requested</td>
        </tr>
        <tr>
            <td>Server logs</td>
            <td>Request timestamps, tool names, error codes</td>
            <td>Operational monitoring and debugging</td>
        </tr>
        <tr>
            <td>AI session telemetry</td>
            <td>Per-turn metrics: model name, latency, token counts (input/output/cache), tool names invoked, status (ok/error), and short truncated excerpts (up to 200 characters) of your request text and the assistant's response, which are kept for operational monitoring only. Full conversation transcripts are <strong>not</strong> stored.</td>
            <td>Performance monitoring, error diagnosis, usage analytics, and capacity planning</td>
        </tr>
    </tbody>
</table>

<h2>3. Data We Do NOT Collect</h2>
<ul>
    <li>We do <strong>not</strong> store your JWT tokens or credentials on disk (they are held in memory only for the duration of your session)</li>
    <li>We do <strong>not</strong> collect or store full AI conversation transcripts, only short truncated excerpts (max 200 characters per turn) for operational monitoring as described above</li>
    <li>We do <strong>not</strong> collect payment card information, health data, government identifiers, or passwords</li>
    <li>We do <strong>not</strong> collect precise geolocation data</li>
    <li>We do <strong>not</strong> build behavioral profiles or track you across sessions</li>
    <li>We do <strong>not</strong> use your data to train or fine-tune AI models, ours or any third party's</li>
</ul>

<h2>4. How We Use Your Data</h2>
<p>Your data is used exclusively to:</p>
<ul>
    <li><strong>Execute your requests</strong>. Each tool call is forwarded to the Tallyfy API on your behalf using your authenticated session</li>
    <li><strong>Return results</strong>. Responses from Tallyfy are passed back to your connected AI assistant for display; we do not modify, enrich, or aggregate them</li>
    <li><strong>Maintain service reliability</strong>. Server logs (without tokens or personal data) are used for error monitoring and performance</li>
</ul>

<h2>5. Data Sharing</h2>
<p>We share data only with the following recipients, strictly as needed to provide the service:</p>
<ul>
    <li><strong>Tallyfy API</strong> (go.tallyfy.com). Your authenticated requests are forwarded to Tallyfy's API to read/write your organization data</li>
    <li><strong>Your chosen AI assistant provider</strong>. Tool results are returned to the AI assistant as part of the MCP protocol. Depending on the assistant you connect, this may be Anthropic (Claude), OpenAI (ChatGPT), Google (Gemini), Microsoft (Copilot Studio), or another MCP client. Each provider's own privacy policy governs how they handle this data on their side. We do not transmit your data to any AI provider you have not explicitly connected.</li>
    <li><strong>Tallyfy infrastructure</strong>. The MCP server runs on DigitalOcean (primary, US-West region) with a mirror on Google Cloud Run (used only for Gemini Enterprise connections). Tool call logs and AI session telemetry are stored on Tallyfy-operated servers, never on third-party AI providers.</li>
</ul>
<p>We do <strong>not</strong> sell, rent, or share your data with advertisers, data brokers, or any other third parties.</p>

<h2>6. Data Retention</h2>
<ul>
    <li><strong>Authentication tokens</strong>: Held in memory only; discarded when your session ends or times out (60 minutes)</li>
    <li><strong>Server logs</strong>: Retained for up to 30 days for operational purposes, then automatically deleted</li>
    <li><strong>AI session telemetry</strong>: Retained in our self-hosted analytics database with TimescaleDB compression for performance monitoring. Excerpts are truncated to 200 characters at capture time and are accessible only to Tallyfy operations personnel.</li>
    <li><strong>Tool request/response data</strong>: The full request/response payload is not persisted by the MCP Server; only the short telemetry excerpt above is captured. Processed transiently per request.</li>
</ul>

<h2>7. Security</h2>
<ul>
    <li>All connections use HTTPS/TLS encryption in transit</li>
    <li>JWT tokens are validated using RS256 cryptographic signatures</li>
    <li>Credentials are never written to disk or logged</li>
    <li>Per-session isolation ensures no data leakage between users</li>
    <li>OAuth 2.1 with PKCE for secure authentication flows</li>
</ul>

<h2>8. Your Rights and Controls</h2>
<p>You have the following controls over your data:</p>
<ul>
    <li><strong>Disconnect at any time</strong>. Remove the Tallyfy MCP server from your AI assistant's connector / settings to revoke access immediately (for example, Claude Desktop's <em>Connectors</em> panel, ChatGPT's <em>Apps &amp; GPTs</em>, or your client's equivalent)</li>
    <li><strong>Session control</strong>. Your session expires automatically after 60 minutes of inactivity</li>
    <li><strong>Data access and deletion</strong>. Contact us to request access to or deletion of any data we hold about you</li>
    <li><strong>Tallyfy account controls</strong>. Your underlying Tallyfy data is governed by <a href="https://tallyfy.com/legal/privacy-policy/">Tallyfy's privacy policy</a></li>
</ul>

<h2>9. Children's Privacy</h2>
<p>The Service is not directed at children under 13. We do not knowingly collect personal information from children under 13. If you believe we have inadvertently collected such data, please contact us and we will delete it promptly.</p>

<h2>10. Changes to This Policy</h2>
<p>We may update this policy from time to time. Material changes will be reflected in the "Last updated" date above. Continued use of the Service after changes constitutes acceptance of the updated policy.</p>

<div class="contact">
    <h2 style="margin-top: 0;">11. Contact Us</h2>
    <p>If you have questions about this privacy policy or wish to exercise your data rights:</p>
    <ul>
        <li><strong>Email</strong>: <a href="mailto:privacy@tallyfy.com">privacy@tallyfy.com</a></li>
        <li><strong>Website</strong>: <a href="https://tallyfy.com">tallyfy.com</a></li>
    </ul>
</div>

</body>
</html>
"""
