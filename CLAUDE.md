# CLAUDE.md for tallyfy/mcp-public

## This repository is an automatically generated, read-only mirror

The code here is a **sanitized, server-only snapshot** of Tallyfy's MCP server. The canonical source is maintained in a private Tallyfy repository. On every production release, a GitHub Actions workflow assembles an allowlisted subset of the private repo, runs fail-closed secret/internal-pattern scans, and force-syncs the result here.

**Do not edit files in this repo directly.** Any change is overwritten on the next sync. There is no value in opening a pull request against this mirror; it cannot be merged upstream from here.

- To change the **server code**, edit it in the private source repo.
- To change these **public docs** (this file or `README.md`), edit `public-mirror/CLAUDE.public.md` / `public-mirror/README.public.md` in the private repo. They are overlaid into this mirror at publish time.

## What is and is not here

Published: the MCP server itself (`server/`: tools, routes, middleware, utils), `server.json`, `LICENSE`, `architecture.mmd`, this `README.md`/`CLAUDE.md`, and `.env.example`.

Deliberately not published (kept private): hosting/WebSocket layer, monitoring and alerting, deployment workflows, internal runbooks, and any infrastructure identifiers. This mirror is the **source you can read and run**, not the infrastructure that runs the managed endpoint.

## What the server is

<!-- product-summary:start -->
The official [Model Context Protocol](https://modelcontextprotocol.io) server for
**[Tallyfy](https://tallyfy.com)**, the workflow and process automation platform. It lets
any MCP-capable AI assistant run your operations: create and track tasks, launch and
advance processes, read and edit templates, fill form fields, manage people and groups,
and search across your organization, all through your own authenticated Tallyfy account.

Every tool, grouped by area with the live count, is listed at
https://mcp.tallyfy.com/tools. The AI chat inside Tallyfy uses the same tools and the
same guidance, which is written once, in `server/guidance/`.
<!-- product-summary:end -->

## Using the server

- Hosted endpoint: `https://mcp.tallyfy.com/` (streamable HTTP, OAuth against a Tallyfy account).
- Run locally: see `README.md` (Docker, or Python 3.13 and `server/requirements.txt`).
- Tools: listed with their live count at https://mcp.tallyfy.com/tools, scoped to the authenticated user. Most call the public Tallyfy API as that user. `search_product_docs` reads the public docs search index (no credentials, no org data), `get_org_context` / `update_org_context` read and write the server-side org memory store, and `validate_template_mapping` and the three `ask_user_*` tools do their work without calling the API.

## Reporting issues

Security issues: **security@tallyfy.com**. Product questions: https://tallyfy.com/contact/.
