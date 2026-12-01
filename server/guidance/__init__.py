"""The guidance Tallyfy's AI gives, kept in one place (tallyfy/mcp#1850).

Two chat surfaces read it, and one set of documents:

- ``server``: the instructions every external MCP client (Claude, ChatGPT, Cursor)
  gets in its ``initialize`` reply. ``constants.INSTRUCTIONS_TEMPLATE`` is
  ``server_instructions()`` below, built from every block tagged ``server``.
- ``host``: the in-app chat's system prompt, ``host/client/prompts.py``. The chat
  host's image is built from ``host/`` only, so it cannot read this folder.
  ``scripts/render_shared_guidance.py`` copies the blocks tagged ``host`` into
  ``host/client/shared_guidance.py``, and a test fails when that copy is stale.
- ``docs``: the product summary that README.md and the public mirror's README and
  CLAUDE.md carry between ``product-summary`` markers, rendered by the same script.

A block has one body, the same bytes on every surface that carries it. Only the
heading differs, because each surface has its own style: the server writes
markdown headings and the chat writes capitalised labels. A block tagged for one
surface exists only where the two really behave differently, such as the confirm
rule, which only the in-app chat can show as a dialog (tallyfy/mcp#1241).

Change guidance here, then run ``python3 scripts/render_shared_guidance.py``.
"""

from __future__ import annotations

from dataclasses import dataclass

SERVER = "server"
HOST = "host"
DOCS = "docs"
SURFACES = frozenset({SERVER, HOST, DOCS})


@dataclass(frozen=True)
class Block:
    """One named piece of guidance and the surfaces that carry it.

    ``server_heading`` is a full markdown heading line (``## ...``) or None, and
    ``host_heading`` is the chat's label line (``SOMETHING:``) or None. The body
    never repeats the heading, so it can be compared byte for byte across
    surfaces.
    """

    name: str
    surfaces: frozenset
    body: str
    server_heading: str | None = None
    host_heading: str | None = None

    def render(self, surface: str) -> str:
        """The block as ``surface`` shows it: its heading, then its body."""
        if surface == SERVER and self.server_heading:
            return f"{self.server_heading}\n\n{self.body}"
        if surface == HOST and self.host_heading:
            return f"{self.host_heading}\n{self.body}"
        return self.body


def blocks_for(surface: str) -> list[Block]:
    """Every block ``surface`` carries, in the server's reading order."""
    from guidance.blocks import BLOCKS

    if surface not in SURFACES:
        raise ValueError(f"unknown surface {surface!r}; expected one of {sorted(SURFACES)}")
    return [b for b in BLOCKS if surface in b.surfaces]


def block(name: str) -> Block:
    """The block called ``name``. A KeyError names the blocks that exist."""
    from guidance.blocks import BLOCKS

    for b in BLOCKS:
        if b.name == name:
            return b
    raise KeyError(f"no guidance block {name!r}; blocks are {[b.name for b in BLOCKS]}")


def server_instructions() -> str:
    """The server's instructions template, ``{tool_count}`` still unfilled.

    ``server.py`` formats it at startup, so a literal brace anywhere in a server
    block would crash the server; the tests refuse one.
    """
    return "\n\n".join(b.render(SERVER) for b in blocks_for(SERVER)) + "\n"
