"""Pass a person's question to Tallyfy support, with their yes (tallyfy/mcp#1886).

The ``send_to_support`` tool in ``tools/user_interaction.py`` works in two
calls. The first checks the summary and answers with the exact text and a
confirmation id. The second sends, and only with that id and the same text.
This module holds everything but the tool itself:

* ``summary_problem``: the length cap, and no card number, password or key.
* ``SupportDesk``: the confirmation ids, which are those of
  ``utils.confirmations``, and the limits (one send an hour and
  three a day per person, the same text never twice in a day, and
  ``SENDS_PER_DAY_ALL`` a day for the whole server).
* ``send_ticket``: one POST to the ``api-support`` Worker's ``/v1/tickets``,
  the route the support beacon uses, as the Worker's system caller
  ``tallyfy-mcp`` (``Authorization: System``). It sends nothing until
  ``SUPPORT_SEND_ENABLED`` is on and ``SUPPORT_WORKER_URL`` and
  ``SUPPORT_WORKER_TOKEN`` are both set.

State lives in ``utils.shared_store`` (tallyfy/mcp#1894): Redis when
``REDIS_URL`` is set, so a restart or a deploy no longer clears the pending ids
and the counts, and process memory otherwise.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import httpx

from constants import SUPPORT_SEND_HOLD_SECONDS, SUPPORT_SENDS_PER_DAY_ALL
from utils.confirmations import CHANGED, UNKNOWN, Confirmations
from utils.shared_store import SharedStore, get_store

logger = logging.getLogger(__name__)

TOOL = "send_to_support"
SUPPORT_EMAIL = "support@tallyfy.com"
MIN_CHARS = 20
MAX_CHARS = 4000
HOUR_SECONDS = 3600
DAY_SECONDS = 86400
SENDS_PER_HOUR = 1
SENDS_PER_DAY = 3
# Every person together, per UTC day. Set in constants.py with the other limits.
SENDS_PER_DAY_ALL = SUPPORT_SENDS_PER_DAY_ALL
SEND_TIMEOUT_SECONDS = 15.0
# How long one person's send is held while its ticket is posted. Set in constants.py.
SENDING_SECONDS = SUPPORT_SEND_HOLD_SECONDS

ENV_ENABLED = "SUPPORT_SEND_ENABLED"
ENV_URL = "SUPPORT_WORKER_URL"
ENV_TOKEN = "SUPPORT_WORKER_TOKEN"  # nosec B105 - the name of a variable, not a value
_YES = {"1", "true", "yes", "on"}

# Where a send came from, as the ticket and the logging event say it.
SURFACE_IN_APP = "in_app"
SURFACE_EXTERNAL = "external"
_SURFACE_WORDS = {
    SURFACE_IN_APP: "Tallyfy's own AI chat",
    SURFACE_EXTERNAL: "an AI assistant connected to Tallyfy",
}
# The only errors raised before the request can reach the Worker. Any other error may come after
# the Worker filed the ticket, so it counts as maybe sent, as a timeout does, and a retry cannot
# file a second ticket (review of tallyfy/mcp#1888).
_BEFORE_SENDING = (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout, httpx.UnsupportedProtocol)
CLIENT_MAX_CHARS = 40
# The chat host's thread id, sent on every MCP call of a chat turn (tallyfy/mcp#1904).
# Header names arrive in lower case.
THREAD_HEADER = "x-chat-thread-id"
THREAD_MAX_CHARS = 64

_STORE_DOWN = (f"Support cannot take a message from the chat right now. "
               f"The person can email {SUPPORT_EMAIL} now.")
_DAY_FULL = (f"Support cannot take another message from the chat today. "
             f"The person can email {SUPPORT_EMAIL} now.")
# Why an id from ``utils.confirmations`` does not fit, in this tool's words.
_MISMATCH = {
    UNKNOWN: ("No preview matches this confirmation id. Call send_to_support without "
              "confirmation_id, show the person the text, and send only after their yes."),
    CHANGED: ("This summary is not the text the person saw. Call send_to_support without "
              "confirmation_id to show them the new text first."),
}
_CLIENT_UNSAFE = re.compile(r"[^A-Za-z0-9._ -]")
_THREAD_UNSAFE = re.compile(r"[^A-Za-z0-9_-]")

# 13 or more digits, each pair at most one space or hyphen apart. A card is any span of whole groups
# in such a run that holds 13 to 19 digits, so a card followed by its expiry or code is still one.
_CARD_RUN = re.compile(r"(?<!\d)\d(?:[ -]?\d){12,}(?!\d)")
_SECRETS: Tuple[Tuple[str, "re.Pattern[str]"], ...] = (
    # A value after a colon or equals sign, or after "is" when it holds a digit or symbol, so prose
    # such as "the password is rejected" passes.
    ("a password", re.compile(r"\b(?:password|passwd|passcode|pwd)\s*(?:[:=]\s*\S+|is\s+(?=\S*[\d!@#$%^&*])\S{6,})", re.I)),
    ("an API key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}")),
    ("an access token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("an access token", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{20,}", re.I)),
    ("an access key", re.compile(r"\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|xox[abprs]-[A-Za-z0-9-]{10,})")),
)


def _luhn_ok(digits: str) -> bool:
    total = 0
    for place, char in enumerate(reversed(digits)):
        number = int(char)
        if place % 2:
            number = number * 2 - 9 if number > 4 else number * 2
        total += number
    return total % 10 == 0


def _card_spans(run: str) -> List[str]:
    """Every span of whole digit groups in ``run`` that holds 13 to 19 digits."""
    groups = re.findall(r"\d+", run)
    spans = []
    for start in range(len(groups)):
        digits = ""
        for group in groups[start:]:
            digits += group
            if len(digits) > 19:
                break
            if len(digits) >= 13:
                spans.append(digits)
    return spans


def summary_problem(text: Any) -> Optional[str]:
    """Why this summary cannot go to support, or None when it can."""
    if not isinstance(text, str) or len(text.strip()) < MIN_CHARS:
        return (f"The summary is too short. Write at least {MIN_CHARS} characters saying what the "
                "person wanted, what was tried and what is still wrong.")
    if len(text) > MAX_CHARS:
        return (f"The summary is {len(text)} characters and the limit is {MAX_CHARS}. Shorten it, "
                "and keep any error text and links.")
    for run in _CARD_RUN.findall(text):
        if any(_luhn_ok(digits) for digits in _card_spans(run)):
            return "The summary holds what looks like a card number. Take it out, since support never needs one."
    for what, pattern in _SECRETS:
        if pattern.search(text):
            return f"The summary holds what looks like {what}. Take it out, since support never needs one."
    return None


def _digest(text: str) -> str:
    return hashlib.sha256(text.strip().encode("utf-8")).hexdigest()


def _clock(moment: float) -> str:
    return datetime.fromtimestamp(moment, tz=timezone.utc).strftime("%H:%M UTC")


class SupportDesk:
    """Confirmation ids and send counts, per person, in the shared store.

    With no store given it keeps its own in memory, which is what a test wants.
    """

    def __init__(self, store: Optional[SharedStore] = None) -> None:
        self._store = store or SharedStore()
        self._confirmations = Confirmations(self._store)

    def _sent_today(self, person: str, now: float) -> List[Tuple[float, str]]:
        """This person's sends in the last day, as (time, digest of the text)."""
        rows = (item.split(":", 1) for item in self._store.items(f"support:sent:{person}"))
        return [(float(at), digest) for at, digest in rows if now - float(at) < DAY_SECONDS]

    @staticmethod
    def _day_key(now: float) -> str:
        return f"support:sent-all:{datetime.fromtimestamp(now, tz=timezone.utc):%Y-%m-%d}"

    @staticmethod
    def _sending_key(person: str) -> str:
        return f"support:sending:{person}"

    def limit_problem(self, person: str, text: str, now: float) -> Optional[str]:
        """Why this person cannot send this text now, or None when they can.

        While the shared store is down and on its memory fallback, the earlier
        sends are not there to count, so nothing is sent (tallyfy/mcp#1894).
        """
        sent = self._sent_today(person, now)
        sent_all = int(self._store.get(self._day_key(now)) or 0)
        if self._store.degraded():
            return _STORE_DOWN
        if any(digest == _digest(text) for _, digest in sent):
            return ("This summary already went to support today, and support replies by email. "
                    "Nothing new was sent.")
        # The day first: once it is full, the next hour would name a time that still refuses.
        if len(sent) >= SENDS_PER_DAY:
            return (f"{SENDS_PER_DAY} messages already went to support today. The person can send another "
                    f"after {_clock(min(at for at, _ in sent) + DAY_SECONDS)}, or email {SUPPORT_EMAIL} now.")
        last_hour = [at for at, _ in sent if now - at < HOUR_SECONDS]
        if len(last_hour) >= SENDS_PER_HOUR:
            return (f"A message already went to support in the last hour. The person can send another "
                    f"after {_clock(min(last_hour) + HOUR_SECONDS)}, or email {SUPPORT_EMAIL} now.")
        if sent_all >= SENDS_PER_DAY_ALL:
            return _DAY_FULL
        return None

    def reserve(self, person: str, text: str, now: float) -> Optional[str]:
        """Hold one send for this person and for the day before the ticket is posted, or say why not.

        Each count is raised in one step and then checked, so two sends at the
        same moment cannot both pass a limit (tallyfy/mcp#1894). ``finish``
        keeps the hold as a send or takes it back.
        """
        if self._store.increment(self._sending_key(person), SENDING_SECONDS) > 1:
            self._store.increment(self._sending_key(person), SENDING_SECONDS, by=-1)
            return ("A message from this person is going to support right now. "
                    "Wait for its answer before sending another.")
        problem = self.limit_problem(person, text, now)
        if problem is None:
            sent_all = self._store.increment(self._day_key(now), 2 * DAY_SECONDS)
            if self._store.degraded():
                problem = _STORE_DOWN
            elif sent_all > SENDS_PER_DAY_ALL:
                problem = _DAY_FULL
            if problem:
                self._store.increment(self._day_key(now), 2 * DAY_SECONDS, by=-1)
        if problem:
            self._store.increment(self._sending_key(person), SENDING_SECONDS, by=-1)
        return problem

    def finish(self, person: str, text: str, now: float, *, sent: bool) -> None:
        """End a ``reserve``: keep it as this person's send, or take the day's count back."""
        if sent:
            self._store.append(f"support:sent:{person}", f"{now}:{_digest(text)}", DAY_SECONDS, SENDS_PER_DAY)
        else:
            self._store.increment(self._day_key(now), 2 * DAY_SECONDS, by=-1)
        self._store.increment(self._sending_key(person), SENDING_SECONDS, by=-1)

    def preview(self, person: str, text: str, now: float) -> str:
        """A new confirmation id for this person and this exact text."""
        return self._confirmations.give(TOOL, person, text.strip(), now)

    def take(self, person: str, text: str, confirmation_id: str, now: float) -> Optional[str]:
        """Use up a confirmation id. Why it does not fit, or None when it does.

        An id tried with a different text is used up too, and the refusal
        already asks for a new preview.
        """
        problem = self._confirmations.take(TOOL, person, text.strip(), confirmation_id or "", now)
        return _MISMATCH[problem] if problem else None


DESK = SupportDesk(get_store())


@dataclass(frozen=True)
class SendResult:
    sent: bool
    ticket: Optional[str] = None
    maybe_sent: bool = False
    why: str = ""


def sender_ready() -> bool:
    """True only when the switch is on and the Worker address and token are set."""
    return (os.getenv(ENV_ENABLED, "").strip().lower() in _YES
            and bool(os.getenv(ENV_URL, "").strip()) and bool(os.getenv(ENV_TOKEN, "").strip()))


def surface_of(mcp_scopes: Optional[Tuple[str, ...]]) -> str:
    """``external`` for a token minted for an AI client, ``in_app`` for a Tallyfy sign-in.

    ``mcp_scopes`` is ``utils.auth_context.get_mcp_scopes()``: every OAuth token
    an MCP client holds carries the claim, even one granted nothing (``()``), and
    the in-app chat and the desktop app forward a sign-in token that has none.
    """
    return SURFACE_EXTERNAL if mcp_scopes is not None else SURFACE_IN_APP


def clean_client(value: Any) -> str:
    """The caller's ``X-Client-Type``, kept to safe characters and 40 of them.

    The caller picks this text, so it must not be able to start a new line in the
    ticket and pass itself off as one of the lines the server writes.
    """
    return _CLIENT_UNSAFE.sub("", str(value or ""))[:CLIENT_MAX_CHARS].strip()


def clean_thread_id(value: Any) -> str:
    """The chat host's thread id, kept to letters, digits, ``_`` and ``-``, and 64 of them.

    Like the client name, the caller sends it, so it must not be able to start a
    new line in the ticket.
    """
    return _THREAD_UNSAFE.sub("", str(value or ""))[:THREAD_MAX_CHARS]


def ticket_payload(summary: str, *, email: str, name: str, org_id: str, user_id: str,
                   surface: str = SURFACE_IN_APP, client: str = "", thread_id: str = "") -> Dict[str, Any]:
    """The Worker's ticket body: the person as the customer, the summary as written.

    An in-app ticket names its chat thread, so support can find the conversation;
    an external client has no thread of ours to name.
    """
    first_line = summary.strip().splitlines()[0]
    subject = first_line if len(first_line) <= 80 else first_line[:77].rstrip() + "..."
    client_line = f"\nClient: {client}" if client else ""
    thread_line = f"\nChat thread: {thread_id}" if thread_id and surface == SURFACE_IN_APP else ""
    footer = (f"\n\n--\nSent from {_SURFACE_WORDS[surface]} with the person's yes.{client_line}{thread_line}"
              f"\nOrganization: {org_id}\nUser: {user_id}")
    return {
        "customerEmail": email,
        "customerName": name,
        "subject": f"AI chat: {subject}",
        "body": summary.strip() + footer,
        "orgId": org_id,
        "tags": ["ai-chat"],
    }


def send_ticket(payload: Dict[str, Any]) -> SendResult:
    """One POST to the support Worker. Never raises."""
    if not sender_ready():
        return SendResult(sent=False, why="off")
    url = os.environ[ENV_URL].strip().rstrip("/") + "/v1/tickets"
    # `System` is the scheme the Worker gives a system caller, which may file for a
    # person it names (tallyfy/freescout#241). A Bearer it cannot verify is anonymous.
    headers = {"Authorization": f"System {os.environ[ENV_TOKEN].strip()}"}
    try:
        response = httpx.post(url, json=payload, headers=headers, timeout=SEND_TIMEOUT_SECONDS)
    except _BEFORE_SENDING as exc:
        return SendResult(sent=False, why=type(exc).__name__)
    except httpx.TimeoutException:
        return SendResult(sent=False, maybe_sent=True, why="timeout")
    except httpx.HTTPError as exc:
        # The request may have reached the Worker before this, so it counts as maybe sent.
        return SendResult(sent=False, maybe_sent=True, why=type(exc).__name__)
    if response.status_code not in (200, 201):
        return SendResult(sent=False, why=f"HTTP {response.status_code}")
    try:
        body = response.json()
    except ValueError:
        body = {}
    ticket = (body.get("id") or body.get("number")) if isinstance(body, dict) else None
    return SendResult(sent=True, ticket=str(ticket) if ticket is not None else None)


def not_sent_message(summary: str, maybe: bool) -> str:
    """What the person is told when nothing reached support."""
    first = ("It may not have reached support, so nothing will be sent again from here. "
             if maybe else "It was not sent to support. ")
    return (f"{first}The person can email {SUPPORT_EMAIL} with this text, and a person will reply:\n\n"
            f"{summary.strip()}")
