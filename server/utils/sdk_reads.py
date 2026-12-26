"""Reading through the SDK: what a read did not carry, and reads that run together.

``read_together`` runs reads that do not need each other's answer at the same
time. The rest is about one rule: None is "not read", never "empty".

From SDK 4.0 (tallyfy/sdk PR #267) a model invents nothing. A key api-v2 did
not send is ``None``, where SDK 3.x filled ``[]``, ``0``, ``False`` or a
default string. api-v2 always sends a template's ``prerun`` and
``automated_actions`` and a step's ``captures``. It sends a template's
``steps`` only when ``with_`` asks for them. For all of these ``None`` means
the read did not carry the key, and reading it as an empty list would report
"this template has no steps" or "no kickoff fields" about a template that has
them (tallyfy/mcp#1545).

``required_list`` is the one place that turns such a ``None`` into a refusal,
so every tool says the same thing and classes it the same way: the answer came
without something the tool needs, which is ``upstream_error``, the class
``utils.fastmcp_errors`` gives the SDK's own ``TallyfyUnexpectedResponseError``.
"""

from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
from typing import Any, Callable, List

from fastmcp.exceptions import ToolError

from constants import SDK_READ_THREADS
from utils.fastmcp_errors import ERROR_CLASS_UPSTREAM_ERROR, tag_error_class


def required_list(value: Any, what: str) -> List[Any]:
    """``value`` as a list, or a ToolError when the read did not carry it.

    ``what`` names the thing for the caller, for example
    ``"the steps of template <id>"``. An empty list is a real answer and is
    returned as it is; only ``None`` (or a value that is not a list) refuses.
    """
    if isinstance(value, (list, tuple)):
        return list(value)
    raise tag_error_class(
        ToolError(
            f"Tallyfy's answer did not include {what}, so this tool cannot tell "
            f"them apart from none at all. Nothing was assumed and nothing was "
            f"changed. Try again."
        ),
        ERROR_CLASS_UPSTREAM_ERROR,
    )


def read_together(*reads: Callable[[], Any]) -> List[Any]:
    """Run reads that do not need each other's answer, and return their answers in order.

    Each read is a function with no arguments, usually a lambda round one SDK
    call. The tools are sync and the SDK sends with ``requests``, so each read
    gets a thread, at most ``SDK_READ_THREADS`` at once, with its own copy of
    the caller's context variables. They may share the ``sdk`` of this tool
    call: it keeps nothing per call on itself. Never keep an ``sdk`` for the
    next tool call, because its token belongs to one user.

    When a read raises, its error is raised here, once every read has ended.
    When several raise it is the first one's, as if they had run one by one.
    """
    if len(reads) < 2:
        return [read() for read in reads]
    with ThreadPoolExecutor(max_workers=min(len(reads), SDK_READ_THREADS)) as pool:
        answers = [pool.submit(copy_context().run, read) for read in reads]
        return [answer.result() for answer in answers]
