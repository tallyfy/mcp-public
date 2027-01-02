"""
Lists read only through api-v2's table query routes (tallyfy/mcp#1929).

Members, guests, groups, tags and tasks. Nothing here falls back to a GET list,
unlike the tools in ``utils/query_engine.py``. An error reaches the calling
tool's error handler, after the SDK has retried a 5xx. A member's own tasks are
the exception: ``member_tasks`` falls back like the tools there, unless a cursor
says where to go on.

A query only reads the organization's data. Like any API call it is counted, and
it updates two last visits, at most once a minute: that of the organization, and
that of the calling member. A read with a guest's code updates the guest's in
place of the member's, as GET guest tasks does. Repeating a query does no harm.

Five ways to read, all through a public SDK query method with its ids bound,
such as ``partial(sdk.query_users, org_id)``:

* ``query_listing``: one page of a listing tool, in the same shape as
  ``fetch_single_page``.
* ``list_in_one_answer``: a list without pages, read until the answer is full.
* ``list_in_parts``: a whole list, and a cursor for the rest when the answer is full.
* ``all_rows``: every row that a filter keeps, 100 a call.
* ``rows_by_id`` and ``find_members``: only the rows a caller names, so a lookup
  never reads the whole list.

A page of rows comes in a fixed order. Every sort below ends in the engine's own
tie-breaker, the id.

The ``*_row`` functions map a row back onto the keys the tool returned before,
so a caller sees the same names and value types. What a row no longer has is
listed beside each one.
"""

import hashlib
import json
import re
from functools import partial
from itertools import batched
from typing import (
    Any,
    Callable,
    Dict,
    Iterable,
    Iterator,
    List,
    Optional,
    Sequence,
    Tuple,
    Union,
)

from fastmcp.exceptions import ToolError
from tallyfy.models import (
    GroupQueryRow,
    GuestQueryRow,
    QueryRef,
    TagQueryRow,
    TallyfyError,
    TallyfyUnexpectedResponseError,
    TaskQueryRow,
    UserQueryRow,
)
from tallyfy.query_engine import QUERY_LIST_VALUES_MAX, QUERY_PAGE_SIZE_MAX

from constants import DEFAULT_PAGE_SIZE
from utils.fastmcp_errors import Refusal
from utils.pagination import shape_page
from utils.query_engine import (
    ENGINE_ID,
    QueryEngineUnavailable,
    _query,
    all_of,
    exact_count,
    id_condition,
    member_id,
    page_count,
    read_page,
    ref_member_id,
)
from utils.sdk_serializer import (
    MAX_RESULT_BYTES,
    _encoded_len,
    _largest_prefix_that_fits,
    serialize_dataclass,
)

#: api-v2 ``Limits::FILTER_LEAVES_MAX``: the most conditions one query takes.
QUERY_CONDITIONS_MAX = 50

#: api-v2 ``Limits::TEXT_VALUE_LENGTH_MAX``: the longest text a condition takes.
#: No member's name or email is that long, so a longer one matches nobody.
QUERY_TEXT_MAX = 500

#: The largest id a member can have, a Postgres integer. api-v2 refuses a larger one.
MEMBER_ID_MAX = 2**31 - 1

Row = Dict[str, Any]
Filter = Dict[str, Any]


# ---------------------------------------------------------------------------
# Reading
# ---------------------------------------------------------------------------


def where(column: str, operator: str, value: Any) -> Filter:
    return {"column": column, "operator": operator, "value": value}


def any_of(conditions: Sequence[Filter]) -> Filter:
    """The conditions a row must meet at least one of, as one filter."""
    return conditions[0] if len(conditions) == 1 else {"logic": "or", "filters": list(conditions)}


def cursor_refused() -> ToolError:
    return Refusal(
        "This cursor belongs to another list, sort or filter, or it was changed. Leave 'cursor' out to "
        "start at the first page, then pass each next_cursor on with the other arguments unchanged."
    )


def _mark_of(*listed: Any) -> str:
    """A mark of a list, its sort and its filter, for the cursors of that list."""
    return hashlib.sha256(json.dumps(listed, sort_keys=True).encode()).hexdigest()[:12]


def _open_cursor(cursor: str, mark: str) -> Tuple[int, str]:
    """The number of rows before a ``<rows>.<mark>.<api-v2's cursor>``, and api-v2's own cursor."""
    found = re.fullmatch(rf"(\d{{1,9}})\.{mark}\.(.+)", cursor.strip())
    if found is None:
        raise cursor_refused()
    return int(found[1]), found[2]


def query_listing(
    query: Callable[..., Any],
    *,
    columns: List[str],
    row: Callable[[Any], Row],
    sort: List[Dict[str, str]],
    page: Optional[int],
    page_offset: Optional[int],
    cursor: Optional[str],
    whose: str = "",
    note: Optional[str] = None,
    max_skip: Optional[int] = None,
    **arguments: Any,
) -> Dict[str, Any]:
    """One page of a listing tool's result: ``data``, ``meta``, ``_truncated`` and the ``note`` given here.

    ``meta.total`` is None when api-v2 could not count the rows exactly, and
    then ``meta.has_more`` says whether this page is the last.

    ``cursor`` is the ``meta.next_cursor`` of the answer before, and takes the place of
    ``page`` and ``page_offset``. It holds the number of rows before it, a mark of the
    list, and api-v2's own cursor. The mark is ours because api-v2 takes one guest's
    cursor for another guest's tasks, and would leave out the first of them. ``whose``
    is that guest. ``max_skip`` is that of ``read_page``.

    Rows too long for one answer are cut when the page was asked for by number. After a
    cursor fewer rows are read instead, so api-v2's cursor goes on right behind the last
    row shown, also when rows leave the list before the next call.
    """
    if cursor and page_offset:
        # One kept from a page that was cut would leave out rows of this page.
        raise Refusal("A cursor already holds where to go on. Leave 'page_offset' out and pass the cursor again.")
    mark = _mark_of(whose, sort, arguments)
    before, after, size = ((page or 1) - 1) * DEFAULT_PAGE_SIZE, None, DEFAULT_PAGE_SIZE
    if cursor:
        before, after = _open_cursor(cursor, mark)
    number = before // DEFAULT_PAGE_SIZE + 1

    while True:
        rows, total, following = read_page(
            query, columns=columns, page=number, per_page=size, after=after, max_skip=max_skip, sort=sort, **arguments
        )
        result = shape_page(
            serialize_dataclass([row(r) for r in rows]),
            total=total,
            total_pages=page_count(total, DEFAULT_PAGE_SIZE),
            has_more=following is not None,
            page=number,
            page_offset=page_offset or 0,
            next_cursor=following and f"{before + len(rows)}.{mark}.{following}",
            note=note,
        )
        if after is None or not result["meta"]["truncated"]:
            return result
        size = result["meta"]["returned"]


def _pages(query: Callable[..., Any], **arguments: Any) -> Iterator[Any]:
    """The pages of a query from the first, 100 rows a call. A caller that has enough stops."""
    cursor: Optional[str] = None
    while True:
        result = query(page_size=QUERY_PAGE_SIZE_MAX, cursor=cursor, **arguments)
        yield result
        if not result.meta.has_more:
            return
        if not result.data or result.meta.next_cursor == cursor:
            raise TallyfyUnexpectedResponseError(
                "The table query engine said more rows follow and gave no way to reach them"
            )
        cursor = result.meta.next_cursor
        # The first page has the count, and it stays the same.
        arguments.pop("count", None)


def all_rows(
    query: Callable[..., Any], *, max_pages: Optional[int] = None, **arguments: Any
) -> Tuple[List[Any], bool]:
    """Every row of a query, 100 a call, and whether the last one was reached.

    ``max_pages`` stops the walk early, and only then is the second value False.
    """
    rows: List[Any] = []
    for number, page in enumerate(_pages(query, **arguments), start=1):
        rows.extend(page.data)
        if number == max_pages:
            return rows, not page.meta.has_more
    return rows, True


def list_in_one_answer(
    query: Callable[..., Any],
    *,
    row: Callable[[Any], Row],
    label: str,
    pager: str,
    **arguments: Any,
) -> Dict[str, Any]:
    """The rows of a query from the first, as many as one answer holds: ``data``, ``count``
    and ``_truncated``.

    Reading stops when the answer is full, so a longer list costs no more calls.
    ``count`` is the number of all rows, or None when some were not read and
    api-v2 could not count them exactly. ``_truncated`` says how many ``label``
    are shown and names ``pager``, the tool that pages through all of them.
    """
    rows: List[Any] = []
    count: Optional[int] = None
    for page in _pages(query, count="exact", **arguments):
        if not rows:
            count = exact_count(page.meta)
        rows += serialize_dataclass([row(r) for r in page.data])
        if page.meta.has_more and _encoded_len(rows) > MAX_RESULT_BYTES:
            break
    else:
        count = len(rows)

    def build(shown: int) -> Dict[str, Any]:
        answer: Dict[str, Any] = {"data": rows[:shown], "count": count}
        if shown < len(rows):
            how_many = (
                f"{shown} {label}, and there are more" if count is None else f"{shown} of {count} {label}"
            )
            answer["_truncated"] = f"Showing the first {how_many}. {pager} pages through all of them, in another order, so start at its page 1."
        return answer

    whole = build(len(rows))
    if _encoded_len(whole) <= MAX_RESULT_BYTES:
        return whole
    return build(_largest_prefix_that_fits(len(rows), build))


def _cursor_behind(query: Callable[..., Any], count: int, **arguments: Any) -> Optional[str]:
    """api-v2's cursor behind the first ``count`` rows, read as ids alone. None when no row follows."""
    after: Optional[str] = None
    for start in range(0, count, QUERY_PAGE_SIZE_MAX):
        size = min(QUERY_PAGE_SIZE_MAX, count - start)
        _ids, _total, after = read_page(query, page=1, per_page=size, after=after, **{**arguments, "columns": []})
        if after is None:
            return None
    return after


def list_in_parts(
    query: Callable[..., Any],
    *,
    row: Callable[[Any], Row],
    label: str,
    page: int,
    per_page: int,
    cursor: Optional[str],
    **arguments: Any,
) -> Union[List[Row], Dict[str, Any]]:
    """A list as it is, or ``data``, ``_truncated`` and ``next_cursor`` when it goes on.

    Page 1 is the whole list, read 100 rows a call until the answer is full. A later page is
    its ``per_page`` rows. ``cursor`` is the ``next_cursor`` of the answer before and takes the
    place of ``page``: the next ``per_page`` rows are one call, however far down they are.
    """
    def rows_of(found: List[Any]) -> List[Row]:
        return serialize_dataclass([row(r) for r in found])

    def answer(shown: List[Row], total: Optional[int], following: Optional[str]) -> Union[List[Row], Dict[str, Any]]:
        if following is None:
            return shown
        last = before + len(shown)
        return {
            "data": shown,
            "_truncated": (
                f"Showing {label} {before + 1} to {last}{'' if total is None else f' of {total}'}. The rest are "
                "NOT in this response. Call again with cursor set to 'next_cursor' and the other arguments "
                "unchanged for the next ones."
            ),
            "next_cursor": f"{last}.{mark}.{following}",
        }

    mark = _mark_of(label, arguments)
    before, after = _open_cursor(cursor, mark) if cursor else (0, None)
    if page > 1 and not cursor:
        found, _total, _next = read_page(query, page=page, per_page=per_page, **arguments)
        if _encoded_len(rows_of(found)) <= MAX_RESULT_BYTES:
            return rows_of(found)
        before = (page - 1) * per_page
        after = _cursor_behind(query, before, **arguments)
        if after is None:
            return []

    last_call = after is not None
    size = per_page if last_call else QUERY_PAGE_SIZE_MAX
    rows: List[Row] = []
    while True:
        found, total, following = read_page(query, page=1, per_page=size, after=after, **arguments)
        longer = rows + rows_of(found)
        if len(longer) == 1 or _encoded_len(answer(longer, total, following)) <= MAX_RESULT_BYTES:
            if last_call or following is None:
                return answer(longer, total, following)
            rows, after = longer, following
            continue
        # Too long. api-v2 gives a cursor only behind the last row of a call, so this call is made
        # again for just the rows that fit. No row is then left out between two answers.
        fitting = _largest_prefix_that_fits(
            len(longer), lambda n: answer(longer[:n], total, following or after or "")
        )
        last_call, size = True, fitting - len(rows)
        if size < 1:
            return answer(rows, total, after)


def rows_by_id(
    query: Callable[..., Any],
    ids: Iterable[str],
    *,
    column: str = "id",
    also: Sequence[Filter] = (),
    **arguments: Any,
) -> List[Any]:
    """The rows whose ``column`` holds one of ``ids``, 100 ids a call.

    ``also`` are further conditions every row must meet. No ids is no call.
    """
    rows: List[Any] = []
    for chunk in batched(ids, QUERY_LIST_VALUES_MAX):
        found, _all = all_rows(query, filter_=all_of([id_condition(column, list(chunk)), *also]), **arguments)
        rows += found
    return rows


def _rows_matching_any(
    query: Callable[..., Any], wanted: Iterable[Tuple[str, str, str]], **arguments: Any
) -> List[Any]:
    """The rows that meet one of ``wanted``, each (column, operator, text), 50 a call.

    A text api-v2 would refuse, or that is only spaces, matches no row and is
    not sent. Nothing left to ask is no call.
    """
    conditions = [
        where(column, operator, value.strip())
        for column, operator, value in wanted
        # Postgres refuses a NUL, and no stored name or email has one.
        if value.strip() and len(value) <= QUERY_TEXT_MAX and "\x00" not in value
    ]
    found: Dict[str, Any] = {}
    for chunk in batched(conditions, QUERY_CONDITIONS_MAX):
        rows, _all = all_rows(query, filter_=any_of(chunk), **arguments)
        found.update((row.id, row) for row in rows)
    return list(found.values())


# ---------------------------------------------------------------------------
# Looking up members and groups
# ---------------------------------------------------------------------------

#: What a lookup needs of a member. ``name`` is None for one with no name.
_MEMBER_NAME_COLUMNS = ["name", "email"]


def find_members(
    sdk: Any, org_id: str, *, emails: Iterable[str] = (), names: Iterable[str] = ()
) -> List[UserQueryRow]:
    """The members with one of ``emails``, or whose name begins with one of ``names``.

    One condition for each person asked for, so the member list is never read
    whole. api-v2 compares both without case. A name also finds longer ones
    ("Al" finds "Alan Turing"), so the caller still compares ``name`` with what
    was asked for. api-v2 filters on the first and last name as stored and shows
    each one trimmed, so a name stored with a stray space ("Ann " and "Lee") is
    not found by the name that is shown.
    """
    return _rows_matching_any(
        partial(sdk.query_users, org_id),
        [("email", "eq", e) for e in emails] + [("name", "starts_with", n) for n in names],
        columns=[*_MEMBER_NAME_COLUMNS, "status"],
    )


def ambiguous_name(name: str, members: Sequence[UserQueryRow], what_next: str) -> ToolError:
    """The refusal when several members have ``name``. It lists them and says who is disabled."""
    listed = ", ".join(
        f"{m.name} <{m.email}> (id={m.id}{', disabled' if m.status == 'disabled' else ''})" for m in members
    )
    return Refusal(f"Name '{name}' is ambiguous, {len(members)} users match: {listed}. {what_next}")


def one_member(
    name: str, members: Sequence[UserQueryRow], what_next: str, *, pass_over_disabled: bool = True
) -> Optional[UserQueryRow]:
    """The member meant by ``name``, out of those it fits. None when it fits nobody.

    When it fits several and only one of them is not disabled, that one is meant, because
    nobody gives work to a member who left. A read passes ``pass_over_disabled=False``: a
    question can be about the member who left. Any other shared name is refused.
    """
    enabled = [m for m in members if m.status != "disabled"]
    if pass_over_disabled and len(enabled) == 1:
        return enabled[0]
    if len(members) > 1:
        raise ambiguous_name(name, members, what_next)
    return members[0] if members else None


def find_groups(sdk: Any, org_id: str, names: Iterable[str]) -> List[GroupQueryRow]:
    """The groups with one of ``names``, compared without case."""
    return _rows_matching_any(
        partial(sdk.query_groups, org_id), [("name", "eq", n) for n in names], columns=["name"]
    )


def members_by_id(
    sdk: Any, org_id: str, ids: Iterable[int], columns: Sequence[str] = _MEMBER_NAME_COLUMNS
) -> List[UserQueryRow]:
    """The current members among ``ids``. Someone who left the organization has no row."""
    return rows_by_id(
        partial(sdk.query_users, org_id),
        [str(i) for i in sorted(ids) if 0 < i <= MEMBER_ID_MAX],
        columns=list(columns),
    )


def groups_by_id(sdk: Any, org_id: str, ids: Iterable[str]) -> List[GroupQueryRow]:
    """The live groups among ``ids``. A value that is no group id matches none."""
    return rows_by_id(
        partial(sdk.query_groups, org_id),
        sorted(i for i in ids if ENGINE_ID.fullmatch(i)),
        columns=["name"],
    )


# ---------------------------------------------------------------------------
# Members
# ---------------------------------------------------------------------------

MEMBER_LIST_COLUMNS = ["name", "email", "role", "status", "type", "profile_pic"]
MEMBER_SORT = [{"column": "name", "dir": "asc"}]


def member_list_row(row: UserQueryRow) -> Row:
    """One member as get_organization_users_list returns it, less first_name,
    last_name and full_name, which are ``name`` now."""
    return {
        "id": member_id(row.id),
        "type": row.type,
        "email": row.email,
        "name": row.name,
        "profile_pic": row.profile_pic,
        "status": row.status,
        "role": row.role,
    }


# ---------------------------------------------------------------------------
# Guests
# ---------------------------------------------------------------------------

GUEST_COLUMNS = [
    "email", "name", "created_at", "company_name", "cadence_days", "associated_members",
    "last_city", "last_country", "last_accessed_at", "disabled_at", "disabled_by", "reactivated_by",
]
GUEST_STATS_COLUMNS = [
    "assigned_tasks", "tasks_completed", "last_task_completed_at",
    "one_off_tasks_completed", "last_one_off_task_completed_at",
]
GUEST_SORT = [{"column": "email", "dir": "asc"}]


def guest_row(row: GuestQueryRow) -> Row:
    """One guest as get_organization_guests returns it, ``details`` and ``stats`` nested as before.

    ``name`` is first and last name in one. A row has no guest_id (the access
    code), link, last_known_ip or top-level last_accessed_at (that one counted
    other organizations too), and ``details`` has no status, phone numbers, timezone,
    links, opportunity, sync or reactivated_at. get_guest returns those for one
    guest. ``details`` has no disabled_on either, which held the value of disabled_at.

    ``stats`` is filled when the statistics columns were asked for, and the
    serializer drops it when they were not. ``assigned_tasks`` counts the open
    tasks the guest still has to do. GET guests also counts archived and
    finished ones (tallyfy/api-v2#10831).
    """
    return {
        "id": member_id(row.id),
        "email": row.email,
        "name": row.name,
        "last_known_country": row.last_country,
        "created_at": row.created_at,
        "details": {
            "company_name": row.company_name,
            "cadence_days": row.cadence_days,
            "associated_members": [ref_member_id(m) for m in row.associated_members or []],
            "last_city": row.last_city,
            "last_country": row.last_country,
            "last_accessed_at": row.last_accessed_at,
            "disabled_at": row.disabled_at,
            "disabled_by": ref_member_id(row.disabled_by),
            "reactivated_by": ref_member_id(row.reactivated_by),
        },
        "stats": {column: getattr(row, column) for column in GUEST_STATS_COLUMNS},
    }


# ---------------------------------------------------------------------------
# Groups and tags
# ---------------------------------------------------------------------------

GROUP_COLUMNS = ["name", "description", "logo", "members", "guests", "created_at", "last_updated"]
GROUP_SORT = [{"column": "name", "dir": "asc"}]


def group_row(row: GroupQueryRow) -> Row:
    """One group as get_groups returns it: every key and value as before, with
    ``members`` as ids and ``guests`` as emails."""
    return {
        "id": row.id,
        "name": row.name,
        "description": row.description,
        "logo": row.logo,
        "members": [ref_member_id(m) for m in row.members or []],
        "guests": [g.label for g in row.guests or []],
        "created_at": row.created_at,
        "last_updated": row.last_updated,
    }


TAG_COLUMNS = ["title", "color", "auto_generated", "created_at"]
TAG_SORT = [{"column": "title", "dir": "asc"}]


def tag_row(row: TagQueryRow) -> Row:
    """One tag as get_tags returns it, less ``custom_fields``, which the engine does not have."""
    return {
        "id": row.id,
        "title": row.title,
        "color": row.color,
        "auto_generated": row.auto_generated,
        "created_at": row.created_at,
    }


# ---------------------------------------------------------------------------
# Tasks
# ---------------------------------------------------------------------------


def assignees_by_kind(row: TaskQueryRow) -> Dict[str, List[QueryRef]]:
    """A task's assignees as ``users``, ``guests`` and ``groups``, the keys of ``owners``.

    The engine writes who each one is into the id, as in ``user:12``. The id
    here is what follows it. A guest's label is their email.
    """
    kinds: Dict[str, List[QueryRef]] = {"users": [], "guests": [], "groups": []}
    for assignee in row.assignees or []:
        kind, _, raw_id = assignee.id.partition(":")
        if f"{kind}s" in kinds:
            kinds[f"{kind}s"].append(QueryRef(id=raw_id, label=assignee.label))
    return kinds


#: The ``status`` codes that are a state of the task and not its stored status.
_TASK_STATES = frozenset({
    "active", "active-visible", "overdue", "stalled", "due-soon", "on-time", "has-problem",
})


def task_status_filter(status: str) -> Optional[Filter]:
    """The engine filter for a checked ``status`` of a task list, None for every task.

    ``status`` is what ``_normalize_task_status_filter`` returned, so each part
    is a known code and a task matches when it meets any of them.
    """
    if status == "all":
        return None

    def one(code: str) -> Filter:
        if code in _TASK_STATES:
            return where("state", "eq", code.replace("-", "_"))
        if code == "has-improvement":
            return where("improvements_count", "gt", 0)
        return where("status", "eq", "completed" if code == "complete" else code)

    return any_of([one(code) for code in status.split(",")])


# ---------------------------------------------------------------------------
# A member's tasks: get_my_tasks and get_user_tasks
# ---------------------------------------------------------------------------

MY_TASK_COLUMNS = [
    "title", "status", "status_label", "task_type", "step", "process", "template", "assignees",
    "position", "milestone", "started_at", "deadline", "created_at", "completed_at", "created_by",
    "is_oneoff_task", "has_problem", "top_secret", "allow_guest_owners",
]
USER_TASK_COLUMNS = [*MY_TASK_COLUMNS, "folder", "tags"]

#: How many tasks may come before a page asked for by number. That is page 101, after 20 calls
#: of ids. The last page of 100,000 tasks would take a thousand.
MEMBER_TASKS_MAX_SKIP_ROWS = 2000

#: The ``sort_by`` words with the same order in the engine as in the GET list. None is
#: get_my_tasks, whose list is in the order of the id. A word that is not here stays on the
#: GET list, for one because that puts tasks with no value in the column first ("-deadline",
#: "completed_newest"), and the engine puts them last.
_MEMBER_TASK_SORTS = {
    None: [("id", "asc")],
    "newest": [("created_at", "desc"), ("position", "asc")],
    "deadline": [("deadline", "asc"), ("position", "asc")],
    "delayed": [("deadline", "asc"), ("position", "asc")],
    "started_at": [("started_at", "asc")],
    "status": [("status", "asc")],
}


def member_tasks(
    sdk: Any,
    org_id: str,
    *,
    member: str,
    columns: List[str],
    status: str,
    sort_by: Optional[str],
    page: Optional[int],
    page_offset: Optional[int],
    cursor: Optional[str],
) -> Optional[Callable[[], Dict[str, Any]]]:
    """One page of the tasks a member must do, to be read by ``engine_or_classic``.

    None when only the GET list has the sort. ``member`` is ``me`` or ``user:<id>``.
    ``involves`` also finds the tasks a group brought the member, which ``assignees`` does not.

    A page asked for by number falls back when the engine cannot answer, and when it cannot
    count the tasks exactly, which the first call shows. After a ``cursor`` nothing does, because
    the GET list cannot go on from one and may hold other tasks.
    """
    sort = _MEMBER_TASK_SORTS.get(sort_by)
    if sort is None:
        if cursor:
            raise cursor_refused()
        return None
    asked = task_status_filter(status)
    return partial(
        query_listing,
        partial(sdk.query_tasks, org_id) if cursor else partial(_query, sdk, org_id, "tasks"),
        columns=columns,
        row=member_task_row,
        sort=[{"column": column, "dir": direction} for column, direction in sort],
        filter_=all_of([where("involves", "eq", member), *([asked] if asked else [])]),
        page=page, page_offset=page_offset, cursor=cursor, max_skip=MEMBER_TASKS_MAX_SKIP_ROWS,
    )


def is_member(sdk: Any, org_id: str, user_id: int) -> bool:
    """Whether the organization has this member now, disabled ones included.

    Somebody who left can still be named on tasks, and the engine lists those. When the lookup
    cannot answer, this raises what ``engine_or_classic`` falls back on. A 403 counts too: an
    app that a person let read tasks and not members may read the GET list.
    """
    try:
        found = _query(sdk, org_id, "users", columns=[], page_size=1, filter_=id_condition("id", [str(user_id)]))
    except TallyfyError as exc:
        if exc.status_code == 403:
            raise QueryEngineUnavailable("POST users/query answered 403") from exc
        raise
    return bool(found.data)


def member_task_row(row: TaskQueryRow) -> Row:
    """One task as get_my_tasks and get_user_tasks return it: the keys and value types of
    the GET list, for what the engine has.

    ``process_name`` is new. ``alias`` is the step's alias and ``stage_id`` the milestone.
    ``checklist_id`` is the template a one-off task is linked to. ``folders`` and ``tags`` are in
    get_user_tasks only. ``tags`` holds the tags of the task's process too, as Tallyfy's own
    tag filter does.

    Left out, because the engine does not return them, and in get_task still: increment_id,
    original_title, step_id, linked_step_id, is_approved, last_updated, completer_id,
    completer_guest, completion_progress, max_assignable, prevent_guest_comment,
    is_soft_start_date, webhook, send_chromeless, role_changes_every_time,
    tasks_within_process, and ``position`` and ``stage_id`` of a task in no process.

    Left out, and not in get_task either: is_completable, everyone_must_complete,
    can_complete_only_assignees, has_deadline_dependent_child_tasks, threads_count and
    member_watchers. ``owners`` has no taskUrls, the links that sign a guest in.
    """
    assignees = assignees_by_kind(row)
    return {
        "id": row.id,
        "title": row.title,
        "allow_guest_owners": row.allow_guest_owners,
        "run_id": row.process.id if row.process is not None else None,
        "process_name": row.process.label if row.process is not None else None,
        "checklist_id": row.template.id if row.is_oneoff_task and row.template is not None else None,
        "alias": row.step,
        "owners": {
            "users": [member_id(u.id) for u in assignees["users"]],
            "guests": [g.label for g in assignees["guests"]],
            "groups": [g.id for g in assignees["groups"]],
        },
        "status": row.status,
        "status_label": row.status_label,
        "task_type": row.task_type,
        "position": row.position,
        "started_at": row.started_at,
        "deadline": row.deadline,
        "created_at": row.created_at,
        "completed_at": row.completed_at,
        "starter_id": ref_member_id(row.created_by),
        "is_oneoff_task": row.is_oneoff_task,
        "stage_id": ref_member_id(row.milestone),
        "problem": row.has_problem,
        "top_secret": row.top_secret,
        "folders": [{"folder_id": f.id, "folder_name": f.label} for f in row.folder or []],
        "tags": [{"tag_id": t.id, "title": t.label} for t in row.tags or []],
    }


# ---------------------------------------------------------------------------
# A guest's tasks: get_guest_tasks
# ---------------------------------------------------------------------------

GUEST_TASK_COLUMNS = [
    "title", "description", "status", "status_label", "task_type", "step", "process", "assignees",
    "started_at", "deadline", "created_at", "completed_at", "is_oneoff_task", "has_problem",
]

#: What each sort name orders by (api-v2 ``Task::$fields`` and its sort scopes).
#: Any other name gives the newest first.
_GUEST_TASK_SORT_COLUMNS = {
    "newest": "created_at",
    "completed_newest": "completed_at",
    "deadline": "deadline",
    "delayed": "deadline",
    "problems": "problems_count",
    "position": "position",
    "started_at": "started_at",
    "status": "status",
    "title": "title",
}
_NEWEST_FIRST = frozenset({"newest", "completed_newest"})


def guest_task_sort(sort_by: Optional[str]) -> List[Dict[str, str]]:
    """The engine sort for a ``sort_by`` of get_guest_tasks. A leading "-" is descending."""
    name = (sort_by or "newest").strip()
    descending = name.startswith("-")
    name = name.lstrip("-")
    if name not in _GUEST_TASK_SORT_COLUMNS:
        name = "newest"
    descending = descending or name in _NEWEST_FIRST
    return [
        {"column": _GUEST_TASK_SORT_COLUMNS[name], "dir": "desc" if descending else "asc"},
        *([] if name == "position" else [{"column": "position", "dir": "asc"}]),
    ]


def tasks_of_guest(guest: int, also: Optional[Filter]) -> Filter:
    """The filter of the organization's own task list for one guest, by the guest's number.

    It is for a guest whose code the API does not give (tallyfy/mcp#1968). It keeps
    only tasks the caller may see. A task that reaches the guest only through a group
    is not among them.
    """
    assigned = where("assignees", "eq", f"guest:{guest}")
    return {"logic": "and", "filters": [assigned, also]} if also else assigned


def guest_task_row(row: TaskQueryRow) -> Row:
    """One task as get_guest_tasks returns it.

    ``description`` is a plain text preview, in place of the HTML ``summary``.
    An assigned member shows ``id`` and ``full_name``, and only ``id`` when they
    have no name, because the API gives a guest no email. In the organization's own
    list, read for a guest without a code, the email stands there. ``profile_pic`` and
    ``resize_profile_pic`` are gone from ``owners.users``. A row has no
    increment_id, is_approved, is_completable, last_updated, completer_guest,
    original_title, original_summary, form_fields, everyone_must_complete,
    completion_progress, has_deadline_dependent_child_tasks, threads_count,
    can_complete_only_assignees, prevent_guest_comment, is_soft_start_date or
    max_assignable.
    """
    assignees = assignees_by_kind(row)
    return {
        "id": row.id,
        "title": row.title,
        "description": row.description,
        "run_id": row.process.id if row.process is not None else None,
        "alias": row.step,
        "status": row.status,
        "status_label": row.status_label,
        "task_type": row.task_type,
        "started_at": row.started_at,
        "deadline": row.deadline,
        "created_at": row.created_at,
        "completed_at": row.completed_at,
        "is_oneoff_task": row.is_oneoff_task,
        "problem": row.has_problem,
        "owners": {
            "users": [{"id": member_id(u.id), "full_name": u.label} for u in assignees["users"]],
            "guests": [g.label for g in assignees["guests"]],
            "groups": [g.label for g in assignees["groups"]],
        },
    }
