"""Change who may use a template, one permission type at a time (tallyfy/mcp#1848).

A template has five permission types, each held by a list of members and a list
of groups, plus guest read access. api-v2 answers all twelve lists in
``ChecklistPermissionTransformer``, and its
``PUT organizations/{org}/checklists/{id}/permissions`` replaces every one of
them: ``ChecklistPermissionService::editPermissions`` force-deletes each member
and group row the body leaves out, and ``permissionsMap`` opens a type to
everyone in the organization when it is sent with no member and no group
(api-v2 ``production`` at cb7a9b055). So ``update_template_permissions`` reads
the whole state, changes one type, and sends the whole state back. This module
is that change, apart from the SDK calls, so it can be tested on its own.

Four facts about the read shape what is sent:

* The creator marker. ``Checklist::getPermittedIDsByType`` answers a limited
  type that has no member rows with the template's creator
  (``checklists.user_id``) as its one member, so a type held only by groups
  reads as "creator plus groups". Nothing in the answer tells that entry apart
  from a real grant (``ChecklistsPermissionsTransformer`` wraps the same
  transformer). The template read says whether that matters: on an ordinary
  template ``ChecklistAccess::decide`` lets the creator through anyway, so when
  a change takes the last group off a type whose member list reads exactly
  [creator], the entry is left out, and the open_to_everyone guard then stops
  the change if nobody else holds the type. On a template with dual versions
  turned on (``dual_version_enabled``) the creator has no pass, so a change whose
  result depends on whether the entry is real is refused (``creator_unclear``),
  and any other change sends the entry back as read, because removing a real
  grant is worse than storing the marker as one, and the result says when that
  may have happened. Other types are sent back as read on every template.
* ``process_read`` works on processes. Each launch copies its holders, the
  creator entry included, onto the new process (``RunService::startRun``), and
  ``RunAccess`` then reads only that copy. So a change reaches processes
  launched afterwards, the creator entry counts there whether or not a grant is
  stored, and the creator rule above does not apply to it.
* Former members. A member's grants stay when they leave (the ``Delete\\User``
  observer does not touch ``checklist_permissions``), and the creator is named
  even after they left. The PUT's ``org_user`` rule refuses, with a 422 and
  nothing saved, any id without a live ``organizations_users`` row, and
  ``POST users/query`` (``MemberVisibility::query``) lists exactly the ids it
  accepts, read live. So the held ids are looked up there before sending, one
  that has no row is dropped, and the result names each id dropped.
* Guests are sent exactly as read. A guest address or group new to the lists
  would be created and emailed (``ChecklistPermissionService::getGuests`` and
  the ``GuestPermissions`` observer); one already in them is left as it is.
"""

import logging
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from typing import (
    Collection,
    Dict,
    Iterable,
    Iterator,
    List,
    Optional,
    Sequence,
    cast,
)

from fastmcp.exceptions import ToolError
from tallyfy import TallyfyError
from tallyfy.models import (
    TEMPLATE_PERMISSION_KEYS,
    GroupQueryRow,
    TemplatePermissions,
    UserQueryRow,
)

from utils.fastmcp_errors import (
    _extract_api_message,
    _is_login_problem_403,
    classify_tool_error,
    tag_error_class,
)
from utils.query_engine import member_id

logger = logging.getLogger(__name__)

# What each permission type lets someone do, in the words a result uses.
# The keys are tallyfy.models.TEMPLATE_PERMISSION_TYPES (api-v2 Checklist::permissionsList).
PERMISSION_ACTIONS = {
    "checklist_read": "view this template",
    "checklist_edit": "edit this template",
    "process_launch": "launch this template",
    "checklist_duplicate": "duplicate this template",
    "process_read": "see the processes launched from this template",
}

# Who never needs a template right (ChecklistAccess::decide, CreateRunRequest::checkPermissions,
# CloneChecklistRequest), and who always sees a process (RunAccess::isAdminOrOwner, hasReadAccess).
ALWAYS_ALLOWED = "administrators, the template's owner and its creator"
PROCESS_ALWAYS_ALLOWED = "administrators, whoever launched or owns the process and anyone with a task in it"

# With dual versions on, decide() gives those three no pass to view or edit a template.
DUAL_VERSION_HOLDERS_ONLY = ("checklist_read", "checklist_edit")

# Each of these lets its holder view the template (the checklist_access group in routes/api.php),
# so with dual versions on a grant of any of them to the creator changes what they can do.
VIEW_RIGHTS = ("checklist_read", "checklist_edit", "process_launch")

NEW_PROCESSES_ONLY = ("This applies to processes launched from now on. Processes already launched keep the "
                      "access they were launched with.")

HOW_TO_READ = (
    "A permission type with no member and no group is open to everyone in the organization. "
    "Once a member or group holds it, it is limited to them. It is not needed by " + ALWAYS_ALLOWED +
    ", except to view or edit a template with dual versions turned on. "
    "Anyone who may edit or launch a template may also view it. "
    "When only groups hold a type, Tallyfy lists the template's creator as its one member; "
    "that entry may only mark the type as limited, and the answer does not tell it from a grant. "
    "process_read is copied onto each process when it is launched, so it applies to processes "
    "launched afterwards; " + PROCESS_ALWAYS_ALLOWED + " can always see a process."
)


def always_allowed(permission: str, dual_versions: bool) -> str:
    """Who can use a limited type without holding it, in words, or nothing when nobody can."""
    if permission == "process_read":
        return PROCESS_ALWAYS_ALLOWED
    if dual_versions and permission in DUAL_VERSION_HOLDERS_ONLY:
        return ""
    return ALWAYS_ALLOWED


# One change on a template at a time in this server: each sends the whole state back, so
# two that overlap would undo each other. A fixed set of locks, picked by template, stays small.
_CHANGE_LOCKS = tuple(threading.Lock() for _ in range(1024))
# Short, so a waiting change answers before its client gives up and never lands later unseen.
CHANGE_WAIT_SECONDS = 10


@contextmanager
def one_change_at_a_time(org_id: str, template_id: str) -> Iterator[None]:
    """Keep two changes to the same template apart, or refuse the second if the first is slow."""
    lock = _CHANGE_LOCKS[hash((org_id, template_id)) % len(_CHANGE_LOCKS)]
    if not lock.acquire(timeout=CHANGE_WAIT_SECONDS):
        raise ToolError(
            f"Nothing was sent: another change to the permissions of template {template_id} is "
            f"still running. Wait for it to finish, then repeat this change."
        )
    try:
        yield
    finally:
        lock.release()


@dataclass(frozen=True)
class Names:
    """Member and group names by id, for showing ids to a person.

    An id that was looked up and has no name here is not a current member or
    group of the organization, so it also answers which ids an update may send.
    """

    members: Dict[int, str]
    groups: Dict[str, str]
    #: Each member's address, for a sentence that must tell two people of one name apart.
    addresses: Dict[int, str] = field(default_factory=dict)

    @classmethod
    def from_rows(cls, members: Iterable[UserQueryRow], groups: Iterable[GroupQueryRow]) -> "Names":
        """The names in rows of ``query_users`` and ``query_groups``. A member with no name shows their email."""
        members = list(members)
        return cls(
            members={member_id(m.id): m.name or m.email for m in members},
            groups={g.id: g.name for g in groups},
            addresses={member_id(m.id): m.email for m in members if m.name and m.email},
        )

    def with_addresses(self) -> "Names":
        """The same names, each member's followed by their address."""
        return replace(self, members={
            m: f"{name} ({self.addresses[m]})" if m in self.addresses else name for m, name in self.members.items()
        })

    def member(self, member_id: int) -> dict:
        return {"id": member_id, "name": self.members.get(member_id)}

    def group(self, group_id: str) -> dict:
        return {"id": group_id, "name": self.groups.get(group_id)}

    def phrase(self, members: Sequence[int], groups: Sequence[str]) -> str:
        """Holders in words: 'group AML editors and member Ann Lee'."""
        parts = [f"group {self.groups.get(g) or g}" for g in groups]
        parts += [f"member {self.members.get(m) or m}" for m in members]
        return ", ".join(parts[:-1]) + " and " + parts[-1] if len(parts) > 1 else "".join(parts)


@dataclass(frozen=True)
class PermissionChange:
    """One type's lists before and after the change asked for, and the whole state to send.

    ``members_after`` and ``groups_after`` are the change as asked (with the
    creator marker rule applied). ``payload`` is what is sent: that change, with
    every former member dropped from every member list.
    """

    permission: str
    members_before: List[int]
    groups_before: List[str]
    members_after: List[int]
    groups_after: List[str]
    payload: TemplatePermissions
    creator_id: int
    dual_versions: bool
    dropped_creator_id: Optional[int] = None
    # With dual versions on, the type reads as [creator] and what this change would do
    # depends on whether that is a real grant, which Tallyfy's answer does not say.
    creator_unclear: bool = False
    # Permission type -> ids dropped because they are no longer members.
    former_members: Dict[str, List[int]] = field(default_factory=dict)
    # Other types that held someone and would be left with nobody once former members go.
    opens_elsewhere: List[str] = field(default_factory=list)
    # Every type, this one included, whose only holders are members who have left.
    held_only_by_former: List[str] = field(default_factory=list)
    # Types that read the creator as their one member and are sent with the creator still in,
    # on a template with dual versions turned on: a marker stored that way becomes a grant.
    creator_sent_as_read: List[str] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return (self.members_after, self.groups_after) != (self.members_before, self.groups_before)

    @property
    def sent_members(self) -> List[int]:
        return getattr(self.payload, self.permission)

    @property
    def sent_groups(self) -> List[str]:
        return getattr(self.payload, f"{self.permission}_group")

    @property
    def was_open(self) -> bool:
        return not self.members_before and not self.groups_before

    @property
    def opens(self) -> bool:
        return not self.was_open and not self.sent_members and not self.sent_groups

    @property
    def limits(self) -> bool:
        return self.was_open and bool(self.sent_members or self.sent_groups)


def unread_lists(permissions: TemplatePermissions) -> List[str]:
    """The lists a read did not carry. Sending one as empty would remove everyone in it."""
    return [key for key in TEMPLATE_PERMISSION_KEYS if getattr(permissions, key) is None]


def held_member_ids(permissions: TemplatePermissions) -> set[int]:
    """Every member id that holds any type."""
    return {m for name in PERMISSION_ACTIONS for m in getattr(permissions, name)}


def held_group_ids(permissions: TemplatePermissions) -> set[str]:
    """Every group id that holds any type, and every guest group that may read."""
    held = {g for name in PERMISSION_ACTIONS for g in getattr(permissions, f"{name}_group")}
    return held.union(permissions.checklist_read_guest_group)


def holders(members: Sequence[int], groups: Sequence[str], names: Names) -> dict:
    """One type's holders as a result shows them."""
    return {
        "open_to_everyone": not members and not groups,
        "members": [names.member(m) for m in members],
        "groups": [names.group(g) for g in groups],
    }


def view(permissions: TemplatePermissions, template_id: str, names: Names) -> dict:
    """Every type's holders and guest read access, as get_template_permissions returns them."""
    return {
        "template_id": template_id,
        "permissions": {
            permission: holders(getattr(permissions, permission),
                                getattr(permissions, f"{permission}_group"), names)
            for permission in PERMISSION_ACTIONS
        },
        "guest_read": {
            "guests": list(permissions.checklist_read_guest),
            "guest_groups": [names.group(g) for g in permissions.checklist_read_guest_group],
        },
        "how_to_read": HOW_TO_READ,
    }


def _applied(current: Sequence, add: Sequence, remove: Sequence) -> list:
    """``current`` plus each new id in ``add``, minus every id in ``remove``, order kept."""
    result = list(current) + [i for i in dict.fromkeys(add) if i not in current]
    return [i for i in result if i not in remove]


def plan_change(current: TemplatePermissions, permission: str,
                add_member_ids: Sequence[int], remove_member_ids: Sequence[int],
                add_group_ids: Sequence[str], remove_group_ids: Sequence[str],
                org_member_ids: Collection[int],
                creator_id: int, dual_versions: bool) -> PermissionChange:
    """Apply the change to ``permission`` only. Every other list is sent as read,
    less any former member, and guests are always sent as read."""
    members_before = list(getattr(current, permission))
    groups_before = list(getattr(current, f"{permission}_group"))
    members_after = _applied(members_before, add_member_ids, remove_member_ids)
    groups_after = _applied(groups_before, add_group_ids, remove_group_ids)

    dropped_creator = None
    # Each launch copies process_read's creator entry, so there it always counts as held.
    if (permission != "process_read" and groups_before and not groups_after
            and members_before == [creator_id] and creator_id in members_after
            and creator_id not in add_member_ids):
        members_after = [m for m in members_after if m != creator_id]
        dropped_creator = creator_id

    lists = {permission: members_after, f"{permission}_group": groups_after}
    former, opens_elsewhere = {}, []
    for name in PERMISSION_ACTIONS:
        members = lists.get(name, getattr(current, name))
        gone = [m for m in members if m not in org_member_ids]
        if not gone:
            continue
        former[name] = gone
        lists[name] = [m for m in members if m in org_member_ids]
        if name != permission and not lists[name] and not getattr(current, f"{name}_group"):
            opens_elsewhere.append(name)

    creator_unclear = dual_versions and permission in VIEW_RIGHTS and members_before == [creator_id] and bool(
        creator_id in add_member_ids
        or (groups_before and (creator_id in remove_member_ids or not groups_after)))

    held_only_by_former = [
        name for name in PERMISSION_ACTIONS
        if getattr(current, name) and not getattr(current, f"{name}_group")
        and not any(m in org_member_ids for m in getattr(current, name))]

    creator_sent = []
    if dual_versions:
        for name in VIEW_RIGHTS:
            asked_for = name == permission and creator_id in add_member_ids
            if (not asked_for and getattr(current, name) == [creator_id]
                    and creator_id in lists.get(name, getattr(current, name))):
                creator_sent.append(name)

    return PermissionChange(
        permission, members_before, groups_before, members_after, groups_after,
        payload=replace(current, **lists), creator_id=creator_id, dual_versions=dual_versions,
        dropped_creator_id=dropped_creator, creator_unclear=creator_unclear, former_members=former,
        opens_elsewhere=opens_elsewhere, held_only_by_former=held_only_by_former,
        creator_sent_as_read=creator_sent,
    )


def _ids(values: Sequence) -> str:
    return ", ".join(str(v) for v in values)


def open_refusal(change: PermissionChange, template_id: str, names: Names) -> str:
    """Why a change that would open a type to everyone was not sent, and how to confirm it."""
    action = PERMISSION_ACTIONS[change.permission]
    text = (
        f"Nothing was changed. After this change no member or group would hold the right to "
        f"{action} (template {template_id}), and Tallyfy treats that as open to everyone: every "
        f"member of the organization could then {action}. To open it to everyone, call again "
        f"with open_to_everyone=true. To keep it limited, add a member or group in the same call."
    )
    former = change.former_members.get(change.permission)
    if former:
        text += (f" Member ids {_ids(former)} hold it now but are no longer members of the "
                 f"organization, and Tallyfy refuses an update that keeps them.")
    if change.dropped_creator_id is not None:
        creator = change.dropped_creator_id
        text += (
            f" Member {names.members.get(creator) or creator} ({creator}) is the template's creator, "
            f"whom Tallyfy lists when groups alone hold a type, so that entry is not kept."
        )
        if creator in names.members:
            text += (f" They can always {action}. To keep this limited to {ALWAYS_ALLOWED}, call again with "
                     f"add_member_ids=[{creator}].")
        else:
            text += (" The creator is no longer a member of the organization, and Tallyfy refuses "
                     "their id, so to keep this limited add a group or a current member.")
    return text


def creator_unclear_refusal(change: PermissionChange, template_id: str, names: Names) -> str:
    """Why a change was not sent when it depends on whether the creator's entry is a grant."""
    creator = change.creator_id
    return (
        f"Nothing was changed. Template {template_id} has dual versions turned on, and Tallyfy lists "
        f"its creator, member {names.members.get(creator) or creator} ({creator}), under the right to "
        f"{PERMISSION_ACTIONS[change.permission]}. That may be a real grant or only Tallyfy's mark for "
        f"a right held by groups alone, its answer does not say which, and this change would come out "
        f"differently. Make it in the template's permissions in Tallyfy."
    )


def elsewhere_refusal(change: PermissionChange, template_id: str) -> str:
    """Why nothing was sent when former members are the only holders of another type."""
    parts = [f"{PERMISSION_ACTIONS[name]} ({name}) is held only by member ids "
             f"{_ids(change.former_members[name])}" for name in change.opens_elsewhere]
    first = change.opens_elsewhere[0]
    if len(change.held_only_by_former) > 1:
        fix = ("More than one right on this template is held only by people who left, and this "
               "tool changes one right at a time. Give each of them a current member or group "
               "together in the template's permissions in Tallyfy, then repeat this change.")
    else:
        fix = (f"Give it to a current member or group first, for example update_template_permissions("
               f"template_id='{template_id}', permission='{first}', add_group_ids=[...], "
               f"remove_member_ids=[{_ids(change.former_members[first])}]), then repeat this change.")
    return (
        f"Nothing was changed. On template {template_id}, the right to {'; and the right to '.join(parts)}, "
        f"who are no longer members of the organization. Tallyfy refuses an update that keeps "
        f"them, and sending it without them would open that right to everyone. {fix}"
    )


def _added_and_removed(change: PermissionChange, names: Names) -> tuple[str, str]:
    """Who the change gives the right to, and who it takes it from, in words. Either may be empty."""
    added = names.phrase([m for m in change.members_after if m not in change.members_before],
                         [g for g in change.groups_after if g not in change.groups_before])
    removed = names.phrase([m for m in change.members_before if m not in change.members_after],
                           [g for g in change.groups_before if g not in change.groups_after])
    return added, removed


def named_template(title: Optional[str], template_id: str) -> str:
    """A template as a preview names it. Two templates can have one title, so the id stands beside it."""
    return f'template "{title or "untitled"}" ({template_id})'


def planned(change: PermissionChange, template: str, names: Names) -> str:
    """The change in one sentence before it is made, for the person who confirms it (utils/confirmations.py).

    It leaves out the members who have left and are dropped with it: they are in :func:`notices` afterwards.
    One yes may cover several rights on a template. The first write drops them, so a sentence that named
    them would read differently by the second call, and that call would be refused.
    """
    added, removed = _added_and_removed(change, names.with_addresses())
    will = " and ".join(part for part in (added and f"give {added}", removed and f"take from {removed}") if part)
    everyone = ""
    if change.opens:
        everyone = ", and open it to everyone in the organization"
    elif change.limits:
        everyone = ", and stop it being open to everyone in the organization"
    return f"On {template}, {will} the right to {PERMISSION_ACTIONS[change.permission]}{everyone}."


def summary(change: PermissionChange, template_id: str, names: Names) -> str:
    """One line on what the change did, for a person reading a bulk run."""
    added, removed = _added_and_removed(change, names)
    done = "; ".join(part for part in (added and f"added {added}", removed and f"removed {removed}") if part)
    return f"Template {template_id}, who can {PERMISSION_ACTIONS[change.permission]}: {done}."


def notices(change: PermissionChange, stored: TemplatePermissions, names: Names) -> List[str]:
    """What the person must hear before the summary: a type newly limited or opened,
    the creator marker, former members dropped, and anything Tallyfy stored
    differently from what was sent."""
    action = PERMISSION_ACTIONS[change.permission]
    found = []
    if change.limits:
        who = names.phrase(change.sent_members, change.sent_groups)
        always = always_allowed(change.permission, change.dual_versions)
        found.append(f"Before this change the right to {action} was open to everyone in the organization. "
                     f"Now it is held only by {who}." + (f" It is not needed by {always}." if always else ""))
        if change.permission == "checklist_read":
            found.append(_still_viewing(change))
    if change.opens:
        found.append(f"Everyone in the organization can now {action}.")
    if change.permission == "process_read":
        found.append(NEW_PROCESSES_ONLY)
    if change.dropped_creator_id is not None:
        creator = change.dropped_creator_id
        found.append(f"Member {names.members.get(creator) or creator} ({creator}), the template's "
                     f"creator, whom Tallyfy lists when groups alone hold a type, was not kept in "
                     f"the list." + (f" They can always {action}." if creator in names.members else ""))
    for name, gone in change.former_members.items():
        found.append(f"Dropped member ids {_ids(gone)} from the right to {PERMISSION_ACTIONS[name]}: "
                     f"they are no longer members of the organization, and Tallyfy refuses an "
                     f"update that keeps them.")
    if change.creator_sent_as_read:
        creator = change.creator_id
        rights = " and to ".join(PERMISSION_ACTIONS[name] for name in change.creator_sent_as_read)
        found.append(f"This template has dual versions turned on, where its creator can view or edit it "
                     f"only with a right given to them. Member {names.members.get(creator) or creator} "
                     f"({creator}), the creator, was sent back as read under the right to {rights}. "
                     f"If Tallyfy listed them there only to mark the type as limited, and not as a "
                     f"grant, they now hold that right.")
    for key in TEMPLATE_PERMISSION_KEYS:
        sent, kept = getattr(change.payload, key), getattr(stored, key)
        if (key in PERMISSION_ACTIONS and not sent and kept == [change.creator_id]
                and getattr(change.payload, f"{key}_group")):
            # getPermittedIDsByType names the creator for a type sent with groups only.
            if key == change.permission:
                found.append(f"Tallyfy lists member {names.members.get(kept[0]) or kept[0]} "
                             f"({kept[0]}), the template's creator, under the right to {action}, "
                             f"although no member was sent. That is how Tallyfy marks a type held "
                             f"by groups alone. It is not a grant this change made."
                             + (" They can see the processes launched from now on."
                                if key == "process_read" else ""))
        elif kept is None or _normalized(sent) != _normalized(kept):
            found.append(f"Tallyfy stored {key} as {kept} where {sent} was sent. Read the "
                         f"permissions again with get_template_permissions before another change.")
    return found


def _still_viewing(change: PermissionChange) -> str:
    """Who can still view a template whose view right was just limited."""
    still_open = [name for name in VIEW_RIGHTS if not getattr(change.payload, name)
                  and not getattr(change.payload, f"{name}_group")]
    text = "Anyone who may edit or launch this template can still view it."
    if still_open:
        rights = " and to ".join(PERMISSION_ACTIONS[name] for name in still_open)
        text += (f" The right to {rights} is open to everyone in the organization, so everyone can "
                 f"still view it until that is limited too.")
    return text


def _normalized(values: Sequence) -> List[str]:
    """api-v2 sorts each list by id and returns guest emails as stored, so compare as sets of text."""
    return sorted(str(v).lower() for v in values)


def unchanged_result(change: PermissionChange, template_id: str, names: Names) -> dict:
    """The answer when the change would leave the type as it is, so nothing was sent."""
    return {
        "changed": False,
        "summary": (f"Template {template_id}, who can {PERMISSION_ACTIONS[change.permission]}: "
                    f"already as asked, so nothing was sent."),
        "template_id": template_id,
        "permission": change.permission,
        "before": holders(change.members_before, change.groups_before, names),
    }


def changed_result(change: PermissionChange, stored: TemplatePermissions,
                   template_id: str, names: Names) -> dict:
    """The answer after the change was sent and read back: notices first, then the summary."""
    result: Dict[str, object] = {}
    found = notices(change, stored, names)
    if found:
        result["notices"] = found
    members, groups = getattr(stored, change.permission), getattr(stored, f"{change.permission}_group")
    changed = (_normalized(members), _normalized(groups)) != (
        _normalized(change.members_before), _normalized(change.groups_before))
    result.update({
        "changed": changed,
        "summary": summary(change, template_id, names) if changed else (
            f"Template {template_id}, who can {PERMISSION_ACTIONS[change.permission]}: the change was "
            f"sent, and Tallyfy lists the same members and groups as before."),
        "template_id": template_id,
        "permission": change.permission,
        "before": holders(change.members_before, change.groups_before, names),
        "after": holders(members, groups, names),
    })
    return result


def refusal(error: TallyfyError, template_id: str, changing: bool) -> Optional[ToolError]:
    """A 403, 404 or 422 from the permissions routes as a message a person can act on, else None."""
    status = getattr(error, "status_code", None)
    if status not in (403, 404, 422) or (status == 403 and _is_login_problem_403(error)):
        return None
    api_msg = _extract_api_message(error)
    if status == 404:
        text = (f"Tallyfy answered that template {template_id} was not found: {api_msg} "
                f"Find the template's id with get_all_templates or search_for_templates.")
    elif status == 422:
        text = (f"Tallyfy refused the change to template {template_id}: {api_msg} "
                f"Member ids come from get_organization_users and group ids from get_groups.")
    elif changing:
        text = (f"Tallyfy refused to change who can use template {template_id}: {api_msg} "
                f"Only someone who can edit this template can change its permissions, and a "
                f"Light member never can, so ask an administrator or someone who can edit it.")
    else:
        text = (f"Tallyfy refused to show who can use template {template_id}: {api_msg} "
                f"Reading them needs view, edit or launch access to this template.")
    if changing:
        text += " Nothing was changed."
    logger.warning(f"Template permissions for {template_id} answered {status}: {api_msg}")
    return cast(ToolError, tag_error_class(ToolError(text), classify_tool_error(error, status)))


def names_refused(error: TallyfyError) -> bool:
    """True when the name reads were refused for want of a right, and not by a login problem or an outage."""
    return getattr(error, "status_code", None) == 403 and not _is_login_problem_403(error)


def unconfirmed(template_id: str, reason: str) -> ToolError:
    """The change was accepted but could not be read back, so the result is not confirmed."""
    logger.warning(f"Template permissions for {template_id} changed but not read back: {reason}")
    return ToolError(
        f"Tallyfy accepted the change to template {template_id}, but reading its permissions "
        f"back failed, so the result is not confirmed: {reason} Read them "
        f"with get_template_permissions before changing this template again."
    )


def unconfirmed_read(error: TallyfyError, template_id: str) -> ToolError:
    """``unconfirmed`` for a read back that answered an API error, with that error's class."""
    return cast(ToolError, tag_error_class(
        unconfirmed(template_id, _extract_api_message(error)),
        classify_tool_error(error, getattr(error, "status_code", None)),
    ))
