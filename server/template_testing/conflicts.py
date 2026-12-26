"""Two automations that leave one step in opposite states, and which of them ends it.

api-v2 promises no order between two automations that one completion triggers, and
people complete the steps in any order. So the walk in the order listed shows one
winner, and this module looks for an order in which the other one wins. It makes that
second walk and does not argue about it: a fight is reported at high only when both
walks exist (tallyfy/mcp#1960).
"""

from __future__ import annotations

import itertools
from typing import Callable, Dict, Iterator, List, Optional, Sequence, Set, Tuple

from template_testing.walk import Application, Budget, SimulationResult

# Spec check 3. ``server/tools/automation.py`` holds a shorter list of its own.
CONTRADICTORY_PAIRS = (
    frozenset({"show", "hide"}),
    frozenset({"assign", "clear_assignees"}),
    frozenset({"assign", "unassign"}),
    frozenset({"assign_only", "assign"}),
)


def _acted_on(walked: SimulationResult) -> Dict[Tuple[str, str], Dict[str, Application]]:
    """(step, action type) -> what each automation left the step as, in the order they ran.

    An action on a step that was already completed is left out, because api-v2 did
    nothing with it.
    """
    left_as: Dict[Tuple[str, str], Dict[str, Application]] = {}
    for app in walked.applications:
        if not app.ignored:
            # An automation runs once, so its last action on the step is what it left.
            by_automation = left_as.setdefault((app.target_step_id, app.action_type), {})
            by_automation[app.automation_id] = app
    return left_as


def contradictions(
    waits_for: Dict[str, Set[str]], walked: SimulationResult
) -> List[Tuple[Application, Application]]:
    """The automation that decided how a step ended, beside each one it went against.

    ``waits_for`` has the steps that each automation of the walk waits for. The one that
    decided comes second. A pair in which one automation is there to take
    back what the other did is left out (``_takes_back``).
    """
    pairs = []
    for by_automation in _acted_on(walked).values():
        *earlier, decided = by_automation.values()
        pairs += [
            (app, decided)
            for app in earlier
            if _contradict(app, decided)
            and not _takes_back(decided, waits_for[app.automation_id])
            and not _takes_back(app, waits_for[decided.automation_id])
        ]
    return pairs


def _contradict(left: Application, right: Application) -> bool:
    if left.action_type == right.action_type == "deadline":
        return left.deadline != right.deadline
    verbs = frozenset({left.action_verb, right.action_verb})
    if "unassign" in verbs and not left.names & right.names:
        # One puts some people on the step and the other takes different ones off.
        return False
    return verbs in CONTRADICTORY_PAIRS


def _takes_back(app: Application, other_waits_for: Set[str]) -> bool:
    """Whether this ran because a step was reopened, and the other waits for that step.

    "When step 1 is completed, show step 2" and "when step 1 is reopened, hide step 2"
    belong together. The two are separate events that always come in that order.
    """
    return app.on_reopening in other_waits_for


# How many groups of steps one search leaves till last, with one walk for each. Eight
# steps make this many groups, the empty one included. The number doubles with each step
# more, so without a limit one search could spend what the whole call may spend.
MOST_GROUPS_TRIED = 256


def _groups(steps: Sequence[str]) -> Iterator[Tuple[str, ...]]:
    """Every group of these steps: none, all, each one, all but each one, and so on."""
    sizes = sorted(range(len(steps) + 1), key=lambda size: min(size, len(steps) - size))
    return itertools.chain.from_iterable(itertools.combinations(steps, n) for n in sizes)


def can_run_last(
    waits_for: Dict[str, Set[str]],
    left: Application,
    right: Application,
    walk_again: Callable[[Sequence[str]], SimulationResult],
    budget: Budget,
) -> Optional[bool]:
    """Whether some order of these answers lets ``left`` decide, and not ``right``.

    True means that a second walk did just that, with both of them acting on the step, so
    the claim is shown and not worked out. Each group of the steps that ``left`` waits for
    is left till last in turn, and the step they both act on comes after those, so that it
    is still open. False means only that no walk showed it, never that the order is
    fixed. None means that not all groups were tried, because there were too many of them
    or nothing was left to spend.
    """
    target = left.target_step_id
    held_back = sorted(waits_for[left.automation_id] - {target})
    for group in itertools.islice(_groups(held_back), MOST_GROUPS_TRIED):
        if budget.is_spent:
            return None
        walked = walk_again([*group, target, left.automation_id])
        ran = list(_acted_on(walked).get((target, left.action_type), ()))
        if right.automation_id in ran and ran[-1] == left.automation_id:
            return True
    return False if 2 ** len(held_back) <= MOST_GROUPS_TRIED else None
