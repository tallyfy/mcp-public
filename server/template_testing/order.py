"""What can happen in any completion order, for one set of answers.

``simulate`` completes the steps in the order the template lists them. People may
complete them in any order, and api-v2 promises no order between two automations
that the same completion triggers (Task/ApplyRules.php:44 has no ORDER BY). So one
walk cannot settle whether a step is there at the end: a hide does nothing to a
step that somebody completed first (tallyfy/mcp#1960).

There are far too many orders to walk them all. ``any_order`` works out two things
instead: everything that can happen in at least one order, and what happens in
every order. The truth lies between the two. It may call an outcome possible that
no order produces, and it never misses one that some order does. ``test_order.py``
holds it to that by walking every order of small templates.

A person may answer a question on a step at any moment while the step is open, and
an automation that another step sets off then reads that answer. So both the blank
and the answer count until the step is completed.

Not covered:

- a person who reopens a completed step, unless an automation waits for that;
- a step that ends one way, is reopened and then ends another way;
- an answer that somebody saves and later changes.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from functools import cached_property
from typing import (
    AbstractSet,
    Any,
    Callable,
    Dict,
    FrozenSet,
    Iterable,
    List,
    Optional,
    Sequence,
    Set,
    Tuple,
)

from template_testing.document import AutomationDef, ConditionDef, StepDef, TemplateDoc
from template_testing.domains import (
    BLANK,
    condition_ref,
    evaluate_field_condition,
    evaluate_step_condition,
    fold,
)
from template_testing.walk import (
    Assignment,
    Budget,
    SimulationResult,
    completable,
    step_waited_for,
    waits_for,
)

# What the tools name when the answers alone do not settle something.
ORDER = "the order in which steps are completed and automations run"


@dataclass(frozen=True)
class AnyOrder:
    """What one situation allows, over every completion order."""

    can_fire: FrozenSet[str]  # automations that did not run at launch
    can_change: FrozenSet[str]  # those of them that can change something about a step
    can_be_completed: FrozenSet[str]
    can_be_seen: FrozenSet[str]  # steps visible at some moment after launch
    can_be_there: FrozenSet[str]  # steps that can be there at the end, open or completed
    can_be_gone: FrozenSet[str]  # steps that can be missing at the end


def _leaves(auto: AutomationDef, action_type: str) -> Dict[str, str]:
    """step -> the last thing this automation does to it, of this type."""
    return {
        a.target_step_id: a.action_verb
        for a in sorted(auto.actions, key=lambda a: a.position)
        if a.action_type == action_type
    }


@dataclass(frozen=True)
class _Reading:
    """What one condition reads: while its step is open, once it is done, when reopened."""

    logic: str
    step_id: Optional[str]  # the step it waits for, or None for a kick-off answer
    is_answer: bool
    while_open: bool
    when_done: bool
    when_reopened: bool


class _Automation:
    """What one automation waits for and does. The same on every path."""

    def __init__(self, doc: TemplateDoc, auto: AutomationDef) -> None:
        self.id = auto.id
        # Sorted, because the order in which the conditions are read decides what is paid.
        self.waits_for = sorted(waits_for(doc, auto))
        self.visibility = _leaves(auto, "visibility")
        # The steps it puts somebody on, and the steps it takes people off. It may do both.
        self.staffs: Set[str] = set()
        self.takes_off: Set[str] = set()
        # The steps on which it changes something whenever it can.
        self.alters = set(_leaves(auto, "deadline"))
        for action in sorted(auto.actions, key=lambda a: a.position):
            if action.action_verb in ("assign", "assign_only"):
                self.staffs.add(action.target_step_id)
            if action.action_verb == "assign_only":
                self.alters.add(action.target_step_id)
            if action.action_verb in ("clear_assignees", "unassign"):
                self.takes_off.add(action.target_step_id)
        self.reopens = _leaves(auto, "status").keys()
        targets = {*self.visibility, *self.staffs, *self.takes_off, *self.alters, *self.reopens}
        self.acts_on = sorted(targets & doc.step_ids)
        self._conditions = [
            (c, condition_ref(c), step_waited_for(doc, c))
            for c in sorted(auto.conditions, key=lambda c: c.position)
        ]
        self._read: Dict[Tuple[int, Any], _Reading] = {}

    def readings(self, assignment: Assignment) -> Tuple[_Reading, ...]:
        out = []
        for n, (condition, ref, step_id) in enumerate(self._conditions):
            kind, ref_id = ref or ("field", "")
            values = assignment.step_outcomes if kind == "step" else assignment.field_values
            value = values.get(ref_id)
            # A question has few answers and a template has many paths, so each answer
            # is read once.
            if (n, value) not in self._read:
                self._read[n, value] = _reading(condition, step_id, kind == "field", value)
            out.append(self._read[n, value])
        return tuple(out)


def _reading(
    condition: ConditionDef, step_id: Optional[str], is_answer: bool, value: Any
) -> _Reading:
    if value is None:
        # This walk holds no answer for it, which reads as false (evaluate_condition).
        moments = (False, False, False)
    elif is_answer:
        answered = evaluate_field_condition(condition, value)
        at_first = evaluate_field_condition(condition, BLANK) if step_id else answered
        moments = (at_first, answered, answered)
    else:
        moments = tuple(
            evaluate_step_condition(condition, reads)
            for reads in (value.while_open, value.when_done, value.when_reopened)
        )
    return _Reading(condition.logic, step_id, is_answer, *moments)


@dataclass(frozen=True)
class _Waiting:
    """An automation that did not run at launch and can still run, which it does once."""

    id: str
    readings: Tuple[_Reading, ...]
    does: _Automation = field(compare=False)


@dataclass(frozen=True)
class Situation:
    """Where the kick-off left a process. Every completion order starts from here.

    Two paths in the same situation have the same future, so a walk works each
    situation out once.
    """

    visible: FrozenSet[str]
    staffed: FrozenSet[str]
    reopened_by_a_person: FrozenSet[str]
    waiting: Tuple[_Waiting, ...]
    act_on_themselves: FrozenSet[str] = field(compare=False)  # see ``AfterLaunch``

    @cached_property
    def waiting_for(self) -> Dict[str, List[_Waiting]]:
        """step -> the automations that its completion or its reopening sets off."""
        return _by_step(self.waiting, lambda auto: auto.does.waits_for)

    @cached_property
    def acting_on(self) -> Dict[str, List[_Waiting]]:
        """step -> the automations that do something to it."""
        return _by_step(self.waiting, lambda auto: auto.does.acts_on)


def _by_step(
    automations: Iterable[Any], steps_of: Callable[[Any], Iterable[str]]
) -> Dict[str, List[Any]]:
    out: Dict[str, List[Any]] = {}
    for auto in automations:
        for step_id in steps_of(auto):
            out.setdefault(step_id, []).append(auto)
    return out


class AfterLaunch:
    """The automations of one walk that wait for a step, read once for all its paths."""

    def __init__(
        self, doc: TemplateDoc, automations: Sequence[AutomationDef], budget: Budget
    ) -> None:
        self._budget = budget
        read = [_Automation(doc, auto) for auto in automations]
        self._automations = [auto for auto in read if auto.waits_for]
        waiting_for = _by_step(self._automations, lambda auto: auto.waits_for)
        # The steps whose completion can in the end set off an automation that acts on
        # that same step. Only for these does it matter that the step is open by then.
        self._act_on_themselves = frozenset(
            step_id for step_id in waiting_for if _comes_back_to(step_id, waiting_for)
        )

    def situation(self, assignment: Assignment, walked: SimulationResult) -> Situation:
        """Where ``walked``, which is any one walk of these answers, was after launch."""
        waiting = [
            _Waiting(auto.id, auto.readings(assignment), auto)
            for auto in self._automations
            if auto.id not in walked.ran_at_launch
        ]
        return Situation(
            visible=frozenset(walked.visible_at_launch),
            staffed=frozenset(walked.staffed_at_launch),
            reopened_by_a_person=frozenset(
                step_id
                for step_id, outcome in assignment.step_outcomes.items()
                if outcome.is_reopened
            ),
            waiting=tuple(
                auto for auto in waiting if fold(auto.readings, _ever, self._budget.spend)
            ),
            act_on_themselves=self._act_on_themselves,
        )


def _comes_back_to(step_id: str, waiting_for: Dict[str, List[_Automation]]) -> bool:
    set_off: Set[str] = set()
    steps = [step_id]
    while steps:
        for auto in waiting_for.get(steps.pop(), ()):
            if step_id in auto.acts_on:
                return True
            if auto.id not in set_off:
                set_off.add(auto.id)
                steps += auto.acts_on
    return False


def _ever(reading: _Reading) -> bool:
    return reading.while_open or reading.when_done or reading.when_reopened


class _Spread:
    """How far a process gets when every step that can be completed is.

    Hides and cleared assignees are ignored, so this is the most that can happen.
    ``held`` steps are never completed. With ``surely`` it is the least that can
    happen, provided ``held`` names every step that something could take away.

    It stops where it is when nothing is left to spend, so ask the budget before you use
    what it says.
    """

    def __init__(
        self,
        doc: TemplateDoc,
        start: Situation,
        budget: Budget,
        held: AbstractSet[str] = frozenset(),
        surely: bool = False,
    ) -> None:
        self.surely = surely
        self.visible = set(start.visible)
        self.staffed = set(start.staffed)
        self.completed: Set[str] = set()
        self.fired: Set[str] = set()
        # The steps that one of these reopens when it finds them completed.
        self.reopens: Set[str] = set()
        self._start = start
        self._budget = budget
        self._held = held
        self._steps = {step.id: step for step in doc.steps}
        to_look_at: Iterable[str] = self._steps
        while to_look_at and not budget.is_spent:
            to_look_at = self._look_at(to_look_at)

    def _look_at(self, step_ids: Iterable[str]) -> Iterable[str]:
        """Complete the steps that somebody can, run what waits for them, say what that changes.

        An automation is read once, however many of its steps are among them.
        """
        waiting: Dict[str, _Waiting] = {}
        for step_id in step_ids:
            if step_id not in self._held and self._is_open(self._steps[step_id]):
                self.completed.add(step_id)
            waiting_for_it = self._start.waiting_for.get(step_id, ())
            self._budget.spend(1 + len(waiting_for_it))
            waiting.update((auto.id, auto) for auto in waiting_for_it)
        changed: Dict[str, None] = {}
        for auto in waiting.values():
            if auto.id not in self.fired and any(
                self._runs_on(auto, trigger) for trigger in auto.does.waits_for
            ):
                self._fire(auto.does)
                changed.update(dict.fromkeys(auto.does.acts_on))
        return changed

    def _is_open(self, step: StepDef) -> bool:
        """Whether somebody can complete this step now."""
        return step.id in self.visible and completable(step, step.id in self.staffed)

    def _fire(self, auto: _Automation) -> None:
        self.fired.add(auto.id)
        self.visible |= {s for s, verb in auto.visibility.items() if verb == "show"}
        self.staffed |= auto.staffs
        # None reopens the step that set it off.
        self.reopens |= {s for s in auto.reopens if auto.waits_for != [s]}

    def _runs_on(self, auto: _Waiting, step_id: str) -> bool:
        """Whether completing or reopening this step can run it, or surely does."""
        if step_id not in self.completed:
            return False
        spend = self._budget.spend
        if fold(auto.readings, lambda r: self._reads_true(r, step_id, r.when_done), spend):
            return True
        return step_id in self._start.reopened_by_a_person and fold(
            auto.readings,
            lambda r: self._reads_true(r, step_id, r.when_reopened, reopening=True),
            spend,
        )

    def _reads_true(
        self, reading: _Reading, trigger: str, at_trigger: bool, reopening: bool = False
    ) -> bool:
        if reading.step_id is None:
            return reading.when_done
        if reading.step_id == trigger:
            return at_trigger
        done = reading.step_id in self.completed
        if self.surely:
            # The last of its steps to be completed finds all the others completed. A
            # step can be reopened long before that.
            return reading.when_done and (reading.while_open or (done and not reopening))
        answered = reading.is_answer and reading.step_id in self.visible
        return (
            reading.while_open
            or (reading.when_done and (done or answered))
            or (reading.when_reopened and done and reading.step_id in self.reopens)
        )


def any_order(doc: TemplateDoc, start: Situation, budget: Budget) -> AnyOrder:
    """What can happen from here, over every order. Too little when the budget ran out."""
    most = _Spread(doc, start, budget)
    reopened = (most.reopens | start.reopened_by_a_person) & most.completed

    can_change = {
        auto.id
        for auto in start.waiting
        if auto.id in most.fired
        and any(s in most.completed and auto.does.waits_for != [s] for s in auto.does.reopens)
    }
    can_be_hidden: Set[str] = set()
    at_risk: Set[str] = set()
    for step in doc.steps:
        # api-v2 leaves a completed step alone, so what counts is which automations can
        # run while this one is still open.
        while_open = most.fired
        if step.id in (most.completed & start.act_on_themselves) - reopened:
            while_open = _Spread(doc, start, budget, held={step.id}).fired

        shows, hides, clears, assigns = set(), set(), set(), set()
        for auto in start.acting_on.get(step.id, ()):
            if auto.id not in while_open:
                continue
            does = auto.does
            if step.id in does.visibility:
                (shows if does.visibility[step.id] == "show" else hides).add(auto.id)
            if step.id in does.staffs:
                assigns.add(auto.id)
            if step.id in does.takes_off:
                clears.add(auto.id)
            if step.id in does.alters:
                can_change.add(auto.id)

        if hides and step.id in most.visible:
            can_change |= hides
            can_be_hidden.add(step.id)
        if step.id in can_be_hidden or step.id not in start.visible:
            can_change |= shows
        # The walk knows who is on the step after launch, and nothing here follows that
        # further. So whoever an automation takes off may be the last one.
        may_be_empty = step.id in doc.unsure_who_is_left
        if clears and step.id in most.staffed:
            can_change |= clears
            may_be_empty = True
        if may_be_empty or step.id not in start.staffed:
            can_change |= assigns
        if step.id in can_be_hidden or (may_be_empty and step.can_complete_only_assignees):
            at_risk.add(step.id)

    least = _Spread(doc, start, budget, held=at_risk, surely=True)

    def leaves(spread: _Spread, step_id: str, verb: str) -> bool:
        """Whether an automation that ran leaves this step shown, or hidden."""
        return any(
            auto.id in spread.fired and auto.does.visibility.get(step_id) == verb
            for auto in start.acting_on.get(step_id, ())
        )

    # Nobody can complete these, a hide surely runs, and nothing shows them again.
    surely_hidden = {
        step_id
        for step_id in can_be_hidden - most.completed
        if leaves(least, step_id, "hide") and not leaves(most, step_id, "show")
    }
    return AnyOrder(
        can_fire=frozenset(most.fired),
        can_change=frozenset(can_change),
        can_be_completed=frozenset(most.completed),
        can_be_seen=frozenset(most.visible),
        can_be_there=frozenset(most.visible - surely_hidden),
        can_be_gone=frozenset(doc.step_ids - (least.visible - can_be_hidden)),
    )


def the_order_listed(doc: TemplateDoc, walked: SimulationResult) -> AnyOrder:
    """What one walk shows by itself, for when nothing is left to work out the other orders."""
    there = frozenset(walked.completed | walked.visible_at_end)
    return AnyOrder(
        can_fire=frozenset(walked.applicable),
        can_change=frozenset(walked.effective),
        can_be_completed=frozenset(walked.completed),
        can_be_seen=there | walked.visible_at_launch,
        can_be_there=there,
        can_be_gone=frozenset(doc.step_ids - there),
    )


def always_runs_first(
    doc: TemplateDoc, start: Situation, first: str, second: str, budget: Budget
) -> bool:
    """Whether ``second`` can run only after ``first`` has. Both are ids of automations."""
    others = tuple(auto for auto in start.waiting if auto.id != first)
    without_it = _Spread(doc, replace(start, waiting=others), budget)
    return second not in without_it.fired and not budget.is_spent


def _matters_to(doc: TemplateDoc, auto: AutomationDef) -> Set[str]:
    """The steps for which it can change if they are there, or get completed."""
    targets = {*_leaves(auto, "visibility"), *_leaves(auto, "status")}
    return (targets & doc.step_ids) | {
        step_id
        for step_id in _leaves(auto, "assignment")
        if (step := doc.step(step_id)) and step.can_complete_only_assignees
    }


def what_decides(
    doc: TemplateDoc, automations: Sequence[AutomationDef], step_id: str
) -> Set[Tuple[str, str]]:
    """The answers and step outcomes that can change whether this step is there.

    They are what the automations that matter to it read, and then whatever decides
    whether the steps those automations wait for get completed.
    """
    mattering_to = _by_step(automations, lambda auto: _matters_to(doc, auto))
    decides: Set[Tuple[str, str]] = set()
    looked_at: Set[str] = set()
    to_look_at: List[str] = [step_id]
    while to_look_at:
        for auto in mattering_to.pop(to_look_at.pop(), ()):
            if auto.id not in looked_at:
                looked_at.add(auto.id)
                refs = (condition_ref(c) for c in auto.conditions)
                decides |= {ref for ref in refs if ref is not None}
                to_look_at.extend(waits_for(doc, auto))
    return decides
