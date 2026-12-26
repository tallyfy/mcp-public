"""Independence partitioning, the assignment cap, and one bounded simulation.

Spec sections 3.5, 3.6 and 3.7.

The whole combinatorial control lives here. Components are walked SEPARATELY and
their findings unioned, so total cost is the SUM over components rather than the
product: a template with forty unrelated rules costs about as much as forty
templates with one rule each.
"""

from __future__ import annotations

import heapq
import itertools
import math
from dataclasses import dataclass, field
from typing import (
    Any,
    Callable,
    Dict,
    FrozenSet,
    Iterable,
    Iterator,
    List,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)

from template_testing.document import (
    AutomationDef,
    ConditionDef,
    Person,
    StepDef,
    TemplateDoc,
)
from template_testing.domains import (
    BLANK,
    FieldOutcome,
    StepOutcome,
    Variable,
    build_variables,
    condition_ref,
    fold_conditions,
)

# The default is also the most, whatever a caller asks for: see ``capped``.
DEFAULT_MAX_ASSIGNMENTS = 50_000

# What one call may spend over all its walks, counted in looks (see ``Budget``).
MOST_LOOKS = 12_000_000

# How many answers, over all its questions, a sample may have and still pair them. The
# table of the pairs takes a bit for every two answers, so 50 MB for this many
# (tallyfy/mcp#1976).
MOST_ANSWERS_PAIRED = 20_000

# The kinds of action that api-v2 skips when their step is completed.
_NOT_ON_A_COMPLETED_STEP = frozenset({"visibility", "deadline", "assignment"})


@dataclass
class Application:
    """One action applied during one simulation."""

    automation_id: str
    action_id: str
    action_type: str
    action_verb: str
    target_step_id: str
    changed: bool
    # api-v2 did nothing, because the step was completed at that moment. For a reopen it is
    # the step that set the automation off.
    ignored: bool
    # The step whose reopening set the automation off, or None when something else did.
    on_reopening: Optional[str] = None
    deadline: Optional[tuple] = None
    names: FrozenSet[Person] = frozenset()


@dataclass
class SimulationResult:
    shown: Set[str] = field(default_factory=set)
    applicable: Set[str] = field(default_factory=set)
    effective: Set[str] = field(default_factory=set)
    applications: List[Application] = field(default_factory=list)
    unassigned_visible: Set[str] = field(default_factory=set)
    stalled: Set[str] = field(default_factory=set)
    # The steps that are visible, and those that somebody is on, once the kick-off
    # automations have run. ``order.any_order`` starts from these.
    visible_at_launch: Set[str] = field(default_factory=set)
    staffed_at_launch: Set[str] = field(default_factory=set)
    visible_at_end: Set[str] = field(default_factory=set)
    completed: Set[str] = field(default_factory=set)
    never_visible: Set[str] = field(default_factory=set)
    # The automations that ran when the process started.
    ran_at_launch: Set[str] = field(default_factory=set)


@dataclass
class Component:
    index: int
    automation_ids: Tuple[str, ...]
    variables: Tuple[Variable, ...]
    # The components this one joins, when a question needs several (``join_components``).
    parts: Tuple["Component", ...] = ()


@dataclass
class Assignment:
    """One complete set of answers. ``field_values`` is keyed by field id."""

    field_values: Dict[str, FieldOutcome]
    step_outcomes: Dict[str, StepOutcome]

    def describe(self, doc: TemplateDoc) -> Dict[str, str]:
        """The witness, in field labels and answers a human would recognise."""
        out: Dict[str, str] = {}
        for field_id, value in self.field_values.items():
            fdef = doc.field(field_id)
            if fdef is None:
                continue
            out[fdef.label] = value.describe(fdef.is_multi_value)
        for step_id, outcome in self.step_outcomes.items():
            step = doc.step(step_id)
            if step is None:
                continue
            out[step_name(step)] = outcome.describe()
        return out


def step_name(step: StepDef) -> str:
    """How a report names a step where it stands beside field labels."""
    return f"Step {step.position}: {step.title}"


# ---------------------------------------------------------------------------
# 3.5 Independence partitioning
# ---------------------------------------------------------------------------


def _conditions_by_ref(
    automations: Sequence[AutomationDef],
) -> Dict[Tuple[str, str], List]:
    out: Dict[Tuple[str, str], List] = {}
    for auto in automations:
        for cond in auto.conditions:
            ref = condition_ref(cond)
            if ref is not None:
                out.setdefault(ref, []).append(cond)
    return out


def _automation_refs(auto: AutomationDef) -> Set[Tuple[str, str]]:
    return {r for r in (condition_ref(c) for c in auto.conditions) if r is not None}


def build_components(doc: TemplateDoc) -> List[Component]:
    """Connected components over the automations (spec 3.5).

    Two automations are adjacent when they share a condition variable, when one's
    action target is a step the other names in a condition, or when one's action
    target owns a form field the other names in a condition (a Capture condition
    fires on its owning step's completion, so ownership is a real edge, spec 2.6).

    ⚠️ One edge here is NOT in the spec and is deliberate: two automations that
    apply a VISIBILITY action to the SAME target step are also adjacent. Without
    it a step's ``show`` rules can land in different components, and since a
    component walk evaluates only its own automations, one component would report
    the step as never shown while another shows it. Check 1 is a universal claim,
    so that would be a false "can never appear" - the exact failure spec 3.6 says
    would cost this tool its credibility. The edge only ever merges components, so
    it cannot create a finding that the spec's edge set would not also allow.
    """
    live = [a for a in doc.automations if not a.archived_at]
    index = {a.id: i for i, a in enumerate(live)}
    parent = list(range(len(live)))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    refs = {a.id: _automation_refs(a) for a in live}
    targets = {a.id: {act.target_step_id for act in a.actions if act.target_step_id} for a in live}
    vis_targets = {
        a.id: {
            act.target_step_id
            for act in a.actions
            if act.target_step_id and act.action_type == "visibility"
        }
        for a in live
    }

    for i, left in enumerate(live):
        for right in live[i + 1 :]:
            adjacent = bool(refs[left.id] & refs[right.id])
            if not adjacent:
                for tgt in targets[left.id]:
                    if ("step", tgt) in refs[right.id]:
                        adjacent = True
                        break
                    owner_fields = doc.step(tgt).capture_ids if doc.step(tgt) else ()
                    if any(("field", cid) in refs[right.id] for cid in owner_fields):
                        adjacent = True
                        break
            if not adjacent:
                for tgt in targets[right.id]:
                    if ("step", tgt) in refs[left.id]:
                        adjacent = True
                        break
                    owner_fields = doc.step(tgt).capture_ids if doc.step(tgt) else ()
                    if any(("field", cid) in refs[left.id] for cid in owner_fields):
                        adjacent = True
                        break
            if not adjacent and (vis_targets[left.id] & vis_targets[right.id]):
                adjacent = True
            if adjacent:
                union(index[left.id], index[right.id])

    grouped: Dict[int, List[AutomationDef]] = {}
    for auto in live:
        grouped.setdefault(find(index[auto.id]), []).append(auto)

    components: List[Component] = []
    for i, (_, members) in enumerate(sorted(grouped.items())):
        members = sorted(members, key=lambda a: a.position)
        variables = build_variables(doc, _conditions_by_ref(members))
        components.append(
            Component(
                index=i,
                automation_ids=tuple(a.id for a in members),
                variables=tuple(variables[k] for k in sorted(variables, key=lambda k: (k[0], k[1]))),
            )
        )
    return components


def steps_changed_by(
    automations: Sequence[AutomationDef],
    action_types: Sequence[str] = ("visibility", "assignment", "status"),
) -> Set[str]:
    """Every step these automations show, hide, assign, clear or reopen."""
    return {
        action.target_step_id
        for auto in automations
        for action in auto.actions
        if action.action_type in action_types and action.target_step_id
    }


def join_components(index: int, components: Sequence[Component]) -> Component:
    """Several components as one. They have no variable in common, so none is repeated."""
    return Component(
        index=index,
        automation_ids=tuple(i for c in components for i in c.automation_ids),
        variables=tuple(sorted((v for c in components for v in c.variables), key=lambda v: v.key)),
        parts=tuple(components),
    )


# ---------------------------------------------------------------------------
# 3.6 The cap, and the honesty requirement
# ---------------------------------------------------------------------------


def domain_product(variables: Sequence[Variable]) -> int:
    total = 1
    for var in variables:
        total *= max(1, len(var.domain))
    return total


def capped(max_assignments: int) -> int:
    """What a caller asked for, and never more than ``DEFAULT_MAX_ASSIGNMENTS``.

    The engine bounds itself as well as the tools that call it. A walk of 10**12
    paths does not end, and it takes the process it runs in with it, which on the
    shared server is everybody's (tallyfy/mcp#1700).
    """
    return min(max_assignments, DEFAULT_MAX_ASSIGNMENTS)


class Budget:
    """What one call may still spend, over all its walks.

    The cap above bounds one walk. A template can need many walks, and each path is
    gone through more than once, so the cap alone does not bound a call. A look is one
    step, condition or action that is gone through once. What goes through them pays for
    them itself, in ``simulate``, ``order._Spread`` and ``domains.fold``, so that no caller
    has to work out what a walk cost. Nothing here reads a clock, so the same template
    always gives the same report. A caller that somebody waits for brings its own clock,
    and the budget then counts as spent as soon as ``is_out_of_time`` says so.
    """

    def __init__(self, looks: int = MOST_LOOKS) -> None:
        self._left = looks
        self.is_out_of_time: Callable[[], bool] = lambda: False

    def spend(self, looks: int) -> None:
        self._left -= looks

    @property
    def is_spent(self) -> bool:
        return self._left <= 0 or self.is_out_of_time()

    def paths(self, looks_per_path: int) -> int:
        """How many paths it still pays for. At least one, so that every walk says something."""
        return max(1, self._left // max(1, looks_per_path))


class _Tally:
    """How many of the sets added so far hold each answer.

    A set of answers is one integer, with a bit for each answer in it. The counts are kept
    the same way: the first integer has the last binary digit of every count, the second
    the digit before it, and so on. So one addition counts for all the answers at once.
    """

    def __init__(self) -> None:
        self._digits: List[int] = []

    def add(self, answers: int) -> None:
        carry = answers
        for place, digit in enumerate(self._digits):
            self._digits[place], carry = digit ^ carry, digit & carry
        if carry:
            self._digits.append(carry)

    def fewest(self, answers: int) -> int:
        """Those of these answers that the fewest sets hold."""
        for digit in reversed(self._digits):
            answers = answers & ~digit or answers
        return answers


def _first_in(answers: int) -> int:
    """The number of the first answer in a set. The set may not be empty."""
    return (answers & -answers).bit_length() - 1


def _sampled_rows(sizes: Sequence[int]) -> Iterator[Tuple[int, ...]]:
    """Rows in which any two answers to different questions meet, each answer by its number.

    The first rows try every answer of every question once, so a walk that spends the last
    looks has left none out. One that starts after that tries one row, and the clock can
    stop a walk at any row. With more than ``MOST_ANSWERS_PAIRED`` answers there are no
    other rows. The rest is greedy rather than optimal on purpose: the engine must be a
    pure function of its input, so nothing here may consult a clock or a random source.
    Ties break on the number of the row, which makes two runs over the same template
    byte-identical. Each row is made when it is read, so a walk that stops early never pays
    for the rest.
    """
    made = max(sizes)
    for n in range(made):
        yield tuple(n % size for size in sizes)

    # A question with one answer leaves nothing to choose, and a long template has many.
    to_choose = [k for k, size in enumerate(sizes) if size > 1]
    total = sum(sizes[k] for k in to_choose)
    if total > MOST_ANSWERS_PAIRED:
        return

    # From here on an answer goes by its place among the answers of all the questions, so
    # that one integer can hold any set of them. A Python set for every answer and other
    # question took 687 MB for 70 questions of 64 answers (tallyfy/mcp#1976).
    first = dict(zip(to_choose, itertools.accumulate((sizes[k] for k in to_choose), initial=0)))
    all_of = {k: ((1 << sizes[k]) - 1) << first[k] for k in to_choose}
    # for each answer, those that some row already holds beside it
    met = [0] * total

    def remember(row: Sequence[int]) -> None:
        answers = [first[k] + row[k] for k in to_choose]
        together = sum(1 << answer for answer in answers)
        for answer in answers:
            met[answer] |= together

    for n in range(made):
        remember([n % size for size in sizes])
    for i, j in itertools.combinations(to_choose, 2):
        for a in range(first[i], first[i] + sizes[i]):
            while missing := all_of[j] & ~met[a]:
                # Start from the first pair still missing. Each other question gets the
                # answer that has met the fewest of those picked so far. When several have,
                # they take turns. Always taking the first of them needs about twice the rows
                # for a long list of questions with three answers.
                picked = {i: a, j: _first_in(missing)}
                times = _Tally()
                for answer in picked.values():
                    times.add(met[answer])
                for k in to_choose:
                    if k not in picked:
                        fewest = times.fewest(all_of[k])
                        turn = first[k] + made % sizes[k]
                        picked[k] = _first_in(fewest >> turn << turn or fewest)
                        times.add(met[picked[k]])
                row = tuple(picked[k] - first[k] if k in picked else 0 for k in range(len(sizes)))
                remember(row)
                made += 1
                yield row


class PairRows:
    """A sample of the product, of at most ``most_rows`` rows.

    With enough rows, any two answers to different questions meet in one of them. With more
    than ``MOST_ANSWERS_PAIRED`` answers they need not: each answer is tried, and no more.
    """

    def __init__(self, variables: Sequence[Variable], most_rows: int) -> None:
        self._domains = [v.domain for v in variables]
        self._most_rows = most_rows

    def __iter__(self) -> Iterator[Tuple[Any, ...]]:
        rows = _sampled_rows([len(domain) for domain in self._domains])
        for row in itertools.islice(rows, self._most_rows):
            yield _answers(self._domains, row)


class ProductRows:
    """Every row of the full product, once, and first those that ``PairRows`` would pick.

    So a walk that is stopped part way is as good a sample as any of that many paths
    (tallyfy/mcp#1960). Not a list: each row is made when it is read. It knows its length
    without making a row, and every read starts at the first.
    """

    def __init__(self, variables: Sequence[Variable]) -> None:
        self._domains = [v.domain for v in variables]

    def __len__(self) -> int:
        return math.prod(len(domain) for domain in self._domains)

    def __iter__(self) -> Iterator[Tuple[Any, ...]]:
        sizes = [len(domain) for domain in self._domains]
        sampled = set()
        for row in _sampled_rows(sizes):
            sampled.add(row)
            yield _answers(self._domains, row)
        for row in itertools.product(*map(range, sizes)):
            if row not in sampled:
                yield _answers(self._domains, row)


def _answers(domains: Sequence[Tuple[Any, ...]], row: Tuple[int, ...]) -> Tuple[Any, ...]:
    return tuple(domain[n] for domain, n in zip(domains, row))


def most_answers(variables: Sequence[Variable]) -> int:
    """How many answers the longest question has. So many sampled rows try every answer."""
    return max((len(v.domain) for v in variables), default=1)


def enumerate_assignments(
    variables: Sequence[Variable], max_assignments: int
) -> Tuple[Union[List[Tuple[Any, ...]], ProductRows, PairRows], bool]:
    """Every row of the product when it fits, and the sample of ``PairRows`` when it does not.

    So the rows of a sample pair the answers up to ``MOST_ANSWERS_PAIRED`` of them, and only
    try each answer when there are more.

    Returns ``(rows, truncated)``. A truncated component may never emit a "never"
    claim; that rule is enforced where findings are built, not here.
    """
    max_assignments = capped(max_assignments)
    if not variables:
        return [()], False
    if domain_product(variables) <= max_assignments:
        return ProductRows(variables), False
    return PairRows(variables, max_assignments), True


def rows_to_walk(
    component: Component, max_assignments: int
) -> Tuple[Iterable[Tuple[Any, ...]], bool]:
    """The answers one walk tries, and whether they are only a sample of them all.

    A joined walk that is too large for the full product first tries every answer, and
    then every set of answers of each part that fits under the cap by itself. So it misses
    nothing that such a part finds alone, as long as the cap and the budget last for all
    those rows (tallyfy/mcp#1960).
    """
    rows, truncated = enumerate_assignments(component.variables, max_assignments)
    if truncated and component.parts:
        sample = iter(rows)
        every_answer = itertools.islice(sample, most_answers(component.variables))
        every_part = _each_part_in_full(component, max_assignments)
        in_turn = itertools.chain(every_answer, every_part, sample)
        return itertools.islice(in_turn, max_assignments), True
    return rows, truncated


def _each_part_in_full(component: Component, max_assignments: int) -> Iterator[Tuple[Any, ...]]:
    """Rows in which each part that fits goes through all its answers, more than once if need be."""

    def over_and_over(rows: Iterable[Any]) -> Iterator[Any]:
        while True:
            yield from rows

    per_part = [enumerate_assignments(p.variables, max_assignments) for p in component.parts]
    longest = max((len(rows) for rows, sampled in per_part if not sampled), default=0)
    place = {variable.key: n for n, variable in enumerate(component.variables)}
    order = [place[variable.key] for part in component.parts for variable in part.variables]
    for rows in itertools.islice(zip(*(over_and_over(rows) for rows, _ in per_part)), longest):
        answers = dict(zip(order, itertools.chain(*rows)))
        yield tuple(answers[n] for n in range(len(order)))


def looks_to_choose_a_row(component: Component, max_assignments: int) -> int:
    """What each row of a walk pays for being chosen, on top of being walked.

    A row of a sample pays one look for every answer and one for every two questions. A walk
    that fits under the cap goes through every row, so it pays nothing. Neither does one
    with more than ``MOST_ANSWERS_PAIRED`` answers, because ``_sampled_rows`` chooses none
    for it. A joined walk of that size still reads the samples of its parts, and pays for
    those.
    """
    if domain_product(component.variables) <= capped(max_assignments):
        return 0
    sizes = [len(v.domain) for v in component.variables if len(v.domain) > 1]
    if sum(sizes) > MOST_ANSWERS_PAIRED:
        return sum(looks_to_choose_a_row(part, max_assignments) for part in component.parts)
    return sum(sizes) + math.comb(len(sizes), 2)


def one_pass(doc: TemplateDoc, automations: Sequence[AutomationDef]) -> int:
    """The looks it takes to go once through every step, condition and action of a walk."""
    return len(doc.steps) + sum(len(a.conditions) + len(a.actions) for a in automations)


def assignment_from_row(
    variables: Sequence[Variable], row: Sequence[Any]
) -> Assignment:
    field_values: Dict[str, FieldOutcome] = {}
    step_outcomes: Dict[str, StepOutcome] = {}
    for var, value in zip(variables, row):
        if var.kind == "field":
            field_values[var.ref_id] = value
        else:
            step_outcomes[var.ref_id] = value
    return Assignment(field_values=field_values, step_outcomes=step_outcomes)


# ---------------------------------------------------------------------------
# 3.7 Simulating one assignment
# ---------------------------------------------------------------------------


def step_waited_for(doc: TemplateDoc, condition: ConditionDef) -> Optional[str]:
    """The step whose completion settles this condition. None for a kick-off answer."""
    ref = condition_ref(condition)
    if ref is None:
        return None
    kind, ref_id = ref
    if kind == "step":
        return ref_id
    fdef = doc.field(ref_id)
    return fdef.owner_step_id if fdef else None


def waits_for(doc: TemplateDoc, auto: AutomationDef) -> Set[str]:
    """Every step whose completion or reopening makes api-v2 look at this automation.

    AutomatedAction::whereActionRulesDependentOnStep, AutomatedAction.php:173-192: the
    steps that its conditions name, and the steps that hold a form field they name.

    ⚠️ A form field's value changing does not trigger anything. A Capture
    condition is evaluated when the step that OWNS that field is completed or
    reopened (spec 2.6). This is not obvious from the data model and it changes
    which paths exist.
    """
    waited_for = (step_waited_for(doc, c) for c in auto.conditions)
    return {step_id for step_id in waited_for if step_id is not None}


def answers_at_launch(doc: TemplateDoc, assignment: Assignment) -> Dict[str, FieldOutcome]:
    """The answers a new process holds: a question on a step is still blank."""
    asked_on_a_step = doc.capture_ids
    return {
        field_id: BLANK if field_id in asked_on_a_step else answer
        for field_id, answer in assignment.field_values.items()
    }


def completable(step: StepDef, has_assignee: bool) -> bool:
    """Nobody can complete a step with no assignee when only assignees may.

    An unassigned step whose ``can_complete_only_assignees`` is false is untidy
    (check 4) and not stuck (check 5): any member may complete it.
    """
    return has_assignee or not step.can_complete_only_assignees


def simulate(
    doc: TemplateDoc,
    automations: Sequence[AutomationDef],
    assignment: Assignment,
    budget: Budget,
    backwards: bool = False,
    leave_last: Sequence[str] = (),
) -> SimulationResult:
    """One bounded event simulation. Mirrors api-v2; see spec 3.7 step by step.

    People complete the steps in the order the template lists them, and answer the
    questions on a step as they complete it. A step whose outcome says that a person
    reopens it is reopened at once, and then completed again.

    ``backwards`` turns two orders round: the last step first, and the automations that
    one completion triggers from the last to the first. ``leave_last`` names steps and
    automations whose turn comes after all the others that are ready, in the order given.
    """
    budget.spend(one_pass(doc, automations))
    result = SimulationResult()
    steps = list(doc.steps)
    by_id = {s.id: s for s in steps}

    # 1. Pre-pass. Hidden at launch is DERIVED from the whole template's show
    #    actions, not from the component being walked, because that is what the
    #    observer does at run.created (spec 2.4).
    hidden = set(doc.hidden_at_launch())
    visible = {s.id for s in steps if s.id not in hidden}
    completed: Set[str] = set()
    who_is_on = dict(doc.who_starts_on)
    executed: Set[str] = set()
    reopened_by_a_person: Set[str] = set()
    reopened_now: List[str] = []
    left_last = {step_or_automation: rank for rank, step_or_automation in enumerate(leave_last)}

    def turn(each: Union[StepDef, AutomationDef]) -> Tuple[int, int]:
        """When this walk takes a step or an automation, among those that are ready."""
        return left_last.get(each.id, -1), -each.position if backwards else each.position

    outcomes = assignment.step_outcomes
    reads = {step_id: outcome.while_open for step_id, outcome in outcomes.items()}
    field_values = answers_at_launch(doc, assignment)
    result.shown = {s.id for s in steps if s.id in visible}
    steps_in_turn = sorted(steps, key=turn)
    place = {step.id: n for n, step in enumerate(steps_in_turn)}
    # The places of the steps that may be ready, the next one first. What makes a step
    # ready puts it back, so nothing has to go through all of them after each completion.
    may_be_ready = list(range(len(steps)))
    triggered_by: Dict[str, List[AutomationDef]] = {}
    for auto in automations:
        for step_id in waits_for(doc, auto):
            triggered_by.setdefault(step_id, []).append(auto)

    def apply_actions(auto: AutomationDef, trigger: Optional[str]) -> None:
        changed_any = False
        on_reopening = trigger if trigger not in completed else None
        for action in sorted(auto.actions, key=lambda a: a.position):
            target = action.target_step_id
            step = by_id.get(target)
            changed = False
            # BaseAction.php:92, :113 and :182: api-v2 shows, hides, assigns, clears or
            # dates only a step that is not completed. For any other it returns false,
            # and nothing changes. It reopens any but the step that set the automation off
            # (BaseAction.php:265).
            ignored = target in completed and (
                action.action_type in _NOT_ON_A_COMPLETED_STEP
                or (action.action_verb == "reopen" and target == trigger)
            )
            if step is None or ignored:
                # Check 6 reports a target that does not exist.
                pass
            elif action.action_type == "visibility":
                # A show of a visible step, or a hide of a hidden one, changes nothing.
                if action.action_verb == "show" and target not in visible:
                    visible.add(target)
                    result.shown.add(target)
                    heapq.heappush(may_be_ready, place[target])
                    changed = True
                elif action.action_verb == "hide" and target in visible:
                    visible.discard(target)
                    changed = True
            elif action.action_type == "assignment":
                before = who_is_on[target]
                who_is_on[target] = action.who_is_left_on(before)
                if action.action_verb in ("clear_assignees", "unassign"):
                    changed = bool(before)
                else:
                    changed = not before or action.action_verb == "assign_only"
                    heapq.heappush(may_be_ready, place[target])
            elif action.action_type == "deadline":
                changed = True
            elif action.action_type == "status" and action.action_verb == "reopen":
                if target in completed:
                    reopen(target)
                    changed = True
            elif action.acts_outside_the_steps:
                # An emit_webhook, or an escalation comment that emails people
                # (tallyfy/mcp#1740), has a side effect this engine cannot see,
                # so it is never `no_effect` (spec check 2).
                changed = True
            result.applications.append(
                Application(
                    automation_id=auto.id,
                    action_id=action.id,
                    action_type=action.action_type,
                    action_verb=action.action_verb,
                    target_step_id=target,
                    changed=changed,
                    ignored=ignored,
                    on_reopening=on_reopening,
                    deadline=action.deadline,
                    names=action.names,
                )
            )
            changed_any = changed_any or changed
        executed.add(auto.id)
        if changed_any:
            result.effective.add(auto.id)

    def reopen(step_id: str) -> None:
        completed.discard(step_id)
        heapq.heappush(may_be_ready, place[step_id])
        if step_id in outcomes:
            reads[step_id] = outcomes[step_id].when_reopened
            reopened_now.append(step_id)

    def evaluate(auto: AutomationDef, trigger: Optional[str] = None) -> None:
        # Automations fire at most once per run: both observers skip one that has
        # already executed (ApplyRulesWithPrerunConditions.php:50-52,
        # ApplyRules.php:42-45). That is what keeps a single path cheap.
        if auto.id in executed:
            return
        if not fold_conditions(auto.conditions, field_values, reads, budget.spend):
            return
        result.applicable.add(auto.id)
        apply_actions(auto, trigger)

    def completed_or_reopened(step: StepDef) -> None:
        """What api-v2 does when a person completes a step, and when one reopens it."""
        waiting = triggered_by.get(step.id, [])
        budget.spend(len(waiting))
        for auto in sorted(waiting, key=turn):
            evaluate(auto, step.id)
        # "Reopened" holds only while api-v2 handles this event (Task.php:3611).
        for step_id in reopened_now:
            if step_id not in completed:
                reads[step_id] = outcomes[step_id].while_open
        reopened_now.clear()

    # 2. Kick-off. Only automations with at least one Prerun condition, once, in
    #    position order (spec 2.6 selector 1).
    for auto in sorted(automations, key=lambda a: a.position):
        if auto.has_prerun_condition:
            evaluate(auto)
    result.ran_at_launch = set(executed)
    result.visible_at_launch = set(visible)
    result.staffed_at_launch = {step_id for step_id, on in who_is_on.items() if on}

    # 3. Progression. It ends by itself: an automation fires at most once, and a person
    #    reopens a step at most once.
    while may_be_ready:
        picked = steps_in_turn[heapq.heappop(may_be_ready)]
        if (
            picked.id not in visible
            or picked.id in completed
            or not completable(picked, bool(who_is_on[picked.id]))
        ):
            continue
        if not who_is_on[picked.id]:
            result.unassigned_visible.add(picked.id)
        completed.add(picked.id)
        for field_id in picked.capture_ids:
            if field_id in field_values:
                field_values[field_id] = assignment.field_values[field_id]
        outcome = outcomes.get(picked.id)
        if outcome is not None:
            reads[picked.id] = outcome.when_done
        completed_or_reopened(picked)
        if outcome and outcome.is_reopened and picked.id not in reopened_by_a_person:
            reopened_by_a_person.add(picked.id)
            reopen(picked.id)
            completed_or_reopened(picked)

    # 4. Termination.
    for step in steps:
        if step.id in visible and step.id not in completed:
            result.visible_at_end.add(step.id)
            if not who_is_on[step.id]:
                result.unassigned_visible.add(step.id)
            if not completable(step, bool(who_is_on[step.id])):
                result.stalled.add(step.id)
    result.completed = completed
    result.never_visible = {s.id for s in steps if s.id not in result.shown}
    return result
