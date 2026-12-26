"""Variable domains, and the condition semantics the walk evaluates.

Spec sections 2.2, 2.3, 3.2, 3.3 and 3.4.

The domain of a field is built from **only the statements its own conditions
name**, plus sentinels. A twenty-option dropdown tested against one value has two
cases, not twenty. That, plus the independence partitioning in ``walk.py``, is
what keeps this bounded.
"""

from __future__ import annotations

import itertools
from dataclasses import dataclass
from functools import cached_property
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

from template_testing.document import (
    CONDITIONABLE_CAPTURE,
    CONDITIONABLE_PRERUN,
    CONDITIONABLE_STEP,
    STEP_ANY_TIME,
    STEP_OPERATIONS,
    ConditionDef,
    FieldDef,
    TemplateDoc,
)

# A value that equals no statement, contains no needle, is non-empty and is not
# numeric: "anything else the user might type". This is what makes a domain a
# sound abstraction of an infinite input space rather than a guess (spec 3.3
# rule 7). It is built to be un-collidable and is checked against the real
# statements in ``_other_sentinel``.
_OTHER_BASE = "~~tallyfy-other~~"
# Characters the sentinel may be built from, ordered so the result is stable
# across runs (the engine must be a pure function, so nothing here may consult a
# clock or a random source).
_SENTINEL_ALPHABET = "~^`|@#%&*_=+zqxjkv0987654321"
OTHER_LABEL = "(any other answer)"
EMPTY_LABEL = "(left blank)"

# The time dimension on a `completed` step condition
# (StepCondition::timeClauseFulfilled, StepCondition.php:87-110).
OTHER_TIME = "~~other-time~~"


@dataclass(frozen=True)
class FieldOutcome:
    """One assignment's answer to one field.

    ``selected`` is a tuple so multi-value fields (MultiValueCapture /
    MultiDimensionsCapture, whose ``equals`` is ``in_array`` over the selected
    set) and scalar fields share one representation.
    """

    selected: Tuple[str, ...]
    is_other: bool = False

    @property
    def scalar(self) -> str:
        return self.selected[0] if self.selected else ""

    def describe(self, multi: bool) -> str:
        if self.is_other:
            return OTHER_LABEL
        if not self.selected or (len(self.selected) == 1 and self.selected[0] == ""):
            return EMPTY_LABEL
        return ", ".join(self.selected) if multi else self.scalar


@dataclass(frozen=True)
class StepOutcome:
    """One assignment's answer to "what happened to this step".

    ``ops`` is a frozenset rather than a single operation. Spec 3.4 defines the
    domain as the tested operations plus ``NONE_OF_THESE``, i.e. one operation at
    a time. This engine walks that set AND, when two or more compatible
    operations are tested on one step, each combination of them that can hold.

    That is a deliberate, recorded SUPERSET of the spec's domain, for one reason:
    checks 1 and 2 are universal claims, and a domain that can never satisfy
    ``completed AND approved`` would report a step reachable only through that
    conjunction as "can never appear". Each combination that can hold is one more
    outcome to walk, and testing ``reopened`` doubles them all. They can only remove
    false universals, never add them.

    Two operations are not ways to finish a step. ``reopened`` says that a person
    reopens the step after finishing it, which api-v2 handles as an event of its own
    (ApplyRules.php:16). The step is then no longer completed, so the two never hold
    together (StepCondition.php:70-73, tallyfy/mcp#1960). ``not_assigned`` says that
    nobody is on the step, which can hold at any time (StepCondition.php:74-75).
    """

    ops: FrozenSet[str]
    time_clause: Optional[str] = None

    @property
    def is_reopened(self) -> bool:
        return "reopened" in self.ops

    @cached_property
    def while_open(self) -> "StepOutcome":
        """What the conditions read before the step is completed."""
        return StepOutcome(self.ops & {"not_assigned"})

    @cached_property
    def when_done(self) -> "StepOutcome":
        return StepOutcome(self.ops - {"reopened"}, self.time_clause)

    @cached_property
    def when_reopened(self) -> "StepOutcome":
        """What they read in the moment that somebody, or an automation, reopens it."""
        return StepOutcome(self.while_open.ops | {"reopened"})

    def describe(self) -> str:
        done = self.ops - {"reopened"}
        body = " and ".join(sorted(done)) or "(none of the tested outcomes)"
        if self.time_clause and self.time_clause != OTHER_TIME:
            body = f"{body} ({self.time_clause})"
        if self.time_clause == OTHER_TIME:
            body = f"{body} (at some other time)"
        return f"{body}, then reopened" if self.is_reopened else body


# What a question reads as until somebody answers it. In api-v2 an unanswered field
# holds an empty string, so "is not X" is TRUE about it (CaptureCondition.php,
# SimpleValueCapture.php). A question on a step can be answered from the moment the
# step is open, before anybody completes it (TaskCaptureRequest.php).
BLANK = FieldOutcome(selected=("",))

# Operations that cannot hold at once, so no combination of outcomes has both.
_MUTUALLY_EXCLUSIVE = (
    frozenset({"approved", "rejected"}),
    frozenset({"acknowledged", "expired"}),
)

# A step of these types always ends in one of the two (Task::complete).
_ENDS_AS = {
    "approval": frozenset({"approved", "rejected"}),
    "expiring": frozenset({"acknowledged", "expired"}),
    "expiring_email": frozenset({"acknowledged", "expired"}),
}


@dataclass(frozen=True)
class Variable:
    """A free input of the machine. ``kind`` is "field" or "step"."""

    kind: str
    ref_id: str
    label: str
    domain: Tuple[Any, ...]
    sampled: bool = False

    @property
    def key(self) -> Tuple[str, str]:
        return (self.kind, self.ref_id)


def _other_sentinel(avoid: Sequence[str]) -> str:
    """A value matching none of ``avoid`` by equality or by substring.

    ⚠️ Built from a character NOTHING to avoid contains, never by extending a
    fixed base. The obvious loop, "append a character until nothing matches",
    does not terminate: a one-character needle that already appears in the base
    is still a substring however much is appended, and ``_OTHER_BASE`` contains
    most of the alphabet. Measured while writing this: a template whose
    ``contains`` needles were ``a b c d`` hung the walk.

    When every candidate character is used, no non-empty value can avoid every
    needle, which is a real property of the input rather than a bug. The longest
    unused-character attempt is returned; the domain is then an approximation and
    the OTHER case may satisfy a ``contains`` it was meant to miss, which can
    only make a universal claim MORE conservative.
    """
    lowered = [a.lower() for a in avoid if a]
    used = set("".join(lowered))
    for char in _SENTINEL_ALPHABET:
        if char in used:
            continue
        candidate = char * 12
        if candidate not in lowered:
            return candidate
    # Every character in the alphabet appears in something we must avoid.
    fallback = _OTHER_BASE
    while fallback.lower() in lowered:
        fallback += _SENTINEL_ALPHABET[0]
    return fallback


# Every mix of this many tested values gets an answer of its own, so three words that
# are tested with "contains" give all eight. A field tested for more than this holds
# a sample of the mixes, and the walk says that it is one (tallyfy/mcp#1960).
MOST_VALUES_MIXED = 6


def _mixes(values: Sequence[str]) -> Tuple[List[Tuple[str, ...]], bool]:
    """Every group of these values, the single ones first, and whether that is all of them."""
    if len(values) > MOST_VALUES_MIXED:
        return [(value,) for value in values] + [tuple(values)], False
    sizes = range(1, len(values) + 1)
    return [mix for size in sizes for mix in itertools.combinations(values, size)], True


def _text_holding(words: Sequence[str], needles: Sequence[str], taken: Sequence[str]) -> str:
    """A text that contains these words, no other needle, and is not a value in ``taken``."""

    def holds(text: str) -> Set[str]:
        return {needle for needle in needles if needle.lower() in text.lower()}

    wanted = set().union(*(holds(word) for word in words))
    plain = " ".join(words)
    if holds(plain) == wanted and plain.lower() not in {value.lower() for value in taken}:
        return plain
    # Two words can make a third where they meet. A character nobody tests keeps them apart.
    spacer = _other_sentinel([*needles, *taken])[0]
    return spacer + spacer.join(words) + spacer


def _statement_members(statement: Any) -> List[str]:
    """The values an ``equals_any`` statement names.

    api-v2 sends a list; hand-written rules and some older payloads send a
    comma-separated string. Both are read, because guessing wrong turns a live
    condition into an unsatisfiable one and check 2 then reports a working rule
    as dead.
    """
    if isinstance(statement, (list, tuple, set)):
        return [str(s) for s in statement if s is not None]
    if isinstance(statement, str) and statement:
        return [part.strip() for part in statement.split(",") if part.strip()]
    return []


def _numeric(value: Any) -> Optional[float]:
    """``greater_than``/``less_than`` return FALSE on non-numeric content."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return None
    return None


# What holds for an answer that has nothing in it that a condition names.
_TRUE_OF_ANY_OTHER_ANSWER = frozenset({"not_equals", "not_contains", "is_not_empty"})


def _choices(fdef: FieldDef, conditions: Sequence[ConditionDef]) -> List[FieldOutcome]:
    """The answers of a field that offers its own: one for each way they can read.

    Nobody can give a radio, a dropdown or a multiselect an answer that it does not
    offer. An answer made up from the words of the conditions would be a path that nobody
    can take, and whatever the walk found on it would be false (tallyfy/mcp#1960). So a
    choice stands for all those that read the same, and blank for leaving it open.
    """
    of_any_other = tuple(c.operation in _TRUE_OF_ANY_OTHER_ANSWER for c in conditions)
    found: Dict[Tuple[bool, ...], FieldOutcome] = {}
    for choice in (*fdef.options, ""):
        reads = tuple(evaluate_field_condition(c, FieldOutcome((choice,))) for c in conditions)
        is_other = bool(choice) and reads == of_any_other
        found.setdefault(reads, FieldOutcome((choice,), is_other))
    return sorted(found.values(), key=lambda answer: answer.is_other)


def build_field_domain(fdef: FieldDef, conditions: Sequence[ConditionDef]) -> Variable:
    """The answers to one question that a walk tries."""
    # An empty list of options means that they were not fetched, not that every value is
    # impossible (spec check 8).
    if fdef.has_closed_domain and fdef.options:
        domain, sampled = _choices(fdef, conditions), False
    else:
        domain, sampled = _typed_answers(fdef, conditions)
    if fdef.is_multi_value:
        # MultiValueCapture compares with in_array over the selected set, so each group
        # of the values named is an answer that no single value covers.
        named = [answer.scalar for answer in domain if answer.scalar and not answer.is_other]
        ticked, all_ticked = _mixes(named)
        domain.extend(FieldOutcome(selected=mix) for mix in ticked if len(mix) > 1)
        sampled = sampled or not all_ticked
    return Variable(
        kind="field",
        ref_id=fdef.id,
        label=fdef.label,
        domain=tuple(domain),
        sampled=sampled,
    )


def _typed_answers(
    fdef: FieldDef, conditions: Sequence[ConditionDef]
) -> Tuple[List[FieldOutcome], bool]:
    """The answers of a field that takes any text, and whether they are only a sample.

    Spec 3.3, construction rules 1 to 7 in order.
    """
    equals_values: List[str] = []
    needles: List[str] = []
    thresholds: List[float] = []
    wants_empty = False

    for c in conditions:
        op = c.operation
        if op in ("equals", "not_equals"):
            if c.statement is not None:
                equals_values.append(str(c.statement))
        elif op == "equals_any":
            equals_values.extend(_statement_members(c.statement))
        elif op in ("contains", "not_contains"):
            needle = str(c.statement) if c.statement is not None else ""
            if needle:
                needles.append(needle)
        elif op in ("greater_than", "less_than"):
            num = _numeric(c.statement)
            if num is not None:
                thresholds.append(num)
        elif op in ("is_empty", "is_not_empty"):
            wants_empty = True

    # Case folding: equals / not_equals / equals_any all strtolower both sides,
    # so two statements differing only in case are ONE domain member. Deduplicate
    # case-insensitively or the walk doubles for no reason (spec 3.3).
    seen_lower = set()
    base_values: List[str] = []
    for v in equals_values:
        low = v.lower()
        if low not in seen_lower:
            seen_lower.add(low)
            base_values.append(v)

    distinct_needles: List[str] = []
    for n in needles:
        if n.lower() not in {d.lower() for d in distinct_needles}:
            distinct_needles.append(n)

    numeric_values: List[str] = []
    if thresholds:
        ordered = sorted(set(thresholds))
        numeric_values.append(_fmt_number(ordered[0] - 1))
        for lo, hi in zip(ordered, ordered[1:]):
            mid = (lo + hi) / 2.0
            if lo < mid < hi:
                numeric_values.append(_fmt_number(mid))
        numeric_values.append(_fmt_number(ordered[-1] + 1))
        # The comparisons are strict, so each boundary is its own case.
        numeric_values.extend(_fmt_number(t) for t in ordered)
        # The same numbers written another way, for "above 5, and not the 6 that
        # another condition names".
        numeric_values = [_not_one_of(n, base_values) for n in numeric_values]

    # Two numbers cannot both be the answer, but two words can both be in it. The "none of
    # them" case is the OTHER sentinel below.
    word_mixes, all_word_mixes = _mixes(distinct_needles)
    if fdef.is_multi_value:
        contains_values = distinct_needles
    else:
        contains_values = [_text_holding(mix, distinct_needles, base_values) for mix in word_mixes]
    # What a number holds of a tested word is not worked out, so that is a sample too.
    sampled = not all_word_mixes or bool(distinct_needles and thresholds)

    values: List[str] = []
    for v in base_values + contains_values + numeric_values:
        if v.lower() not in {x.lower() for x in values}:
            values.append(v)

    other = _other_sentinel(values + distinct_needles)
    # When the tested values use up every character, no answer is sure to miss them all.
    sampled = sampled or other.startswith(_OTHER_BASE)

    domain = [FieldOutcome(selected=(v,)) for v in values]
    if wants_empty:
        domain.append(FieldOutcome(selected=("",)))
    # Rule 7: always one OTHER sentinel. It doubles as the "non-numeric content"
    # case rule 5 asks for, because it is not parseable as a number.
    domain.append(FieldOutcome(selected=(other,), is_other=True))
    return domain, sampled


def _fmt_number(value: float) -> str:
    return str(int(value)) if float(value).is_integer() else str(value)


def _not_one_of(number: str, taken: Sequence[str]) -> str:
    """The same number, with zeros after the point until no value in ``taken`` spells it."""
    while number in taken:
        number += "0" if "." in number else ".0"
    return number


def build_step_domain(
    step_id: str, title: str, conditions: Sequence[ConditionDef], step_type: str = ""
) -> Variable:
    """Spec 3.4, with the documented superset noted on ``StepOutcome``.

    Every outcome here is of a step that somebody finished, and api-v2 calls each of
    them ``completed``: approved, rejected, acknowledged and expired all need that
    status (Task.php:2021-2039). So "completed" is part of every outcome. An outcome
    without it would be a path nobody can take (tallyfy/mcp#1960).

    When a condition waits for the step to be reopened, each outcome comes twice: the
    step stays as it was finished, or a person reopens it afterwards.

    An operation outside STEP_OPERATIONS counts as one more way the step can end. That is
    not when api-v2 fires it, so the walk is only a sample.
    """
    tested_ops: List[str] = []
    time_clauses: List[str] = []
    for c in conditions:
        op = c.operation
        if op and op not in tested_ops:
            tested_ops.append(op)
        if op == "completed":
            stmt = c.statement if c.statement not in ("",) else None
            if stmt not in STEP_ANY_TIME and stmt is not None:
                clause = str(stmt)
                if clause not in time_clauses:
                    time_clauses.append(clause)

    outcomes: List[StepOutcome] = []
    time_dimension: List[Optional[str]] = [None]
    if time_clauses:
        time_dimension = list(time_clauses) + [OTHER_TIME]

    def _add(ops: FrozenSet[str]) -> None:
        if "completed" in ops and time_dimension != [None]:
            for tc in time_dimension:
                candidate = StepOutcome(ops=ops, time_clause=tc)
                if candidate not in outcomes:
                    outcomes.append(candidate)
        else:
            candidate = StepOutcome(ops=ops, time_clause=None)
            if candidate not in outcomes:
                outcomes.append(candidate)

    always = frozenset({"completed"}.intersection(tested_ops))
    others = [op for op in tested_ops if op not in always and op != "reopened"]
    for mix in _mixes(others)[0]:
        if not any(pair.issubset(mix) for pair in _MUTUALLY_EXCLUSIVE):
            _add(always.union(mix))

    # NONE_OF_THESE: the step happened, and none of the other tested outcomes hold.
    ends_as = _ENDS_AS.get(step_type)
    if ends_as is None or not ends_as.issubset(others):
        _add(always)

    if "reopened" in tested_ops:
        outcomes += [
            StepOutcome(outcome.ops | {"reopened"}, outcome.time_clause) for outcome in outcomes
        ]

    return Variable(
        kind="step",
        ref_id=step_id,
        label=title,
        domain=tuple(outcomes),
        sampled=not STEP_OPERATIONS.issuperset(tested_ops),
    )


def build_variables(
    doc: TemplateDoc, conditions_by_ref: Dict[Tuple[str, str], List[ConditionDef]]
) -> Dict[Tuple[str, str], Variable]:
    """One variable per reference actually named by a condition (spec 3.2)."""
    variables: Dict[Tuple[str, str], Variable] = {}
    for (kind, ref_id), conds in conditions_by_ref.items():
        if kind == "field":
            fdef = doc.field(ref_id)
            if fdef is None:
                # A dangling Capture/Prerun reference. Check 6 reports it; it
                # contributes no variable because there is no field to answer.
                continue
            variables[(kind, ref_id)] = build_field_domain(fdef, conds)
        else:
            step = doc.step(ref_id)
            if step is None:
                continue
            variables[(kind, ref_id)] = build_step_domain(
                ref_id, step.title, conds, step.step_type
            )
    return variables


def condition_ref(condition: ConditionDef) -> Optional[Tuple[str, str]]:
    """The variable a condition reads, or None when it names nothing usable."""
    if not condition.conditionable_id:
        return None
    if condition.conditionable_type == CONDITIONABLE_STEP:
        return ("step", condition.conditionable_id)
    if condition.conditionable_type in (CONDITIONABLE_CAPTURE, CONDITIONABLE_PRERUN):
        return ("field", condition.conditionable_id)
    return None


# ---------------------------------------------------------------------------
# Evaluation. Mirrors app/Checklist/Checklist/Rules/ exactly.
# ---------------------------------------------------------------------------


def evaluate_field_condition(condition: ConditionDef, outcome: FieldOutcome) -> bool:
    """SimpleValueCapture / MultiValueCapture semantics, spec 2.2.

    ``CaptureCondition::isMet()`` is ``method_exists($capture, $operation)`` then
    a dynamic call, so an operation the capture type does not implement returns
    FALSE silently. An unknown operation therefore answers False here too.

    A question has few answers and a template has many paths, so each answer is read
    once. A list of values is as long as the customer made it.
    """
    if outcome not in condition.answers_read:
        condition.answers_read[outcome] = _answer_meets(condition, outcome)
    return condition.answers_read[outcome]


def _answer_meets(condition: ConditionDef, outcome: FieldOutcome) -> bool:
    op = condition.operation
    values = [v for v in outcome.selected]
    lowered = [v.lower() for v in values]
    scalar = outcome.scalar

    if op == "equals":
        return str(condition.statement or "").lower() in lowered
    if op == "not_equals":
        return str(condition.statement or "").lower() not in lowered
    if op == "equals_any":
        members = {m.lower() for m in _statement_members(condition.statement)}
        return any(v in members for v in lowered)
    if op == "contains":
        needle = str(condition.statement or "").lower()
        # stripos with an empty needle matches; api-v2 does the same.
        return any(needle in v for v in lowered)
    if op == "not_contains":
        needle = str(condition.statement or "").lower()
        return not any(needle in v for v in lowered)
    if op == "greater_than":
        left, right = _numeric(scalar), _numeric(condition.statement)
        return left is not None and right is not None and left > right
    if op == "less_than":
        left, right = _numeric(scalar), _numeric(condition.statement)
        return left is not None and right is not None and left < right
    if op == "is_empty":
        return scalar.strip() == "" and len(values) <= 1
    if op == "is_not_empty":
        return not (scalar.strip() == "" and len(values) <= 1)
    return False


def evaluate_step_condition(condition: ConditionDef, outcome: Optional[StepOutcome]) -> bool:
    """StepCondition::isMet() plus timeClauseFulfilled(), spec 2.2.

    ``outcome`` is what the step reads as now. It is None for a step this walk holds
    no outcome for, and every operation is then false.
    """
    if outcome is None:
        return False
    op = condition.operation
    if op not in outcome.ops:
        return False
    if op != "completed":
        return True

    # For `completed` only, statement is a TIME CLAUSE, not a value. A null,
    # empty or "any_time" statement is SATISFIABLE (mcp#571, api-v2#9636).
    stmt = condition.statement
    if stmt in STEP_ANY_TIME:
        return True
    return outcome.time_clause == str(stmt)


def evaluate_condition(
    condition: ConditionDef,
    field_values: Dict[str, FieldOutcome],
    step_outcomes: Dict[str, Optional[StepOutcome]],
) -> bool:
    ref = condition_ref(condition)
    if ref is None:
        return False
    kind, ref_id = ref
    if kind == "step":
        return evaluate_step_condition(condition, step_outcomes.get(ref_id))
    value = field_values.get(ref_id)
    if value is None:
        # A condition on a field this walk holds no answer for. False rather than
        # a guess: a fabricated answer would make an existential finding claim a
        # path that was never tested.
        return False
    return evaluate_field_condition(condition, value)


def fold_conditions(
    conditions: Sequence[ConditionDef],
    field_values: Dict[str, FieldOutcome],
    step_outcomes: Dict[str, Optional[StepOutcome]],
    spend: Callable[[int], None],
) -> bool:
    """Whether an automation's conditions hold for these answers and outcomes."""
    ordered = sorted(conditions, key=lambda c: c.position)
    return fold(ordered, lambda c: evaluate_condition(c, field_values, step_outcomes), spend)


def fold(
    ordered: Sequence[Any], is_met: Callable[[Any], bool], spend: Callable[[int], None]
) -> bool:
    """BaseRule::isApplicable(), BaseRule.php:45-62. Spec 2.3.

    Every walk reads the conditions of an automation here and nowhere else, so this is
    where they are paid for (``walk.Budget``), each time that they are read.

    Three properties, all load-bearing and none of them what anyone assumes:

    1. It is a STRICT LEFT FOLD in ``position`` order. ``A or B and C`` evaluates
       as ``(A or B) and C``, not ``A or (B and C)``. An engine that parses the
       conditions into a boolean AST with normal precedence disagrees with
       production on exactly the templates that are hardest to reason about by
       hand. The caller passes them in that order.
    2. The FIRST condition's own ``logic`` is never read. ``shift()`` takes it and
       the loop reads the operator off the nth condition, so setting the first
       condition to ``or`` does nothing.
    3. An unrecognised operator is a NO-OP, so the accumulator carries forward
       unchanged and that condition is evaluated and then discarded (mcp#680).
    """
    spend(len(ordered))
    if not ordered:
        return False
    result = is_met(ordered[0])
    for cond in ordered[1:]:
        met = is_met(cond)
        if cond.logic == "and":
            result = result and met
        elif cond.logic == "or":
            result = result or met
        # else: no-op, accumulator carries forward unchanged.
    return result
