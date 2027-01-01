"""Orchestration: walk every component, accumulate evidence, run the checks.

Spec section 3 and section 6. The two entry points here are the whole public
surface of the engine. Both are pure functions of a template document, unless the
caller brings a clock in ``is_out_of_time``: then a large template can give another
report on a slower machine, and says that it is a sample.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from template_testing.checks import (
    ComponentEvidence,
    ConflictObservation,
    check_always_true_condition,
    check_conflicting_rules,
    check_dangling_reference,
    check_empty_rule,
    check_inert_rule,
    check_inert_start_date,
    check_never_evaluated_automation,
    check_no_completable_path,
    check_orphaned_deadline_anchor,
    check_stale_condition_value,
    check_unassigned_visible_step,
    check_unreachable_step,
    plan_sentence,
    walk_that_settles,
)
from template_testing.conflicts import can_run_last, contradictions
from template_testing.document import (
    AutomationDef,
    StepDef,
    TemplateDoc,
    parse_template,
)
from template_testing.domains import FieldOutcome
from template_testing.findings import (
    SEVERITY_ORDER,
    Finding,
    contains_never_wording,
    meets_min_severity,
    own_wording,
)
from template_testing.order import (
    ORDER,
    AfterLaunch,
    AnyOrder,
    Situation,
    always_runs_first,
    any_order,
    the_order_listed,
    what_decides,
)
from template_testing.walk import (
    DEFAULT_MAX_ASSIGNMENTS,
    Budget,
    Component,
    SimulationResult,
    assignment_from_row,
    build_components,
    capped,
    domain_product,
    join_components,
    looks_to_choose_a_row,
    most_answers,
    one_pass,
    rows_to_walk,
    simulate,
    step_name,
    steps_changed_by,
    waits_for,
)

logger = logging.getLogger(__name__)

# Bumped whenever the engine's OUTPUT changes in a way a conformance fixture
# would notice. The fixtures under fixtures/template-tests/ record it, so a Go
# implementation reading them can refuse a suite it does not understand.
ENGINE_VERSION = "1.3.0"


class UnknownAnswerLabel(ValueError):
    """A scenario named a field that does not exist, or names two fields.

    Deliberately loud. A silently ignored answer produces a confident report
    about a scenario the user did not ask for (spec 6.2).
    """


def _visibility_targets(
    automations: Sequence[AutomationDef], verbs: Sequence[str] = ("show", "hide")
) -> Set[str]:
    """Every step one of these automations shows or hides."""
    return {
        action.target_step_id
        for auto in automations
        for action in auto.actions
        if action.action_type == "visibility"
        and action.action_verb in verbs
        and action.target_step_id
    }


def _steps_there_at_the_end(result: SimulationResult) -> Set[str]:
    """The steps the process holds once the walk is over.

    A completed step counts, because no automation hides a completed step.
    """
    return result.completed | result.visible_at_end


def _deadline_pairs(doc: TemplateDoc) -> List[Tuple[str, str]]:
    """Each step whose deadline counts from another step, with that other step."""
    return [
        (step.id, step.deadline_anchor)
        for step in doc.steps
        if step.deadline_anchor and step.deadline_anchor in doc.step_ids
    ]


def _joined_components(doc: TemplateDoc, components: List[Component]) -> List[Component]:
    """The components that have to be walked together, because one question needs both.

    The checks ask about one step, or about a step and the step its deadline counts
    from. When one component hides a step and another clears its assignees, neither
    walk can tell whether the step is ever there with nobody on it, or whether
    somebody can complete it before it is hidden. Only a walk that runs both can
    (tallyfy/mcp#1960). Two components that each give the step a deadline are walked
    together as well, because the later one decides.

    An edge in ``build_components`` would do the same and would chain. A deadline
    often counts from the step before, so a long template would become one
    component, pass the cap and lose every exhaustive answer it has today.
    """
    by_id = {a.id: a for a in doc.automations}
    acts_on = []
    for component in components:
        automations = [by_id[i] for i in component.automation_ids]
        dated = steps_changed_by(automations, ["deadline"])
        acts_on.append((component, steps_changed_by(automations), dated))
    questions = [{step.id} for step in doc.steps] + [set(p) for p in _deadline_pairs(doc)]
    groups: Dict[Tuple[int, ...], List[Component]] = {}
    for steps in questions:
        several_date_it = sum(bool(dated & steps) for _, _, dated in acts_on) > 1
        group = [
            component
            for component, changed, dated in acts_on
            if changed & steps or (several_date_it and dated & steps)
        ]
        if len(group) > 1:
            groups[tuple(c.index for c in group)] = group
    return [
        join_components(len(components) + n, group) for n, group in enumerate(groups.values())
    ]


# How many situations one walk keeps the future of. More than that would hold a large
# walk in memory (tallyfy/mcp#1700), so past it they are worked out again.
MOST_REMEMBERED = 2_000


@dataclass
class _Future:
    """What can happen from one situation, and what was asked about it since."""

    possible: AnyOrder
    # Each question once, with the names of what it is about.
    answers: Dict[Tuple[str, ...], bool] = field(default_factory=dict)


def _accumulate(
    doc: TemplateDoc, component: Component, max_assignments: int, budget: Budget
) -> ComponentEvidence:
    """Walk one component and fold every assignment's result into one evidence.

    A walk is dropped once it is folded in, so memory does not grow with the number
    of paths (tallyfy/mcp#1700). What a caller needs of each walk is counted here.
    """
    in_this_walk = set(component.automation_ids)
    automations = [a for a in doc.automations if a.id in in_this_walk]
    what_each_waits_for = {a.id: waits_for(doc, a) for a in automations}
    unknown_events = {a.id for a in automations if a.waits_for_an_unknown_event}
    # A walk that starts with something to spend tries every answer of every question, so
    # that a step which one answer shows never looks lost. That may take one walk of a call
    # over the budget, by no more paths than its longest question has answers. When the
    # time is up it ends with the path it is on, because somebody waits.
    at_least = 1 if budget.is_spent else most_answers(component.variables)
    # A path takes two passes or more. Which rows are tried depends on this, and what they
    # cost does not.
    most = max(at_least, budget.paths(2 * one_pass(doc, automations)))
    cap = min(max_assignments, most)
    rows, truncated = rows_to_walk(component, cap)
    evidence = _empty_evidence(doc, component, automations)
    # A field whose own answers are a sample makes the whole walk one.
    evidence.truncated = truncated or any(v.sampled for v in component.variables)
    choosing = looks_to_choose_a_row(component, cap)

    deadline_pairs = [p for p in _deadline_pairs(doc) if evidence.settles.issuperset(p)]
    after_launch = AfterLaunch(doc, automations, budget)
    futures: Dict[Situation, _Future] = {}

    for row in rows:
        evidence.assignments_walked += 1
        budget.spend(choosing)
        assignment = assignment_from_row(component.variables, row)
        result = simulate(doc, automations, assignment, budget)

        start = after_launch.situation(assignment, result)
        future = futures.get(start)
        if future is None:
            future = _Future(any_order(doc, start, budget))
            if budget.is_spent:
                future = _Future(the_order_listed(doc, result))
            if len(futures) < MOST_REMEMBERED:
                futures[start] = future
        possible = future.possible

        present = _steps_there_at_the_end(result)
        evidence.present_on.update(present)
        evidence.can_be_seen |= possible.can_be_seen
        evidence.can_be_there_on.update(possible.can_be_there)
        evidence.can_be_gone_on.update(possible.can_be_gone)
        evidence.applicable |= result.applicable
        evidence.effective |= result.effective
        evidence.found_completed |= {a.automation_id for a in result.applications if a.ignored}
        evidence.can_fire |= possible.can_fire | result.applicable
        evidence.can_change |= possible.can_change

        def walk_again(leave_last: Sequence[str] = ()) -> SimulationResult:
            return simulate(
                doc, automations, assignment, budget, backwards=True, leave_last=leave_last
            )

        def is_shown(
            question: Tuple[str, ...], look: Callable[[], Optional[bool]]
        ) -> Optional[bool]:
            """What ``look`` says, asked once for all the paths that start alike."""
            if question not in future.answers:
                future.answers[question] = look()
            return future.answers[question]

        for step_id in result.unassigned_visible & evidence.settles:
            evidence.unassigned_witness.setdefault(step_id, assignment)

        stalled = (result.stalled & evidence.settles) - evidence.stalled_witness.keys()
        if stalled:
            # "The stall is caused only by the walk's canonical position ordering"
            # is an explicit does-not-fire rule (spec check 5), so re-check with
            # the opposite ordering before recording anything.
            for step_id in stalled & walk_again().stalled:
                evidence.stalled_witness[step_id] = assignment

        for pair in deadline_pairs:
            dependent, anchor = pair
            if dependent in present and anchor not in result.completed:
                evidence.anchor_unresolved.setdefault(pair, assignment)
            if dependent in possible.can_be_there and anchor in possible.can_be_completed:
                evidence.anchor_can_resolve.add(pair)

        for left, right in contradictions(what_each_waits_for, result):
            target = left.target_step_id
            pair = (frozenset({left.automation_id, right.automation_id}), target)
            known = evidence.conflicts.get(pair)
            if target not in evidence.settles or (known and known.either_can_win):
                continue
            both = (left.automation_id, right.automation_id)
            if unknown_events.intersection(both):
                continue
            # The kick-off automations run first, in position order, so one of them never
            # runs after ``right``.
            at_launch = left.automation_id in result.ran_at_launch
            # Nothing is overridden when one of the two did nothing and they always run in
            # this order, as when the first hides a step that every process starts without.
            if not (left.changed and right.changed) and (
                at_launch
                or is_shown(
                    ("runs first", *both),
                    lambda: always_runs_first(doc, start, *both, budget),
                )
            ):
                continue
            either_can_win = not at_launch and is_shown(
                ("runs last", *both, target),
                lambda: can_run_last(what_each_waits_for, left, right, walk_again, budget),
            )
            search_was_cut = either_can_win is None
            if known and not either_can_win:
                known.search_was_cut |= search_was_cut
                continue
            both_at_launch = right.automation_id in result.ran_at_launch
            evidence.conflicts[pair] = ConflictObservation(
                rule_a=left.automation_id,
                rule_b=right.automation_id,
                target_step_id=target,
                verb_a=left.action_verb,
                verb_b=right.action_verb,
                either_can_win=bool(either_can_win),
                # With nothing left to spend, nobody ruled it out.
                may_turn_round=not both_at_launch
                and (budget.is_spent or _may_end_as(left.action_verb, target, possible)),
                winner=right.automation_id,
                witness=assignment,
                search_was_cut=search_was_cut,
            )

        # Asked before the next row is read, because the first row after those that try every
        # answer makes the whole table of the pairs (``_sampled_rows``).
        enough = evidence.assignments_walked >= at_least
        if budget.is_out_of_time() or (enough and budget.is_spent):
            break

    # Once nothing is left, whatever was being worked out is dropped. So this walk proves
    # nothing about every path, also when it did go through them all.
    evidence.truncated |= budget.is_spent
    return evidence


def _may_end_as(verb: str, step_id: str, possible: AnyOrder) -> bool:
    """Whether some order can leave a step the way this action leaves it.

    ``any_order`` works that out for a show and a hide. For the others nothing does, so
    the answer is that it may.
    """
    if verb == "show":
        return step_id in possible.can_be_there
    if verb == "hide":
        return step_id in possible.can_be_gone
    return True


def _empty_evidence(
    doc: TemplateDoc, component: Component, automations: Sequence[AutomationDef]
) -> ComponentEvidence:
    """What this walk can answer for, before it starts."""
    live = [a for a in doc.automations if not a.archived_at]
    # This walk does not run the automations that change the other steps, so it leaves
    # every question about those to a walk that does (_joined_components).
    changed_elsewhere = steps_changed_by([a for a in live if a.id not in component.automation_ids])
    # Every automation that shows or hides a step is in one component. The others change
    # who is on the step or reopen it, and that matters to whether the step is there only
    # when something can hide it.
    can_be_hidden = _visibility_targets(live, ["hide"])
    targets = _visibility_targets(automations)
    return ComponentEvidence(
        component=component,
        visibility_targets=targets,
        settles=doc.step_ids - changed_elsewhere,
        settles_place=targets - (changed_elsewhere & can_be_hidden),
    )


def _components_or_baseline(doc: TemplateDoc) -> List[Component]:
    """Always give the walk at least one component to run.

    ⚠️ A template with no live automations produces ZERO components, and a walk
    that never runs collects no evidence, so checks 4 and 5 could not fire on the
    simplest template in the estate: a plain step list with nobody assigned. That
    is the shape most likely to have the defect, and it failed toward "nothing
    found". One empty component walks the steps with no rules, which is exactly
    what such a template does at runtime.
    """
    components = build_components(doc)
    if components:
        return components
    return [Component(index=0, automation_ids=(), variables=())]


def _walk(
    doc: TemplateDoc,
    max_assignments: int,
    pinned: Optional[Dict[str, FieldOutcome]] = None,
    is_out_of_time: Optional[Callable[[], bool]] = None,
) -> List[ComponentEvidence]:
    """The evidence of each component, and of the ones that have to be walked together.

    One budget pays for all of it, and it is spent once ``is_out_of_time`` says so. Every
    walk still goes through one path, so each question gets an answer from the walk
    that can give it. The smallest walks go first, so that a template too large for the
    budget loses as few complete answers as it can.
    """
    components = _components_or_baseline(doc)
    walks = [
        _with_pins(component, pinned or {})
        for component in components + _joined_components(doc, components)
    ]
    budget = Budget()
    if is_out_of_time:
        budget.is_out_of_time = is_out_of_time
    evidence = [
        _accumulate(doc, component, max_assignments, budget)
        for component in sorted(walks, key=lambda c: domain_product(c.variables))
    ]
    return sorted(evidence, key=lambda e: e.component.index)


def _with_pins(component: Component, pinned: Dict[str, FieldOutcome]) -> Component:
    """The component with each field the caller answered held to that one answer.

    One answer is all there is to walk, so such a field is not a sample of anything.
    """
    return replace(
        component,
        variables=tuple(
            replace(v, domain=(pinned[v.ref_id],), sampled=False)
            if v.kind == "field" and v.ref_id in pinned
            else v
            for v in component.variables
        ),
        parts=tuple(_with_pins(part, pinned) for part in component.parts),
    )


def _enforce_honesty(doc: TemplateDoc, findings: List[Finding]) -> List[Finding]:
    """A sampled finding may never make a universal claim.

    Enforced mechanically rather than left to whoever writes the next detail
    string. The check wording is what a customer reads, and "can never appear"
    from a walk that tested a fraction of the paths is the one failure that would
    cost this tool its credibility (spec 3.6).

    Only the tester's own words are checked, because a step may be titled "Follow up on
    every answer". A finding that claims too much is a defect in this package and not in
    the template, so the caller still gets the report: the finding is never high, it says
    that it is not proved, and the log names the check.
    """
    labels = [s.title for s in doc.steps] + [f.label for f in doc.fields.values()]
    labels += [a.alias for a in doc.automations]
    for finding in findings:
        if finding.confidence == "exhaustive":
            continue
        if contains_never_wording(own_wording(f"{finding.title} {finding.detail}", labels)):
            logger.error("template tester: a sampled %s finding claims too much", finding.check)
            finding.severity = "medium" if finding.severity == "high" else finding.severity
            finding.detail += " Only some of the paths were tested, so this is not proved."
    return findings


def _with_plan(body: str, plan_state: Optional[str]) -> str:
    """Append the plan sentence, and leave no trailing space when there is none.

    On a Pro or trial organization ``plan_sentence`` returns "", and the callers
    above hand this a body that already ends in the separating space they used to
    need. Stripping here keeps the Pro summary from ending in whitespace, which is
    the sort of thing that shows up in a customer-facing string and in a snapshot
    test and in nothing else.
    """
    sentence = plan_sentence(plan_state)
    return (body + sentence) if sentence else body.rstrip()


def _counts(findings: List[Finding]) -> Dict[str, int]:
    return {s: sum(1 for f in findings if f.severity == s) for s in SEVERITY_ORDER}


def _tally(findings: List[Finding]) -> str:
    """Such as "2 high, 1 medium"."""
    counts = _counts(findings)
    return ", ".join(f"{counts[s]} {s}" for s in reversed(SEVERITY_ORDER) if counts[s])


def _summary(
    doc: TemplateDoc,
    findings: List[Finding],
    coverage: Dict[str, Any],
    always_mention: Optional[List[Finding]] = None,
    plan_state: Optional[str] = None,
    left_out: Optional[List[Finding]] = None,
) -> str:
    """One paragraph a non-engineer reads first.

    ``left_out`` holds every other finding below the caller's ``min_severity``. The report
    counts those too, so the summary says how many there are and never that nothing was
    found.

    ``always_mention`` carries findings that exist but sit BELOW the caller's
    ``min_severity``, and today that is exactly one check: ``inert_start_date``.

    Why it is here rather than solved with severity, since both alternatives were
    considered and rejected. Check 9 is deliberately ``info`` when the start date
    is Tallyfy's untouched two-hour default, because it fires on nearly every step
    of nearly every template and the reporting rule is part of the check. Raising
    that to ``medium`` would undo the noise control the spec spells out. Exempting
    one check from a filter the caller supplied would make ``min_severity`` mean
    something different for one check, which is worse than a sentence.

    A sentence in the summary costs nothing, is always present, and is the
    honest answer to the question the customer actually asked: the two-hour timer
    they can see is doing nothing.

    ``plan_state`` is what the CALLER knows about the organization's plan, and it
    is the whole of what this function knows: the engine still reads nothing but
    the template document. ``None`` is the correct default and means "not known",
    which produces the same caveat this function emitted unconditionally before
    tallyfy/mcp#1321. See ``checks.plan_sentence``.
    """
    high = [f for f in findings if f.severity == "high"]
    title = doc.title or "This template"
    extra = " ".join(f.title + "." for f in (always_mention or []))
    less = (
        f"Not listed here, because they are below the severity asked for: {_tally(left_out)}. "
        if left_out
        else ""
    )

    if not findings and (extra or less):
        if less:
            base = f"The test found nothing in {title} at the severity asked for. {less}"
        elif coverage["exhaustive"]:
            base = f"{title} has nothing serious wrong with it. "
        else:
            base = f"{title} was tested in part, and nothing serious was found there. "
        if extra:
            base += f"One thing worth knowing: {extra} "
        if not coverage["exhaustive"]:
            base += (
                f"Part of it could not be walked exhaustively, so "
                f"{coverage['assignments_walked']} paths were tested rather than all "
                f"of them. "
            )
        return _with_plan(base, plan_state)

    if not findings:
        if coverage["exhaustive"]:
            body = (
                f"{title} was walked all the way through, every set of answers with the "
                f"steps completed in the order listed, and nothing was found. Every step "
                f"can be reached, every automation can fire, and nobody gets stuck."
            )
        else:
            body = (
                f"{title} could not be walked exhaustively. Nothing was found in the "
                f"{coverage['assignments_walked']} paths that were tested. That is not "
                f"the same as saying there is nothing to find."
            )
        return _with_plan(body + " ", plan_state)

    lead = f"{title} has {len(findings)} thing(s) worth looking at"
    if high:
        lead += f", {len(high)} of them serious"
    lead += ". "
    if high:
        lead += " ".join(f.title + "." for f in high[:3]) + " "
    lead += f"Counts by severity: {_tally(findings)}. {less}"
    if extra:
        lead += extra + " "
    if not coverage["exhaustive"]:
        lead += (
            f"Part of this template could not be walked exhaustively, so "
            f"{coverage['assignments_walked']} paths were tested rather than all of "
            f"them. Anything not listed here was not proved absent, only not found. "
        )
    return _with_plan(lead, plan_state)


def test_template_document(
    raw: Dict[str, Any],
    max_assignments: int = DEFAULT_MAX_ASSIGNMENTS,
    min_severity: str = "medium",
    plan_state: Optional[str] = None,
    is_out_of_time: Optional[Callable[[], bool]] = None,
) -> Dict[str, Any]:
    """Walk every path through one template document and report problems.

    A path is one set of answers, with the steps completed in the order listed.

    Pure, unless the caller brings a clock in ``is_out_of_time``. Takes the payload of
    ``GET /organizations/{org}/checklists/{id}?with=steps,automated_actions,prerun``
    and returns the shape spec 6.1 defines.
    """
    max_assignments = capped(max_assignments)
    doc = parse_template(raw)
    evidence = _walk(doc, max_assignments, is_out_of_time=is_out_of_time)

    findings: List[Finding] = []
    findings += check_unreachable_step(doc, evidence)
    findings += check_inert_rule(doc, evidence)
    findings += check_conflicting_rules(doc, evidence)
    findings += check_unassigned_visible_step(doc, evidence)
    findings += check_no_completable_path(doc, evidence)
    findings += check_dangling_reference(doc, _unwrapped(raw))
    findings += check_orphaned_deadline_anchor(doc, evidence)
    findings += check_stale_condition_value(doc)
    findings += check_always_true_condition(doc)
    findings += check_inert_start_date(doc)
    findings += check_empty_rule(doc)
    findings += check_never_evaluated_automation(doc)
    _enforce_honesty(doc, findings)

    coverage = _coverage(evidence, max_assignments)

    visible = [f for f in findings if meets_min_severity(f.severity, min_severity)]
    visible.sort(key=lambda f: (-SEVERITY_ORDER.index(f.severity), f.check))
    # Findings the caller's min_severity hides that the summary must still name.
    # `inert_start_date` is the one check the spec deliberately demotes for noise
    # reasons, which makes it the one most likely to vanish from view entirely,
    # and it is the incident this whole feature came from.
    left_out = [f for f in findings if f not in visible]
    hidden_but_worth_saying = [f for f in left_out if f.check == "inert_start_date"]
    others_left_out = [f for f in left_out if f.check != "inert_start_date"]

    return {
        "engine_version": ENGINE_VERSION,
        "template_id": doc.id,
        "template_title": doc.title,
        "summary": _summary(
            doc, visible, coverage, hidden_but_worth_saying, plan_state, others_left_out
        ),
        "coverage": coverage,
        "findings": [f.to_dict() for f in visible],
        "counts": _counts(findings),
    }


def _coverage(evidence: List[ComponentEvidence], max_assignments: int) -> Dict[str, Any]:
    """What was walked, joined components included."""
    return {
        "components": len(evidence),
        "assignments_walked": sum(e.assignments_walked for e in evidence),
        "exhaustive": all(not e.truncated for e in evidence),
        "truncated_components": [e.component.index for e in evidence if e.truncated],
        "max_assignments": max_assignments,
    }


def _unwrapped(raw: Dict[str, Any]) -> Dict[str, Any]:
    if (
        isinstance(raw, dict)
        and isinstance(raw.get("data"), dict)
        and "steps" not in raw
        and "automated_actions" not in raw
    ):
        return raw["data"]
    return raw


def _resolve_answers(
    doc: TemplateDoc, answers: Dict[str, Any]
) -> Dict[str, FieldOutcome]:
    """Map ``{field label or id: value}`` onto field ids.

    Resolving by LABEL is deliberate: nobody types a 32-character hex id into a
    question. An unknown or ambiguous label FAILS with the list of available
    labels rather than being guessed at or quietly dropped.
    """
    by_label: Dict[str, List[str]] = {}
    for fdef in doc.fields.values():
        by_label.setdefault(fdef.label.strip().lower(), []).append(fdef.id)

    resolved: Dict[str, FieldOutcome] = {}
    for key, value in (answers or {}).items():
        key_text = str(key).strip()
        if key_text in doc.fields:
            field_id = key_text
        else:
            matches = by_label.get(key_text.lower(), [])
            if len(matches) > 1:
                raise UnknownAnswerLabel(
                    f"'{key}' matches {len(matches)} fields in this template. Use the "
                    f"field id instead. Available: "
                    f"{', '.join(sorted(f.label for f in doc.fields.values()))}"
                )
            if not matches:
                raise UnknownAnswerLabel(
                    f"'{key}' is not a field on this template. Available: "
                    f"{', '.join(sorted(f.label for f in doc.fields.values())) or '(none)'}"
                )
            field_id = matches[0]
        if isinstance(value, (list, tuple, set)):
            resolved[field_id] = FieldOutcome(selected=tuple(str(v) for v in value))
        else:
            resolved[field_id] = FieldOutcome(selected=(str(value),))
    return resolved


def _where_it_ends_up(
    doc: TemplateDoc, step: StepDef, evidence: List[ComponentEvidence]
) -> Dict[str, Any]:
    """Whether a step is there at the end, and how sure the walk is of it.

    ``certain`` needs every path to agree, in every completion order. ``depends_on``
    names what decides it. ``sampled`` says that the tested paths agree, and that
    not every path could be tested.
    """
    if step.id in doc.shown_only_by_an_archived_automation():
        # Hidden, unless api-v2 still runs an automation that somebody archived.
        return {
            "visible": False,
            "always_visible": False,
            "certainty": "depends_on",
            "depends_on": [
                f"the archived automation '{auto.alias or auto.id}'"
                for auto in doc.automations
                if auto.archived_at and step.id in _visibility_targets([auto], ["show"])
            ],
        }
    walk = walk_that_settles(evidence, step.id)
    if walk is None:
        # No live automation shows or hides it, so it stays as it was at launch.
        there = step.id not in doc.hidden_at_launch()
        return {
            "visible": there,
            "always_visible": there,
            "certainty": "certain",
            "depends_on": [],
        }

    walked = walk.assignments_walked
    there, gone = walk.can_be_there_on[step.id], walk.can_be_gone_on[step.id]
    certainty = "sampled" if walk.truncated else "certain"
    depends_on: List[str] = []
    if there and gone:
        certainty = "depends_on"
        if not there == gone == walked:
            depends_on += _labels_that_decide(doc, step, walk)
        if there + gone > walked:
            # On some path both can happen, so the answers alone do not settle it.
            depends_on.append(ORDER)
    return {
        "visible": there > 0,
        "always_visible": certainty == "certain" and there > 0,
        "certainty": certainty,
        "depends_on": depends_on,
    }


def _labels_that_decide(
    doc: TemplateDoc, step: StepDef, walk: ComponentEvidence
) -> List[str]:
    """The fields and step outcomes, still open, that decide whether a step is there."""
    automations = [a for a in doc.automations if a.id in walk.component.automation_ids]
    decides = what_decides(doc, automations, step.id)
    return sorted(
        variable.label if variable.kind == "field" else step_name(doc.step(variable.ref_id))
        for variable in walk.component.variables
        if variable.key in decides and len(variable.domain) > 1
    )


def run_scenario(
    raw: Dict[str, Any],
    answers: Dict[str, Any],
    max_assignments: int = DEFAULT_MAX_ASSIGNMENTS,
    is_out_of_time: Optional[Callable[[], bool]] = None,
) -> Dict[str, Any]:
    """"Show me what happens if the nominee declines" (spec 6.2).

    ``answers`` may be PARTIAL, and the partial case is the interesting one. Free
    variables are still enumerated and every conclusion carries a certainty, which
    ``_where_it_ends_up`` explains. ``assigned`` reads the template alone, and
    ``rules_that_fire`` covers the order that the template lists. ``is_out_of_time`` is
    the caller's clock, as in ``test_template_document``.
    """
    max_assignments = capped(max_assignments)
    doc = parse_template(raw)
    pinned = _resolve_answers(doc, answers)
    evidence = _walk(doc, max_assignments, pinned, is_out_of_time)

    conclusions: List[Dict[str, Any]] = []
    for step in doc.steps:
        conclusions.append(
            {
                "step_id": step.id,
                "position": step.position,
                "title": step.title,
                **_where_it_ends_up(doc, step, evidence),
                "assigned": step.has_static_assignee(),
                "deadline_anchor": step.deadline_anchor
                or ("start_run" if isinstance(step.deadline, dict) else None),
            }
        )

    rules_fired = {rule_id for e in evidence for rule_id in e.applicable}
    free_labels = {
        doc.field(v.ref_id).label
        for e in evidence
        for v in e.component.variables
        if v.kind == "field" and v.ref_id not in pinned
    }

    findings: List[Finding] = []
    # A pinned walk is exhaustive over a SUBSET of answers, so no check may claim
    # "on any answer anybody could give" from it (tallyfy/mcp#1274). The findings
    # still appear; they are worded for what this run actually looked at.
    # `pinned` here is the resolved answers dict from _resolve_answers above, so an
    # empty one means the caller narrowed nothing and the universal wording is earned.
    any_pins = bool(pinned)
    findings += check_unreachable_step(doc, evidence, pinned=any_pins)
    findings += check_conflicting_rules(doc, evidence)
    findings += check_unassigned_visible_step(doc, evidence)
    findings += check_no_completable_path(doc, evidence)
    findings += check_orphaned_deadline_anchor(doc, evidence, pinned=any_pins)
    _enforce_honesty(doc, findings)

    return {
        "engine_version": ENGINE_VERSION,
        "template_id": doc.id,
        "template_title": doc.title,
        "answers_applied": {
            doc.field(fid).label: list(outcome.selected)
            for fid, outcome in pinned.items()
            if doc.field(fid)
        },
        "free_fields": sorted(free_labels),
        "coverage": _coverage(evidence, max_assignments),
        "steps": conclusions,
        "rules_that_fire": sorted(rules_fired),
        "findings": [f.to_dict() for f in findings],
    }
