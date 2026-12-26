"""The nine checks, plus the three the code demands.

Spec sections 4 and 5. **The false-positive rules are the specification, not
commentary**, so each one is written down beside the check it constrains and each
has a concrete source.

Every function here is pure: it reads accumulated evidence and returns findings.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, List, Optional, Set, Tuple

from template_testing.document import (
    CONDITIONABLE_CAPTURE,
    CONDITIONABLE_PRERUN,
    CONDITIONABLE_STEP,
    DEFAULT_START_DATE,
    OPTION_FIELD_TYPES,
    AutomationDef,
    TemplateDoc,
)
from template_testing.domains import _statement_members
from template_testing.findings import (
    CONFIDENCE_EXHAUSTIVE,
    CONFIDENCE_SAMPLED,
    Finding,
)
from template_testing.order import ORDER
from template_testing.references import orphaned_reference_ids
from template_testing.walk import Assignment, Component

# For a step that the walk found hidden, when the engine cannot rule out that another
# order leaves it there.
IN_THE_ORDER_LISTED = "if everything runs in the order listed"
ANOTHER_ORDER = (
    "Another order may leave it there. An automation cannot hide a step that is "
    "already completed, and two automations that run on the same completion have no "
    "fixed order."
)


@dataclass
class ConflictObservation:
    rule_a: str
    rule_b: str
    target_step_id: str
    verb_a: str
    verb_b: str
    # Two walks of the same answers were made, and each automation ran last in one.
    either_can_win: bool
    # Nobody showed that, and nobody ruled it out.
    may_turn_round: bool
    winner: str
    witness: Assignment
    # The second walk was looked for, and not everywhere (conflicts.MOST_GROUPS_TRIED).
    search_was_cut: bool = False


@dataclass
class ComponentEvidence:
    """Everything one component's walk established, unioned over its assignments."""

    component: Component
    truncated: bool = False
    assignments_walked: int = 0
    # Steps that were visible at some moment after launch, on some path in some order.
    can_be_seen: Set[str] = field(default_factory=set)
    # step -> on how many paths it is there at the end, in the order the template
    # lists, and on how many it can be there or gone in some order
    present_on: Counter[str] = field(default_factory=Counter)
    can_be_there_on: Counter[str] = field(default_factory=Counter)
    can_be_gone_on: Counter[str] = field(default_factory=Counter)
    # automations that fired, and changed something, in the order the template lists
    applicable: Set[str] = field(default_factory=set)
    effective: Set[str] = field(default_factory=set)
    # the same two in any order
    can_fire: Set[str] = field(default_factory=set)
    can_change: Set[str] = field(default_factory=set)
    # automations with an action on a step that was already completed, in the order listed
    found_completed: Set[str] = field(default_factory=set)
    unassigned_witness: Dict[str, Assignment] = field(default_factory=dict)
    stalled_witness: Dict[str, Assignment] = field(default_factory=dict)
    # (the two automations, the step they both act on) -> what was seen of them
    conflicts: Dict[Tuple[FrozenSet[str], str], ConflictObservation] = field(default_factory=dict)
    # (dependent_step, anchor_step) -> witness on which the anchor did not resolve
    anchor_unresolved: Dict[Tuple[str, str], Assignment] = field(default_factory=dict)
    # the pairs whose anchor can be completed, on some path in some order
    anchor_can_resolve: Set[Tuple[str, str]] = field(default_factory=set)
    # Steps this component's automations show or hide.
    visibility_targets: Set[str] = field(default_factory=set)
    # Steps that no automation outside this walk changes, so it can answer for them.
    settles: Set[str] = field(default_factory=set)
    # Steps that it shows or hides, and can say of whether they are there at the end.
    settles_place: Set[str] = field(default_factory=set)

    def can_say_where(self, step_id: str) -> bool:
        """Whether this walk alone can tell if a step is there at the end.

        A step that nobody ever sees, in any order, needs no other walk. What the others
        change is who is on it, or whether it is reopened, and neither makes it appear.
        """
        never_seen = step_id in self.visibility_targets and step_id not in self.can_be_seen
        return never_seen or step_id in self.settles_place


def walk_that_settles(
    evidence: List[ComponentEvidence], step_id: str
) -> Optional[ComponentEvidence]:
    """The walk that says whether this step is there at the end.

    A complete one, if any. Of two samples, the one that found the step there, because
    a path that leaves it there is enough. None when no live automation shows or hides it.
    """

    def rank(walk: ComponentEvidence) -> Tuple[bool, bool, int]:
        nowhere = not walk.present_on[step_id]
        return walk.truncated, nowhere, len(walk.component.automation_ids)

    return min((e for e in evidence if e.can_say_where(step_id)), key=rank, default=None)


def _confidence(truncated: bool) -> str:
    return CONFIDENCE_SAMPLED if truncated else CONFIDENCE_EXHAUSTIVE


def _lead(text: str) -> str:
    """Upper-case the first character and leave the rest alone.

    Python's own capitalize LOWER-cases everything after the first character, so
    a step titled "Order equipment" comes back as "order equipment" inside a
    sentence. The label is the customer's own wording and must survive.
    """
    return text[:1].upper() + text[1:] if text else text


def _step_label(doc: TemplateDoc, step_id: str) -> str:
    step = doc.step(step_id)
    return f"step {step.position} ({step.title})" if step else f"step {step_id}"


def _rule_label(rule: AutomationDef) -> str:
    """The alias in quotes, or the bare id when the automation has no alias.

    Every caller writes the noun itself ("Automation {label} ..."), so the
    label must not carry one, or an automation saved without an alias reads
    "Automation automation 3f2a..." (before tallyfy/mcp#1624 it read
    "Rule rule 3f2a..."). Customer-facing text says automation, never rule.
    """
    return f"'{rule.alias}'" if rule.alias else rule.id


# ---------------------------------------------------------------------------
# Check 1: unreachable_step
# ---------------------------------------------------------------------------


def check_unreachable_step(
    doc: TemplateDoc,
    evidence: List[ComponentEvidence],
    pinned: bool = False,
) -> List[Finding]:
    """A step no path can reach (spec check 1). This is the customer's incident.

    A step qualifies when no path leaves it there, with the steps completed in the
    order the template lists. Two kinds do (tallyfy/mcp#1960). One is never there in
    any order, and it "can never appear". People do see the other for a while, and
    in another order it may stay, so its wording says which order was walked.

    ``pinned`` says the caller narrowed the answer domains before walking, which
    ``run_scenario`` does. **The walk is then exhaustive over a SUBSET, and saying
    "on any answer anybody could give" about a subset is false.** Measured on
    tallyfy/mcp#1274: pinning a two-option dropdown to the value that does not fire
    the show rule reported "can never appear" at high severity with exhaustive
    confidence, for a step the other answer shows. The unpinned run correctly
    reported nothing.

    ``_enforce_honesty`` cannot catch it, because the confidence genuinely IS
    exhaustive for the pinned walk. The claim is wrong about SCOPE, not about
    certainty, so the wording is what has to change.

    Does NOT fire when no visibility action targets the step at all. Such a step
    starts VISIBLE and stays that way, and firing here would be the single most
    damaging false positive available, because it would flag most steps in most
    templates.
    """
    findings: List[Finding] = []
    hidden_at_launch = doc.hidden_at_launch()
    # A show action can point at a step that has been deleted. Check 6 reports that
    # dangling reference; telling the reader a step that does not exist "can never
    # appear" is a second, phantom finding about nothing, so only real steps count.
    targeted = hidden_at_launch.union(*(e.visibility_targets for e in evidence))
    needs_an_archived_one = doc.shown_only_by_an_archived_automation()
    for step in doc.steps:
        if step.id not in targeted:
            continue
        walk = walk_that_settles(evidence, step.id)
        if walk is not None and walk.present_on[step.id]:
            continue
        # Every walk that shows or hides the step runs all the automations that do, so
        # one path on which people see it is enough.
        seen = any(
            step.id in e.can_be_seen for e in evidence if step.id in e.visibility_targets
        )
        rule_ids = [
            auto.id
            for auto in doc.automations
            if not auto.archived_at
            and any(
                a.action_type == "visibility" and a.target_step_id == step.id
                for a in auto.actions
            )
        ]
        label = _step_label(doc, step.id)
        if step.id in hidden_at_launch and seen:
            how = "starts out hidden, and in the order listed no automation leaves it showing"
        elif step.id in hidden_at_launch:
            how = (
                "is hidden when a process starts, because an automation targets it "
                "with a show action"
            )
        elif seen:
            how = "starts out visible, and an automation hides it"
        else:
            how = "is hidden as soon as a process starts, because an automation hides it"

        # No walk is needed to see that every automation that shows the step is archived.
        # Whether api-v2 still runs those is not known, so nobody can say "never" here.
        archived = step.id in needs_an_archived_one
        proved = archived or (walk is not None and not walk.truncated)
        if archived:
            title = f"Only an archived automation shows {label}"
            scope = "No automation that is switched on shows it."
        elif not proved:
            walked = walk.assignments_walked if walk is not None else 0
            title = (
                f"{_lead(label)} ended up hidden in the paths tested"
                if seen
                else f"Nobody reached {label} in the paths tested"
            )
            scope = (
                f"It was not visible at the end of any of the {walked} paths "
                f"tested. This template could not be walked exhaustively, so this is what "
                f"the sample found rather than a statement about every path."
            )
        else:
            title, scope = _where_nobody_finds_it(
                _lead(label), seen, bool(walk.can_be_there_on[step.id]), pinned
            )
        findings.append(
            Finding(
                check="unreachable_step",
                # High is the severity of the incident this check was built for: every
                # path was walked, and nobody sees the step on any of them. A sample
                # does not prove that, a pinned run only looks at the answers it was
                # given, and a step people see for a while is not that incident.
                severity="medium" if archived or not proved or seen or pinned else "high",
                confidence=_confidence(not proved),
                title=title,
                detail=f"{_lead(label)} {how}. {scope}",
                step_ids=[step.id],
                rule_ids=rule_ids,
                witness=None,
                recommended_action="review",
            )
        )
    return findings


def _where_nobody_finds_it(
    label: str, seen: bool, another_order_may: bool, pinned: bool
) -> Tuple[str, str]:
    """The title and the claim for a step that every path walked leaves hidden."""
    if not seen and pinned:
        title = f"{label} does not appear on these answers"
        scope = "Nothing leaves it showing on the answers you pinned."
    elif not seen:
        title = f"{label} can never appear"
        scope = (
            "Nothing in this template leaves it showing, on any answer anybody could "
            "give. On current settings nobody will ever see this step."
        )
    else:
        title = f"{label} is hidden on {'these answers' if pinned else 'every answer'}"
        scope = "" if pinned else "That happens on any answer anybody could give. "
        if another_order_may:
            title += f" {IN_THE_ORDER_LISTED}"
            scope += ANOTHER_ORDER
        else:
            scope += "It is hidden in whatever order the steps are completed."
    if pinned:
        scope += (
            " Other answers may well leave it showing: this run only looked at the "
            "ones you gave. Run the plain template test to find out whether any "
            "answer can reach it."
        )
    return title, scope


# ---------------------------------------------------------------------------
# Check 2: inert_rule
# ---------------------------------------------------------------------------


def check_inert_rule(
    doc: TemplateDoc, evidence: List[ComponentEvidence]
) -> List[Finding]:
    """A rule that can never change anything (spec check 2).

    Two sub-kinds, reported separately because the remedies differ. A rule with
    zero conditions or zero actions is NOT reported here: AutomatedRule::forBlueprint
    short-circuits it before evaluation, so it is structural, and calling it
    ``never_applicable`` would imply the walk proved something it never ran.
    """
    findings: List[Finding] = []
    for rule in doc.automations:
        if rule.archived_at or rule.is_empty_rule or rule.waits_for_an_unknown_event:
            continue
        walks = [e for e in evidence if rule.id in e.component.automation_ids]
        if not walks:
            continue
        # The first is its own component, which runs all that decides whether it
        # fires. What it changes can need a walk that a second component is in.
        ev = walks[0]
        label = _rule_label(rule)
        if rule.id not in ev.can_fire:
            if ev.truncated:
                title = f"Automation {label} did not fire in the paths tested"
                detail = (
                    f"Automation {label} did not become applicable in any of the "
                    f"{ev.assignments_walked} paths tested. This part of the template "
                    f"could not be walked exhaustively, so this is what the sample "
                    f"found rather than a statement about every path."
                )
            else:
                title = f"Automation {label} can never fire"
                detail = (
                    f"The conditions of automation {label} are never all satisfied together, on "
                    f"any answer anybody could give. It has no effect on this template."
                )
            findings.append(
                Finding(
                    check="inert_rule",
                    severity="medium",
                    confidence=_confidence(ev.truncated),
                    title=title,
                    detail=detail,
                    step_ids=sorted({a.target_step_id for a in rule.actions if a.target_step_id}),
                    rule_ids=[rule.id],
                    witness=None,
                    recommended_action="review",
                )
            )
            continue

        if rule.id not in ev.applicable:
            # It fires, and only in another order.
            continue
        if any(rule.id in e.effective | e.can_change for e in walks):
            continue
        truncated = any(e.truncated for e in walks)
        too_late = any(rule.id in e.found_completed for e in walks)
        # An emit_webhook, or an escalation comment that emails people
        # (tallyfy/mcp#1740), has a side effect this engine cannot see, so a
        # rule carrying one is never `no_effect`.
        if any(a.acts_outside_the_steps for a in rule.actions):
            continue
        if truncated:
            title = f"Automation {label} changed nothing in the paths tested"
            detail = (
                f"Automation {label} fired, and on every path tested "
                f"{_why_nothing_changes(too_late)} This part of the template "
                f"could not be walked exhaustively."
            )
        else:
            title = f"Automation {label} fires but changes nothing"
            detail = (
                f"Automation {label} does become applicable, and every time it does, "
                f"{_why_nothing_changes(too_late)}"
            )
        findings.append(
            Finding(
                check="inert_rule",
                severity="low",
                confidence=_confidence(truncated),
                title=title,
                detail=detail,
                step_ids=sorted({a.target_step_id for a in rule.actions if a.target_step_id}),
                rule_ids=[rule.id],
                witness=None,
                recommended_action="review",
            )
        )
    return findings


def _why_nothing_changes(too_late: bool) -> str:
    """Why an automation that fires has no effect. ``too_late`` when a step was completed."""
    if too_late:
        return (
            "it acts on a step that is already completed, or that is already the way the "
            "automation wants it. An automation does nothing to a completed step, and that "
            "includes the step whose completion sets it off."
        )
    return (
        "each of its actions is already true, so applying it changes nothing. Showing "
        "a step that is already visible, or hiding one that is already hidden, "
        "does nothing at all."
    )


# ---------------------------------------------------------------------------
# Check 3: conflicting_rules
# ---------------------------------------------------------------------------


def check_conflicting_rules(
    doc: TemplateDoc, evidence: List[ComponentEvidence]
) -> List[Finding]:
    """Two rules fighting over the same step (spec check 3).

    ``conflicting_rules`` is high, and only for a pair the walk made both ways: on the
    same answers, each of the two ran last in one order. ``ordered_override`` is the
    rest. It says which of them ran last in the order listed, and it says that another
    order may turn that round unless the engine ruled it out. Silently picking a winner
    and calling it a conflict is wrong; silently picking a winner and saying nothing is
    worse (tallyfy/mcp#1960).
    """
    findings: List[Finding] = []
    reported: Set[Tuple[FrozenSet[str], str]] = set()
    for ev in evidence:
        for key, obs in ev.conflicts.items():
            if key in reported:
                continue
            reported.add(key)
            label = _step_label(doc, obs.target_step_id)
            if obs.either_can_win:
                findings.append(
                    Finding(
                        check="conflicting_rules",
                        severity="high",
                        confidence=_confidence(ev.truncated),
                        title=f"Two automations fight over {label}",
                        detail=(
                            f"On one set of answers both automations apply to {label}, one "
                            f"with '{obs.verb_a}' and one with '{obs.verb_b}'. Which one "
                            f"wins depends on {ORDER}, so the same answers can produce "
                            f"different outcomes on different runs."
                        ),
                        step_ids=[obs.target_step_id],
                        rule_ids=[obs.rule_a, obs.rule_b],
                        witness=obs.witness.describe(doc),
                        recommended_action="review",
                    )
                )
            else:
                other_order = (
                    " Another order may turn that round, and an automation changes nothing "
                    "on a step that somebody has already completed."
                    if obs.may_turn_round
                    else ""
                )
                findings.append(
                    Finding(
                        check="ordered_override",
                        severity="medium",
                        confidence=_confidence(ev.truncated or obs.search_was_cut),
                        title=f"One automation overrides another on {label}",
                        detail=(
                            f"On one set of answers both automations apply to {label}, one "
                            f"with '{obs.verb_a}' and one with '{obs.verb_b}'. With the "
                            f"steps completed in the order listed, automation {obs.winner} "
                            f"runs last, so it decides.{other_order}"
                        ),
                        step_ids=[obs.target_step_id],
                        rule_ids=[obs.rule_a, obs.rule_b],
                        witness=obs.witness.describe(doc),
                        recommended_action="review",
                    )
                )
    return findings


# ---------------------------------------------------------------------------
# Check 4: unassigned_visible_step
# ---------------------------------------------------------------------------


def check_unassigned_visible_step(
    doc: TemplateDoc, evidence: List[ComponentEvidence]
) -> List[Finding]:
    """A visible step with nobody assigned (spec check 4).

    An ``email`` or ``expiring_email`` step has no separate recipient field: its
    "To" line IS the assignee list. So an unassigned email step is a real finding
    and the message says "this email has no recipient", not "nobody is assigned".
    Same check, different words.
    """
    findings: List[Finding] = []
    seen: Dict[str, Tuple[ComponentEvidence, Assignment]] = {}
    for ev in evidence:
        for step_id, witness in ev.unassigned_witness.items():
            seen.setdefault(step_id, (ev, witness))
    for step_id in sorted(seen, key=lambda s: (doc.step(s).position if doc.step(s) else 0)):
        ev, witness = seen[step_id]
        step = doc.step(step_id)
        label = _step_label(doc, step_id)
        if step is not None and step.is_email_step:
            title = f"The email on {label} has no recipient"
            detail = (
                f"{_lead(label)} is an email step, and an email step's "
                f"assignee list IS its 'To' line. Nobody is on it, so this email has "
                f"nowhere to go."
            )
        else:
            title = f"Nobody is assigned to {label}"
            detail = (
                f"{_lead(label)} becomes visible on this path with no assignee, "
                f"no group, no guest, no role, no owner, and no automation that assigns it. "
                f"Somebody has to notice it themselves for it to get done."
            )
        findings.append(
            Finding(
                check="unassigned_visible_step",
                severity="high",
                confidence=_confidence(ev.truncated),
                title=title,
                detail=detail,
                step_ids=[step_id],
                rule_ids=[],
                witness=witness.describe(doc),
                recommended_action="review",
            )
        )
    return findings


# ---------------------------------------------------------------------------
# Check 5: no_completable_path
# ---------------------------------------------------------------------------


def check_no_completable_path(
    doc: TemplateDoc, evidence: List[ComponentEvidence]
) -> List[Finding]:
    """A path where nothing can be done (spec check 5)."""
    findings: List[Finding] = []
    seen: Dict[str, Tuple[ComponentEvidence, Assignment]] = {}
    for ev in evidence:
        for step_id, witness in ev.stalled_witness.items():
            seen.setdefault(step_id, (ev, witness))
    for step_id in sorted(seen, key=lambda s: (doc.step(s).position if doc.step(s) else 0)):
        ev, witness = seen[step_id]
        label = _step_label(doc, step_id)
        findings.append(
            Finding(
                check="no_completable_path",
                severity="high",
                confidence=_confidence(ev.truncated),
                title=f"The process gets stuck at {label}",
                detail=(
                    f"On this path {label} is visible with nobody assigned, and the "
                    f"step is set so that only assignees may complete it. Nobody can "
                    f"finish it, so the process cannot end. Completing the other "
                    f"steps in the reverse order does not unblock it either."
                ),
                step_ids=[step_id],
                rule_ids=[],
                witness=witness.describe(doc),
                recommended_action="review",
            )
        )
    return findings


# ---------------------------------------------------------------------------
# Check 6: dangling_reference
# ---------------------------------------------------------------------------


def check_dangling_reference(doc: TemplateDoc, raw: Dict[str, Any]) -> List[Finding]:
    """A rule pointing at something deleted (spec check 6). Structural.

    The known completeness limits are PRINTED with the finding rather than buried:
    a soft-deleted then-action appears in no template read at all
    (``Step::doableActionsTarget()`` is ``->withTrashed()``), and
    ``Step::hasDeadlineDependents()`` is tenant-wide with no ``checklist_id``
    scope, so an anchor from another template is invisible here.
    """
    findings: List[Finding] = []
    valid_step_ids = doc.step_ids
    condition_id_sets = {
        CONDITIONABLE_STEP: valid_step_ids,
        # Both sets are ALWAYS authoritative: an empty capture list contributes
        # zero ids whether or not the serializer strips the key, so passing None
        # here would skip the check on every template with no form fields.
        CONDITIONABLE_CAPTURE: doc.capture_ids,
        CONDITIONABLE_PRERUN: doc.prerun_ids,
    }
    raw_rules = raw.get("automated_actions") or []
    raw_by_id = {str(r.get("id")): r for r in raw_rules if isinstance(r, dict)}

    for rule in doc.automations:
        if rule.archived_at:
            continue
        raw_rule = raw_by_id.get(rule.id, {})
        orphaned = orphaned_reference_ids(
            raw_rule.get("conditions") or raw_rule.get("automated_action_conditions") or [],
            raw_rule.get("then_actions")
            or raw_rule.get("actions")
            or raw_rule.get("automated_action_actions")
            or [],
            condition_id_sets,
            valid_step_ids,
        )
        if not orphaned:
            continue
        findings.append(
            Finding(
                check="dangling_reference",
                severity="high",
                confidence=CONFIDENCE_EXHAUSTIVE,
                title=f"Automation {_rule_label(rule)} points at something that is gone",
                detail=(
                    f"Automation {_rule_label(rule)} names "
                    f"{', '.join(sorted(set(orphaned)))}, which no longer exists in this "
                    f"template. Review the automation rather than deleting it: an automation can mix "
                    f"valid and dangling references, so deleting it destroys working "
                    f"logic. Two things this cannot see, so check them by hand if the "
                    f"automation still looks wrong: an action that was soft deleted appears in "
                    f"no template read at all, and a deadline anchored from a DIFFERENT "
                    f"template is out of scope here."
                ),
                step_ids=[],
                rule_ids=[rule.id],
                witness=None,
                recommended_action="review",
            )
        )

    for step in doc.steps:
        anchor = step.deadline_anchor
        if anchor and anchor not in valid_step_ids:
            findings.append(
                Finding(
                    check="dangling_reference",
                    severity="high",
                    confidence=CONFIDENCE_EXHAUSTIVE,
                    title=f"The deadline on {_step_label(doc, step.id)} counts from a step that is gone",
                    detail=(
                        f"{_lead(_step_label(doc, step.id))} has a deadline "
                        f"counted from step {anchor}, which is not in this template. The "
                        f"due date cannot be worked out."
                    ),
                    step_ids=[step.id],
                    rule_ids=[],
                    witness=None,
                    recommended_action="review",
                )
            )
    return findings


# ---------------------------------------------------------------------------
# Check 7: orphaned_deadline_anchor
# ---------------------------------------------------------------------------


def check_orphaned_deadline_anchor(
    doc: TemplateDoc, evidence: List[ComponentEvidence], pinned: bool = False
) -> List[Finding]:
    """A deadline anchored to a step hidden on that path (spec check 7).

    ``pinned`` has the same meaning and the same consequence as in
    ``check_unreachable_step``: the walk is exhaustive over a SUBSET of answers, so
    the ``always`` upgrade and its "never happens on any path" wording would be a
    universal claim drawn from a partial view. Withheld on a pinned run.

    ``start_run`` is never an anchor to a step. Both sides of the comparison come
    from the transformed payload, because StepTransformer.php:32 re-emits the
    anchor through ``timelineID()``.
    """
    findings: List[Finding] = []
    witnesses: Dict[Tuple[str, str], Tuple[ComponentEvidence, Assignment]] = {}
    for ev in evidence:
        for pair, unresolved_on in ev.anchor_unresolved.items():
            witnesses.setdefault(pair, (ev, unresolved_on))

    for pair in sorted(witnesses, key=lambda p: (doc.step(p[0]).position if doc.step(p[0]) else 0)):
        dependent, anchor = pair
        ev, witness = witnesses[pair]
        can_resolve = any(pair in e.anchor_can_resolve for e in evidence)
        # `not pinned` for the reason in the docstring: a pinned walk sees a
        # subset of answers, so it cannot license "on any path".
        always = not can_resolve and not ev.truncated and not pinned
        severity = "high" if always else "medium"
        b_label = _step_label(doc, dependent)
        a_label = _step_label(doc, anchor)
        if always:
            detail = (
                f"The deadline on {b_label} is counted from {a_label}, and {a_label} "
                f"never happens on any path where {b_label} is visible. The due date "
                f"can never be worked out."
            )
        else:
            detail = (
                f"The deadline on {b_label} is counted from {a_label}. On some paths "
                f"{b_label} is visible while {a_label} is hidden or never completes, so "
                f"on those runs the due date cannot be worked out."
            )
        findings.append(
            Finding(
                check="orphaned_deadline_anchor",
                severity=severity,
                confidence=_confidence(ev.truncated),
                title=f"The deadline on {b_label} counts from a step that may not happen",
                detail=detail,
                step_ids=[dependent, anchor],
                rule_ids=[],
                witness=witness.describe(doc),
                recommended_action="review",
            )
        )
    return findings


# ---------------------------------------------------------------------------
# Check 8: stale_condition_value
# ---------------------------------------------------------------------------


def check_stale_condition_value(doc: TemplateDoc) -> List[Finding]:
    """A condition testing an answer the field can no longer give (spec check 8).

    Four does-not-fire rules, and each one inverts the meaning if ignored:
    an open-domain field (text, textarea, email, file) can hold any ``equals``
    value; ``contains`` is a substring test so an exact-match miss proves nothing;
    ``not_equals`` against a missing value is ALWAYS TRUE rather than
    unsatisfiable, which is the opposite finding; and an empty ``options`` list
    means the options were not fetched, not that a value is impossible.
    """
    findings: List[Finding] = []
    for rule in doc.automations:
        if rule.archived_at:
            continue
        for cond in rule.conditions:
            if cond.conditionable_type not in (CONDITIONABLE_CAPTURE, CONDITIONABLE_PRERUN):
                continue
            fdef = doc.field(cond.conditionable_id)
            if fdef is None:
                continue

            if cond.operation in ("greater_than", "less_than"):
                if fdef.field_type in OPTION_FIELD_TYPES or fdef.field_type in (
                    "date",
                    "file",
                    "assignees_form",
                ):
                    findings.append(
                        Finding(
                            check="stale_condition_value",
                            severity="medium",
                            confidence=CONFIDENCE_EXHAUSTIVE,
                            title=f"An automation compares '{fdef.label}' as a number",
                            detail=(
                                f"Automation {_rule_label(rule)} asks whether '{fdef.label}' is "
                                f"{cond.operation.replace('_', ' ')} "
                                f"{cond.statement!r}, but that field is a "
                                f"'{fdef.field_type}' and cannot hold a number, so the "
                                f"comparison is always false."
                            ),
                            step_ids=[fdef.owner_step_id] if fdef.owner_step_id else [],
                            rule_ids=[rule.id],
                            witness=None,
                            recommended_action="review",
                        )
                    )
                continue

            if cond.operation not in ("equals", "equals_any"):
                continue
            if not fdef.has_closed_domain:
                continue
            if not fdef.options:
                continue
            wanted = (
                [str(cond.statement)]
                if cond.operation == "equals" and cond.statement is not None
                else _statement_members(cond.statement)
            )
            available = {o.lower() for o in fdef.options}
            missing = [w for w in wanted if w.lower() not in available]
            if not missing or len(missing) < len(wanted):
                continue
            findings.append(
                Finding(
                    check="stale_condition_value",
                    severity="medium",
                    confidence=CONFIDENCE_EXHAUSTIVE,
                    title=f"An automation waits for an answer '{fdef.label}' no longer offers",
                    detail=(
                        f"Automation {_rule_label(rule)} waits for '{fdef.label}' to be "
                        f"{', '.join(repr(m) for m in missing)}. That is not one of the "
                        f"choices on the field, which offers "
                        f"{', '.join(repr(o) for o in fdef.options)}. Nobody can give the "
                        f"answer this automation is waiting for."
                    ),
                    step_ids=[fdef.owner_step_id] if fdef.owner_step_id else [],
                    rule_ids=[rule.id],
                    witness=None,
                    recommended_action="review",
                )
            )
    return findings


# ---------------------------------------------------------------------------
# always_true_condition: the mirror of check 8, owned by check 2
# ---------------------------------------------------------------------------


def check_always_true_condition(doc: TemplateDoc) -> List[Finding]:
    """A ``not_equals`` against a value the field cannot give, so it is always true.

    OWNERSHIP. The spec assigns this finding to check 2, not to check 8:
    "An unmatched statement makes those always true, not unsatisfiable. That is a
    different finding and belongs in check 2 as ``always_true_condition``.
    Reporting it here inverts the meaning." (tallyfy/mcp#997, check 8, does-not-fire).
    Before this existed each check pointed at the other and nothing reported it
    (tallyfy/work-queue#2364 defect 3).

    It lives beside check 8 in this file because the two share one question, does
    this statement appear in the field's option list, and splitting that across two
    modules would let the two answers drift. Check 2's own ``check_inert_rule`` is
    path-derived and takes ``evidence``; this is structural and takes only the
    document, which is why it is a separate function rather than a branch there.

    ⚠️ ``not_contains`` is deliberately NOT covered, even though the spec names it
    alongside ``not_equals`` in that sentence. Its other does-not-fire rule says a
    substring test "can match a longer option, so an exact-match miss proves
    nothing". That cuts both ways: a statement absent from the option list may
    still be a substring of one, so ``not_contains`` is not provably always true
    and reporting it would be the false positive the spec calls the most damaging
    available.
    """
    findings: List[Finding] = []
    for rule in doc.automations:
        if rule.archived_at:
            continue
        for cond in rule.conditions:
            if cond.conditionable_type not in (CONDITIONABLE_CAPTURE, CONDITIONABLE_PRERUN):
                continue
            if cond.operation != "not_equals":
                continue
            if cond.statement is None:
                continue
            fdef = doc.field(cond.conditionable_id)
            if fdef is None:
                continue
            if not fdef.has_closed_domain:
                continue
            if not fdef.options:
                continue
            if str(cond.statement).lower() in {o.lower() for o in fdef.options}:
                continue
            findings.append(
                Finding(
                    check="always_true_condition",
                    severity="medium",
                    confidence=CONFIDENCE_EXHAUSTIVE,
                    title=f"An automation's test on '{fdef.label}' is always true",
                    detail=(
                        f"Automation {_rule_label(rule)} fires when '{fdef.label}' is not "
                        f"{cond.statement!r}. That is not one of the choices on the "
                        f"field, which offers "
                        f"{', '.join(repr(o) for o in fdef.options)}, so no answer can "
                        f"ever equal it and this test is true whatever the person "
                        f"picks. The automation is not gated by this condition at all."
                    ),
                    step_ids=[fdef.owner_step_id] if fdef.owner_step_id else [],
                    rule_ids=[rule.id],
                    witness=None,
                    recommended_action="review",
                )
            )
    return findings


# ---------------------------------------------------------------------------
# Check 9: inert_start_date
# ---------------------------------------------------------------------------


def check_inert_start_date(doc: TemplateDoc) -> List[Finding]:
    """A start date set but ignored because the step is on "Start anytime".

    🔴 The reporting rule is PART of the check. One migration sets ``start_date``
    and ``is_soft_start_date`` together, so this fires on nearly every step of
    nearly every template. Reporting it per step would bury the other eight checks
    in noise and make the whole tool feel broken. So: ONE finding per template,
    ``info`` when the value is the untouched default and ``medium`` when somebody
    deliberately changed it, which is the case worth surfacing and is the
    customer's exact case.
    """
    default_steps: List[str] = []
    changed_steps: List[str] = []
    for step in doc.steps:
        if not step.is_soft_start_date:
            continue
        if not isinstance(step.start_date, dict):
            continue
        try:
            value = int(step.start_date.get("value", 0))
        except (TypeError, ValueError):
            continue
        if value < 1:
            continue
        unit = step.start_date.get("unit")
        if value == DEFAULT_START_DATE["value"] and unit == DEFAULT_START_DATE["unit"]:
            default_steps.append(step.id)
        else:
            changed_steps.append(step.id)

    if not default_steps and not changed_steps:
        return []

    if changed_steps:
        titles = ", ".join(_step_label(doc, s) for s in changed_steps)
        return [
            Finding(
                check="inert_start_date",
                severity="medium",
                confidence=CONFIDENCE_EXHAUSTIVE,
                title="Start dates are set but are being ignored",
                detail=(
                    f"Somebody set a start date on {titles}, and those steps are also "
                    f"set to 'Start anytime', which switches the start date off. The "
                    f"timer does nothing. If the wait is intended, turn 'Start anytime' "
                    f"off on those steps; if it is not, clear the start date so it does "
                    f"not mislead the next person who reads the template."
                    + (
                        f" A further {len(default_steps)} step(s) still carry Tallyfy's "
                        f"own default of 2 hours, which is normal and needs nothing done."
                        if default_steps
                        else ""
                    )
                ),
                step_ids=changed_steps + default_steps,
                rule_ids=[],
                witness=None,
                recommended_action="review",
            )
        ]

    return [
        Finding(
            check="inert_start_date",
            severity="info",
            confidence=CONFIDENCE_EXHAUSTIVE,
            title="Start dates show 2 hours but do nothing",
            detail=(
                f"{len(default_steps)} step(s) show a start date of 2 hours while also "
                f"being set to 'Start anytime', which switches the start date off. This "
                f"is Tallyfy's own default on every new step and nothing is wrong. It is "
                f"reported once so nobody spends time wondering why a two hour wait never "
                f"happens."
            ),
            step_ids=default_steps,
            rule_ids=[],
            witness=None,
            recommended_action="none",
        )
    ]


# ---------------------------------------------------------------------------
# Section 5: the three the code demands
# ---------------------------------------------------------------------------


def check_empty_rule(doc: TemplateDoc) -> List[Finding]:
    findings: List[Finding] = []
    for rule in doc.automations:
        if rule.archived_at or not rule.is_empty_rule:
            continue
        missing = "conditions" if not rule.conditions else "actions"
        findings.append(
            Finding(
                check="empty_rule",
                severity="low",
                confidence=CONFIDENCE_EXHAUSTIVE,
                title=f"Automation {_rule_label(rule)} is incomplete",
                detail=(
                    f"Automation {_rule_label(rule)} has no {missing}, so Tallyfy skips it "
                    f"before it is ever evaluated. It does nothing at all."
                ),
                step_ids=[],
                rule_ids=[rule.id],
                witness=None,
                recommended_action="review",
            )
        )
    return findings


def check_never_evaluated_automation(doc: TemplateDoc) -> List[Finding]:
    """Neither selector in spec 2.6 ever picks this rule up.

    Distinct from ``never_applicable``: the conditions may be perfectly
    satisfiable and are simply never asked.
    """
    findings: List[Finding] = []
    owning_step = {
        cid: step.id for step in doc.steps for cid in step.capture_ids
    }
    for rule in doc.automations:
        if rule.archived_at or rule.is_empty_rule:
            continue
        if rule.has_prerun_condition:
            continue
        reachable = False
        for cond in rule.conditions:
            if cond.conditionable_type == CONDITIONABLE_STEP:
                if cond.conditionable_id in doc.step_ids:
                    reachable = True
                    break
            elif cond.conditionable_type == CONDITIONABLE_CAPTURE:
                if cond.conditionable_id in owning_step:
                    reachable = True
                    break
        if reachable:
            continue
        findings.append(
            Finding(
                check="never_evaluated_automation",
                severity="medium",
                confidence=CONFIDENCE_EXHAUSTIVE,
                title=f"Nothing ever asks automation {_rule_label(rule)}",
                detail=(
                    f"Automation {_rule_label(rule)} has no kick-off condition, and none of "
                    f"its conditions names a step in this template or a form field on "
                    f"one. Tallyfy only checks an automation when a process starts, when the "
                    f"kick-off form is completed, or when a step the automation mentions "
                    f"is completed or reopened, so this automation is never checked at all."
                ),
                step_ids=[],
                rule_ids=[rule.id],
                witness=None,
                recommended_action="review",
            )
        )
    return findings


# The plan sentence, in three versions, one per thing we know (tallyfy/mcp#1321).
#
# WHY THERE ARE THREE. Until #1321 there was one, and it was appended to every
# summary unconditionally. That is wrong in both directions at once. A paying Pro
# customer is told on every run that all their automations may be dead, which is
# false and alarming; H2O Inc read it and asked whether every rule in all three of
# their templates was inactive, while their own run had just fired eight
# automations. And a free or expired organization gets the same sentence hedged as
# a caveat, when for them it is the single most important thing on the page.
#
# The engine cannot fix this itself and should not try: it is a pure function over
# one template document, which is what lets it run offline and is why the walk is
# unaffected by serialization. The TOOL knows the organization, so the tool decides
# which of these three applies and passes it in.

# Known Pro, enterprise, appsumo or in trial: automations run, so say nothing.
# A sentence with no reader it helps is noise, and noise is what made the original
# read as boilerplate to the people it was written for.
PLAN_ACTIVE_NOTE = ""

# Known NOT Pro and not in trial. This is a finding, not a caveat, so it is worded
# as one. It also names the consequence that surprises people: the template does
# not degrade to "no automation", it degrades to every step visible at once,
# because the launch-time hide pass lives inside the same plan gate
# (api-v2 ApplyRulesWithPrerunConditions.php:35-45).
PLAN_INACTIVE_WARNING = (
    "IMPORTANT, and it applies to every template in this organization rather than "
    "just this one: this organization is not on a Pro plan and is not in a trial, "
    "so no automation in it runs at all. Every step that an automation would "
    "normally hide is visible from the moment a process starts, and nothing is "
    "revealed or hidden as answers come in. The findings above about automations "
    "describe what WOULD happen on a Pro plan. Until the plan changes, the "
    "template runs as a flat list of every step."
)

# The plan could not be read. Keep the original wording, because the honest answer
# when we do not know is the one we shipped before we could check. Note the
# direction this fallback has to fail in: silence here would hide a real problem
# from a free organization, so an unreadable plan must produce the caveat rather
# than nothing.
PLAN_CAVEAT = (
    "Automations only run on a Pro plan or during a trial. On any other plan every "
    "automation in this template is inactive and no step is hidden when a process "
    "starts, so none of the findings above about automations would apply. This tool "
    "reads the template and cannot see which plan the organization is on."
)

# What the tool passes in. Anything else, including None, means "not known".
PLAN_STATE_ACTIVE = "pro"
PLAN_STATE_INACTIVE = "not_pro"


def plan_sentence(plan_state):
    """The sentence for a plan state, or "" when automations are known to run.

    Deliberately total: any value that is not one of the two known states,
    including None and anything unexpected, returns the unknown-plan caveat.
    A plan we failed to read must never silently become a plan we approved.
    """
    if plan_state == PLAN_STATE_ACTIVE:
        return PLAN_ACTIVE_NOTE
    if plan_state == PLAN_STATE_INACTIVE:
        return PLAN_INACTIVE_WARNING
    return PLAN_CAVEAT
