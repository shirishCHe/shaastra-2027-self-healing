"""Base abstractions for framework-driven incident investigation playbooks.

Enforces SHAASTRA 2027 Rule 3 (zero hard-coding to known incidents, table names,
or error strings) and Rule 5 (reusable investigation framework with playbooks per
failure class, a generic fallback strategy, and registration-only extensibility).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping


@dataclass(frozen=True)
class InvestigationStep:
    """Declarative read-only investigation step executed by the orchestrator."""

    step_id: str
    tool_name: str
    purpose: str
    phase_pass: int = 1
    required_for_high_confidence: bool = False
    params: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class HypothesisTemplate:
    """Parameterized hypothesis template instantiated from observed telemetry."""

    template_id: str
    statement_template: str
    candidate_failure_class: str
    supporting_source_types: tuple[str, ...]
    supporting_facets: tuple[str, ...] = ()
    refuting_facets: tuple[str, ...] = ()


@dataclass(frozen=True)
class TelemetryProfile:
    """Platform-agnostic structural summary extracted during Observe & Detect.

    Contains ONLY structural telemetry attributes and abstract domain concepts
    observed in the current redacted incident bundle — never incident IDs,
    table names, or memorized error strings.
    """

    signal_types: frozenset[str] = frozenset()
    change_types: frozenset[str] = frozenset()
    component_types: frozenset[str] = frozenset()
    artifact_formats: frozenset[str] = frozenset()
    past_incident_classes: frozenset[str] = frozenset()
    structural_facets: frozenset[str] = frozenset()
    observed_concepts: frozenset[str] = frozenset()
    symptom_component: str = "unknown_component"
    first_affected_component: str = "unknown_component"
    dominant_change_type: str = "configuration"


@dataclass(frozen=True)
class PlaybookMatch:
    """Scored playbook selection result returned by PlaybookRegistry."""

    playbook: "InvestigationPlaybook"
    score: float
    matched_reasons: tuple[str, ...] = ()


@dataclass(frozen=True)
class InvestigationPlaybook:
    """Declarative investigation playbook for a single failure class or generic fallback.

    Adding a new failure class requires ONLY instantiating an ``InvestigationPlaybook``
    (or subclass overriding ``score``) and registering it in ``PlaybookRegistry``.
    No edits to ``src/agent/`` are required.
    """

    playbook_id: str
    failure_class: str
    failure_domain: str
    title: str
    description: str
    steps: tuple[InvestigationStep, ...]
    hypothesis_templates: tuple[HypothesisTemplate, ...]
    relevant_signal_types: frozenset[str] = frozenset()
    relevant_change_types: frozenset[str] = frozenset()
    relevant_component_types: frozenset[str] = frozenset()
    relevant_artifact_formats: frozenset[str] = frozenset()
    relevant_facets: frozenset[str] = frozenset()
    domain_concepts: frozenset[str] = frozenset()
    is_fallback: bool = False

    def score(self, profile: TelemetryProfile) -> PlaybookMatch:
        """Compute deterministic structural relevance in [0.0, 1.0] against TelemetryProfile."""
        if self.is_fallback:
            return PlaybookMatch(
                playbook=self,
                score=0.0,
                matched_reasons=("generic_fallback_reserved",),
            )

        points = 0.0
        reasons: list[str] = []

        # 1. Structural telemetry facets (strongest evidence — purely structural).
        facet_hits = sorted(self.relevant_facets & profile.structural_facets)
        if facet_hits and self.relevant_facets:
            ratio = len(facet_hits) / len(self.relevant_facets)
            points += 0.34 * ratio
            reasons.append(f"facets:{','.join(facet_hits)}")

        # 2. Change-history types correlated before/around incident onset.
        change_hits = sorted(self.relevant_change_types & profile.change_types)
        if change_hits:
            points += min(0.24, 0.16 + 0.04 * (len(change_hits) - 1))
            reasons.append(f"change_types:{','.join(change_hits)}")

        # 3. Trigger signal type alignment.
        signal_hits = sorted(self.relevant_signal_types & profile.signal_types)
        if signal_hits:
            points += 0.14
            reasons.append(f"signal_types:{','.join(signal_hits)}")

        # 4. Lineage component-type alignment.
        comp_hits = sorted(self.relevant_component_types & profile.component_types)
        if comp_hits:
            points += 0.12
            reasons.append(f"component_types:{','.join(comp_hits)}")

        # 5. Repository/config artifact format alignment.
        fmt_hits = sorted(self.relevant_artifact_formats & profile.artifact_formats)
        if fmt_hits:
            points += 0.08
            reasons.append(f"artifact_formats:{','.join(fmt_hits)}")

        # 6. Historical incident class alignment (secondary signal).
        if self.failure_class in profile.past_incident_classes:
            points += 0.08
            reasons.append(f"past_incident_class:{self.failure_class}")

        # 7. Abstract domain-concept tie-breaker (broad architectural concepts, not error strings).
        concept_hits = sorted(self.domain_concepts & profile.observed_concepts)
        if concept_hits and self.domain_concepts:
            concept_ratio = min(1.0, len(concept_hits) / max(1, min(3, len(self.domain_concepts))))
            points += 0.24 * concept_ratio
            reasons.append(f"concepts:{','.join(concept_hits[:4])}")

        return PlaybookMatch(
            playbook=self,
            score=round(min(1.0, points), 4),
            matched_reasons=tuple(reasons),
        )

    def steps_for_pass(self, phase_pass: int) -> tuple[InvestigationStep, ...]:
        """Return ordered steps belonging to a specific investigation pass (1=initial, 2=loop-back)."""
        return tuple(step for step in self.steps if step.phase_pass == phase_pass)

    def render_hypotheses(self, profile: TelemetryProfile) -> list[dict[str, Any]]:
        """Instantiate concrete hypothesis descriptors from observed topology."""
        rendered: list[dict[str, Any]] = []
        context = {
            "focus_component": profile.first_affected_component,
            "symptom_component": profile.symptom_component,
            "change_type": profile.dominant_change_type,
        }
        for idx, tmpl in enumerate(self.hypothesis_templates, start=1):
            rendered.append(
                {
                    "template_id": tmpl.template_id,
                    "playbook_id": self.playbook_id,
                    "local_index": idx,
                    "statement": tmpl.statement_template.format(**context),
                    "candidate_failure_class": tmpl.candidate_failure_class,
                    "supporting_source_types": tmpl.supporting_source_types,
                    "supporting_facets": tmpl.supporting_facets,
                    "refuting_facets": tmpl.refuting_facets,
                }
            )
        return rendered
