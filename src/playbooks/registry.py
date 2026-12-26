"""Extensible playbook registry supporting dynamic YAML loading, registration, and fallback routing.

Enforces SHAASTRA 2027 Rule 5:
- New failure classes are added purely by dropping a declarative ``*.yaml`` playbook
  under ``playbooks/`` (or registering an ``InvestigationPlaybook`` via ``register(...)``)
  with zero edits to ``src/agent/``.
- Unseen or ambiguous signals deterministically route to ``generic_fallback``.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable, Mapping

import yaml

from src.playbooks.base import (
    HypothesisTemplate,
    InvestigationPlaybook,
    InvestigationStep,
    PlaybookMatch,
    TelemetryProfile,
)
from src.playbooks.builtins import BUILTIN_PLAYBOOKS, PLAYBOOK_GENERIC_FALLBACK


class PlaybookRegistrationError(ValueError):
    """Raised when registering an invalid or duplicate playbook without replace=True."""


def _default_repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def load_playbook_from_yaml(
    yaml_path: str | Path,
    *,
    schema_path: str | Path | None = None,
) -> InvestigationPlaybook:
    """Load and schema-validate one declarative YAML playbook file."""
    path = Path(yaml_path).resolve()
    data: Mapping[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if schema_path is not None:
        from src.agent.schema_validator import validate_with_schema_file

        validate_with_schema_file(data, Path(schema_path).resolve())

    steps = tuple(
        InvestigationStep(
            step_id=str(s["step_id"]),
            tool_name=str(s["tool_name"]),
            purpose=str(s["purpose"]),
            phase_pass=int(s.get("phase_pass", 1)),
            required_for_high_confidence=bool(s.get("required_for_high_confidence", False)),
            params=dict(s.get("params") or {}),
        )
        for s in (data.get("steps") or [])
    )
    templates = tuple(
        HypothesisTemplate(
            template_id=str(t["template_id"]),
            statement_template=str(t["statement_template"]),
            candidate_failure_class=str(t["candidate_failure_class"]),
            supporting_source_types=tuple(str(x) for x in (t.get("supporting_source_types") or [])),
            supporting_facets=tuple(str(x) for x in (t.get("supporting_facets") or [])),
            refuting_facets=tuple(str(x) for x in (t.get("refuting_facets") or [])),
        )
        for t in (data.get("hypothesis_templates") or [])
    )
    return InvestigationPlaybook(
        playbook_id=str(data["playbook_id"]),
        failure_class=str(data["failure_class"]),
        failure_domain=str(data["failure_domain"]),
        title=str(data["title"]),
        description=str(data["description"]),
        steps=steps,
        hypothesis_templates=templates,
        relevant_signal_types=frozenset(str(x) for x in (data.get("relevant_signal_types") or [])),
        relevant_change_types=frozenset(str(x) for x in (data.get("relevant_change_types") or [])),
        relevant_component_types=frozenset(str(x) for x in (data.get("relevant_component_types") or [])),
        relevant_artifact_formats=frozenset(str(x) for x in (data.get("relevant_artifact_formats") or [])),
        relevant_facets=frozenset(str(x) for x in (data.get("relevant_facets") or [])),
        domain_concepts=frozenset(str(x) for x in (data.get("domain_concepts") or [])),
        is_fallback=bool(data.get("is_fallback", False)),
    )


class PlaybookRegistry:
    """In-memory, deterministic registry mapping failure classes to playbooks."""

    def __init__(
        self,
        playbooks: Iterable[InvestigationPlaybook] = (),
        *,
        fallback_playbook: InvestigationPlaybook | None = None,
    ) -> None:
        self._by_id: dict[str, InvestigationPlaybook] = {}
        self._fallback: InvestigationPlaybook | None = None
        for pb in playbooks:
            self.register(pb)
        if fallback_playbook is not None:
            self.register(fallback_playbook, replace=True)

    @classmethod
    def from_directory(
        cls,
        playbooks_dir: str | Path,
        *,
        schema_path: str | Path | None = None,
    ) -> "PlaybookRegistry":
        """Load and schema-validate every ``*.yaml`` playbook from ``playbooks_dir``."""
        root = Path(playbooks_dir).resolve()
        resolved_schema = (
            Path(schema_path).resolve()
            if schema_path is not None
            else (_default_repo_root() / "contracts" / "playbook.schema.json")
        )
        use_schema = resolved_schema if resolved_schema.exists() else None
        loaded: list[InvestigationPlaybook] = []
        fallback: InvestigationPlaybook | None = None
        for yaml_file in sorted(root.glob("*.yaml")):
            pb = load_playbook_from_yaml(yaml_file, schema_path=use_schema)
            if pb.is_fallback:
                fallback = pb
            else:
                loaded.append(pb)
        return cls(loaded, fallback_playbook=fallback or PLAYBOOK_GENERIC_FALLBACK)

    def register(
        self,
        playbook: InvestigationPlaybook,
        *,
        replace: bool = False,
    ) -> InvestigationPlaybook:
        """Register a playbook dynamically without modifying the orchestrator."""
        if not playbook.playbook_id.strip():
            raise PlaybookRegistrationError("Playbook must define a non-empty playbook_id.")
        if not playbook.steps:
            raise PlaybookRegistrationError(
                f"Playbook '{playbook.playbook_id}' must define at least one investigation step."
            )
        if not playbook.hypothesis_templates:
            raise PlaybookRegistrationError(
                f"Playbook '{playbook.playbook_id}' must define at least one hypothesis template."
            )
        if playbook.playbook_id in self._by_id and not replace:
            raise PlaybookRegistrationError(
                f"Playbook '{playbook.playbook_id}' is already registered; pass replace=True to override."
            )
        self._by_id[playbook.playbook_id] = playbook
        if playbook.is_fallback:
            self._fallback = playbook
        return playbook

    def unregister(self, playbook_id: str) -> None:
        removed = self._by_id.pop(playbook_id, None)
        if removed is not None and self._fallback is not None and self._fallback.playbook_id == playbook_id:
            self._fallback = None

    def get(self, playbook_id: str) -> InvestigationPlaybook | None:
        return self._by_id.get(playbook_id)

    def get_by_failure_class(self, failure_class: str) -> list[InvestigationPlaybook]:
        return [
            pb
            for pb in self._by_id.values()
            if pb.failure_class == failure_class and not pb.is_fallback
        ]

    @property
    def fallback(self) -> InvestigationPlaybook:
        if self._fallback is not None:
            return self._fallback
        return PLAYBOOK_GENERIC_FALLBACK

    def list_playbooks(self, *, include_fallback: bool = True) -> list[InvestigationPlaybook]:
        ordered = sorted(self._by_id.values(), key=lambda pb: (pb.is_fallback, pb.playbook_id))
        if include_fallback:
            return ordered
        return [pb for pb in ordered if not pb.is_fallback]

    def list_failure_classes(self) -> list[str]:
        return sorted({pb.failure_class for pb in self._by_id.values()})

    def select(
        self,
        profile: TelemetryProfile,
        *,
        top_k: int = 2,
        min_score: float = 0.22,
        ambiguity_margin: float = 0.08,
    ) -> list[PlaybookMatch]:
        """Deterministically rank registered playbooks against a TelemetryProfile."""
        candidates = [pb for pb in self._by_id.values() if not pb.is_fallback]
        scored = [pb.score(profile) for pb in candidates]
        scored.sort(key=lambda m: (-m.score, m.playbook.playbook_id))

        passing = [m for m in scored if m.score >= min_score]
        if not passing:
            return [
                PlaybookMatch(
                    playbook=self.fallback,
                    score=0.0,
                    matched_reasons=("below_threshold_generic_fallback",),
                )
            ]

        selected: list[PlaybookMatch] = [passing[0]]
        if top_k > 1 and len(passing) > 1:
            second = passing[1]
            if (passing[0].score - second.score) <= ambiguity_margin or second.score >= (min_score + 0.12):
                selected.append(second)

        return selected[:top_k]


def create_default_registry() -> PlaybookRegistry:
    """Auto-load declarative YAML playbooks from ``playbooks/`` (falling back to built-ins)."""
    playbooks_dir = _default_repo_root() / "playbooks"
    if playbooks_dir.exists() and any(playbooks_dir.glob("*.yaml")):
        return PlaybookRegistry.from_directory(playbooks_dir)
    return PlaybookRegistry(BUILTIN_PLAYBOOKS, fallback_playbook=PLAYBOOK_GENERIC_FALLBACK)
