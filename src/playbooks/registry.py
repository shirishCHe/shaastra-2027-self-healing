"""Extensible playbook registry supporting dynamic registration and fallback routing.

Enforces SHAASTRA 2027 Rule 5:
- New failure classes are added purely by registering an ``InvestigationPlaybook``
  instance via ``PlaybookRegistry.register(...)`` — zero edits to ``src/agent/``.
- Unseen or ambiguous signals deterministically route to ``generic_fallback``.
"""

from __future__ import annotations

from typing import Iterable

from src.playbooks.base import (
    InvestigationPlaybook,
    PlaybookMatch,
    TelemetryProfile,
)
from src.playbooks.builtins import BUILTIN_PLAYBOOKS, PLAYBOOK_GENERIC_FALLBACK


class PlaybookRegistrationError(ValueError):
    """Raised when registering an invalid or duplicate playbook without replace=True."""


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
        """Deterministically rank registered playbooks against a TelemetryProfile.

        - If no domain playbook clears ``min_score``, selects ``generic_fallback``.
        - If the top-2 domain playbooks are within ``ambiguity_margin``, returns
          both so competing hypotheses are evaluated head-to-head.
        """
        candidates = [pb for pb in self._by_id.values() if not pb.is_fallback]
        scored = [pb.score(profile) for pb in candidates]
        # Deterministic tie-breaking by descending score, then ascending playbook_id.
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
            # Include second hypothesis playbook whenever it is competitive or close to top-1.
            if (passing[0].score - second.score) <= ambiguity_margin or second.score >= (min_score + 0.12):
                selected.append(second)

        return selected[:top_k]


def create_default_registry() -> PlaybookRegistry:
    """Create a PlaybookRegistry populated with all 9 benchmark classes + generic_fallback."""
    return PlaybookRegistry(BUILTIN_PLAYBOOKS, fallback_playbook=PLAYBOOK_GENERIC_FALLBACK)
