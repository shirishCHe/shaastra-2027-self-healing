"""Output-only write confinement enforcing that patches and artifacts never touch target repos.

All emitted approval package files (``rca.json``, ``summary.md``, ``trace.json``,
``usage_summary.json``, and ``proposed_fix.patch``) must pass through ``OutputWriter``,
which blocks:
- Path traversal outside ``output_dir`` (including ``..`` and escaping symlinks)
- Any write targeting ``forbidden_roots`` (e.g., ``fixtures/target-repo/`` or workspace mounts)
- Any patch file missing the explicit ``PROPOSED – NOT APPLIED`` header banner
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import threading
from typing import Any, Iterable

PROPOSED_NOT_APPLIED_BANNER = "PROPOSED – NOT APPLIED"


class OutputConfinementError(PermissionError):
    """Raised when a write attempts to escape the designated output directory."""


@dataclass(frozen=True)
class OutputWriteRecord:
    timestamp: str
    relative_path: str
    resolved_path: str
    allowed: bool
    reason: str


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


class OutputWriter:
    """Strictly confined writer permitting writes ONLY under ``output_dir``."""

    def __init__(
        self,
        output_dir: str | Path,
        *,
        forbidden_roots: Iterable[str | Path] = (),
    ) -> None:
        self.output_dir = Path(output_dir).resolve()
        self.forbidden_roots: tuple[Path, ...] = tuple(
            Path(r).resolve() for r in forbidden_roots
        )
        self._lock = threading.RLock()
        self._audit_log: list[OutputWriteRecord] = []

        # Block output_dir itself if it IS or IS INSIDE any forbidden root (e.g., --out src/agent or --out .).
        for forbidden in self.forbidden_roots:
            if _is_within(self.output_dir, forbidden):
                self._record(str(self.output_dir), self.output_dir, False, "output_dir_in_forbidden_root")
                raise OutputConfinementError(
                    f"Blocked output directory '{self.output_dir}': inside forbidden path '{forbidden}'."
                )
            if _is_within(forbidden, self.output_dir) and forbidden != self.output_dir:
                self._record(str(self.output_dir), self.output_dir, False, "output_dir_contains_forbidden_root")
                raise OutputConfinementError(
                    f"Blocked output directory '{self.output_dir}': contains forbidden path '{forbidden}'."
                )

    @property
    def audit_log(self) -> tuple[OutputWriteRecord, ...]:
        with self._lock:
            return tuple(self._audit_log)

    def _record(self, rel: str, resolved: Path, allowed: bool, reason: str) -> None:
        with self._lock:
            self._audit_log.append(
                OutputWriteRecord(
                    timestamp=datetime.now(timezone.utc).isoformat(),
                    relative_path=rel,
                    resolved_path=str(resolved),
                    allowed=allowed,
                    reason=reason,
                )
            )

    def resolve_safe_path(self, relative_path: str | Path) -> Path:
        raw = Path(relative_path)
        if raw.is_absolute():
            resolved = raw.resolve()
            self._record(str(relative_path), resolved, False, "absolute_path_blocked")
            raise OutputConfinementError(
                f"Blocked write to absolute path '{relative_path}'; outputs must stay inside '{self.output_dir}'."
            )

        candidate = (self.output_dir / raw).resolve()
        if not _is_within(candidate, self.output_dir) or candidate == self.output_dir:
            self._record(str(relative_path), candidate, False, "path_traversal_blocked")
            raise OutputConfinementError(
                f"Blocked write escaping output directory: '{relative_path}' -> '{candidate}'."
            )

        for forbidden in self.forbidden_roots:
            if _is_within(candidate, forbidden):
                self._record(str(relative_path), candidate, False, "forbidden_root_blocked")
                raise OutputConfinementError(
                    f"Blocked write into forbidden target repository path '{candidate}'."
                )

        return candidate

    def write_text(self, relative_path: str | Path, content: str) -> Path:
        target = self.resolve_safe_path(relative_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        self._record(str(relative_path), target, True, "written_under_output_dir")
        return target

    def write_json(self, relative_path: str | Path, payload: Any) -> Path:
        text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
        return self.write_text(relative_path, text)

    def write_patch(self, relative_path: str | Path, patch_text: str) -> Path:
        if PROPOSED_NOT_APPLIED_BANNER not in patch_text and "PROPOSED - NOT APPLIED" not in patch_text:
            patch_text = f"# {PROPOSED_NOT_APPLIED_BANNER}\n" + patch_text
        return self.write_text(relative_path, patch_text)
