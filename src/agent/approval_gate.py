"""Human-in-the-loop approval gate supporting approve, reject, and request_more_investigation.

Hard invariants:
- ``approve`` ONLY records the human decision; ``approval_gate.changes_applied`` stays ``false``.
- ``reject`` records rejection and halts without modifying any investigated system.
- ``request_more_investigation`` injects the reviewer's note as a scoped directive, re-runs
  investigation + skeptic + remediation, records a ``human_review_loop`` trace step, increments
  ``package_revision``, preserves ``approval_decisions_log``, and returns to ``awaiting_human_decision``.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from src.agent.schema_validator import validate_with_schema_file
from src.gateway.output_writer import OutputWriter

ALLOWED_DECISIONS = ("approve", "reject", "request_more_investigation")


def _utc_now_iso(fixed_timestamp: str | None = None) -> str:
    if fixed_timestamp:
        return fixed_timestamp
    return datetime.now(timezone.utc).isoformat()


def _default_contracts_dir() -> Path:
    return Path(__file__).resolve().parents[2] / "contracts"


def _default_forbidden_roots() -> list[Path]:
    repo_root = Path(__file__).resolve().parents[2]
    target_repo = repo_root / "fixtures" / "target-repo"
    return [target_repo] if target_repo.exists() else []


def record_human_decision(
    *,
    out_dir: str | Path,
    decision: str,
    reviewer: str,
    note: str = "",
    bundle_path: str | Path | None = None,
    contracts_dir: str | Path | None = None,
    fixed_timestamp: str | None = None,
    execution_mode: str | None = None,
) -> dict[str, Any]:
    """Record a human approval-gate decision on an existing approval package directory."""
    if decision not in ALLOWED_DECISIONS:
        raise ValueError(f"Invalid decision '{decision}'. Allowed: {', '.join(ALLOWED_DECISIONS)}.")
    clean_reviewer = reviewer.strip()
    if not clean_reviewer:
        raise ValueError("reviewer must be a non-empty string.")
    clean_note = note.strip()

    resolved_out = Path(out_dir).resolve()
    resolved_contracts = (
        Path(contracts_dir).resolve() if contracts_dir is not None else _default_contracts_dir()
    )
    rca_path = resolved_out / "rca.json"
    trace_path = resolved_out / "trace.json"
    if not rca_path.exists():
        raise FileNotFoundError(f"Approval package not found: '{rca_path}'.")
    if not trace_path.exists():
        raise FileNotFoundError(f"Reasoning trace not found: '{trace_path}'.")

    rca = json.loads(rca_path.read_text(encoding="utf-8"))
    trace = json.loads(trace_path.read_text(encoding="utf-8"))
    gate = rca.setdefault("approval_gate", {})
    prior_log: list[dict[str, Any]] = list(gate.get("approval_decisions_log") or [])
    current_rev = int(gate.get("package_revision", 1))
    decided_at = _utc_now_iso(fixed_timestamp)

    writer = OutputWriter(resolved_out, forbidden_roots=_default_forbidden_roots())

    if decision in {"approve", "reject"}:
        resulting_status = (
            "approved_by_human_pending_manual_execution"
            if decision == "approve"
            else "rejected_by_human"
        )
        entry = {
            "revision": current_rev,
            "decision": decision,
            "reviewer": clean_reviewer,
            "decided_at": decided_at,
            "note": clean_note,
            "resulting_status": resulting_status,
            "changes_applied": False,
        }
        prior_log.append(entry)
        gate["status"] = resulting_status
        gate["changes_applied"] = False
        gate["reviewer_notes"] = clean_note or None
        gate["package_revision"] = current_rev
        gate["approval_decisions_log"] = prior_log

        trace["steps"].append(
            {
                "step_index": len(trace["steps"]),
                "timestamp": decided_at,
                "phase": "prepare_approval_package",
                "actor": "human_reviewer",
                "model": None,
                "event_type": "human_review_decision",
                "summary": (
                    f"Human reviewer '{clean_reviewer}' recorded decision '{decision}' "
                    f"on revision {current_rev} (changes_applied=false). Note: {clean_note or '(none)'}"
                ),
            }
        )
        trace["totals"]["step_count"] = len(trace["steps"])

        validate_with_schema_file(rca, resolved_contracts / "rca_report.schema.json")
        validate_with_schema_file(trace, resolved_contracts / "reasoning_trace.schema.json")

        writer.write_json("rca.json", rca)
        writer.write_json("trace.json", trace)
        return {
            "status": "ok",
            "decision": decision,
            "reviewer": clean_reviewer,
            "package_revision": current_rev,
            "approval_status": resulting_status,
            "changes_applied": False,
            "decisions_count": len(prior_log),
        }

    # decision == "request_more_investigation"
    if bundle_path is None:
        raise ValueError(
            "bundle_path (--bundle) is required when decision is 'request_more_investigation'."
        )
    send_back_entry = {
        "revision": current_rev,
        "decision": "request_more_investigation",
        "reviewer": clean_reviewer,
        "decided_at": decided_at,
        "note": clean_note,
        "resulting_status": "sent_back_for_more_investigation",
        "changes_applied": False,
    }
    prior_log.append(send_back_entry)
    next_rev = current_rev + 1

    # Lazy import avoids circular dependency with cli.execute_bundle.
    from src.agent.cli import execute_bundle

    new_result = execute_bundle(
        bundle_path=bundle_path,
        out_dir=resolved_out,
        contracts_dir=resolved_contracts,
        fixed_timestamp=fixed_timestamp,
        execution_mode=execution_mode,
        human_review_note=clean_note or "Reviewer requested deeper investigation.",
        package_revision=next_rev,
        prior_decisions_log=prior_log,
    )
    new_gate = new_result.rca_report["approval_gate"]
    return {
        "status": "ok",
        "decision": "request_more_investigation",
        "reviewer": clean_reviewer,
        "package_revision": new_gate["package_revision"],
        "approval_status": new_gate["status"],
        "changes_applied": False,
        "decisions_count": len(new_gate["approval_decisions_log"]),
        "loop_back_count": new_result.rca_report["investigation"]["loop_back_count"],
    }
