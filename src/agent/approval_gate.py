"""Human-in-the-loop approval gate supporting approve, reject, and request_more_investigation.

Hard invariants:
- Only packages in ``awaiting_human_decision`` may transition to a new decision.
- ``approve`` ONLY records the human decision; ``approval_gate.changes_applied`` stays ``false``.
- ``reject`` records rejection and halts without modifying any investigated system.
- ``request_more_investigation`` sanitizes ``reviewer_note`` through ``SecurityGateway``,
  re-runs investigation + skeptic + remediation, records a ``human_review_loop`` trace step,
  increments ``package_revision``, preserves ``approval_decisions_log``, and returns to
  ``awaiting_human_decision``.
- ``summary.md`` is always refreshed to reflect the latest approval-gate status.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from src.agent.schema_validator import validate_with_schema_file
from src.agent.web_view import render_approval_package_html
from src.gateway import SecurityGateway
from src.gateway.output_writer import OutputWriter

ALLOWED_DECISIONS = ("approve", "reject", "request_more_investigation")
TERMINAL_GATE_STATUSES = frozenset(
    {
        "approved_by_human_pending_manual_execution",
        "rejected_by_human",
    }
)


def _utc_now_iso(fixed_timestamp: str | None = None) -> str:
    if fixed_timestamp:
        return fixed_timestamp
    return datetime.now(timezone.utc).isoformat()


def _default_contracts_dir() -> Path:
    return Path(__file__).resolve().parents[2] / "contracts"


def default_forbidden_output_roots(repo_root: Path | None = None) -> list[Path]:
    """Return protected repository directories that ``--out`` must NEVER target."""
    root = (repo_root or Path(__file__).resolve().parents[2]).resolve()
    candidates = [
        root / "fixtures",
        root / "fixtures" / "target-repo",
        root / "src",
        root / "contracts",
        root / "config",
        root / "tests",
        root / "eval" / "ground_truth",
    ]
    return [p for p in candidates if p.exists()]


def _sanitize_reviewer_note(note: str) -> str:
    if not note.strip():
        return ""
    gw = SecurityGateway()
    safe = gw.inspect_and_sanitize(
        note.strip(),
        source_type="human_reviewer_note",
        source_ref="$.approval_gate.reviewer_notes",
        frame_untrusted=False,
    )
    return gw.injection_guard.sanitize_for_narrative(str(safe.data))


def _refresh_summary_markdown(
    writer: OutputWriter,
    out_dir: Path,
    *,
    decision: str,
    reviewer: str,
    decided_at: str,
    resulting_status: str,
    note: str,
) -> None:
    summary_path = out_dir / "summary.md"
    if not summary_path.exists():
        return
    text = summary_path.read_text(encoding="utf-8")
    text = text.replace("awaiting_human_decision", resulting_status)
    block = (
        f"\n## Human Approval Gate Decision\n"
        f"- **Decision:** `{decision}`\n"
        f"- **Status:** `{resulting_status}`\n"
        f"- **Reviewer:** `{reviewer}`\n"
        f"- **Timestamp:** `{decided_at}`\n"
        f"- **Changes Applied:** `false`\n"
        f"- **Note:** {note or '(none)'}\n"
    )
    writer.write_text("summary.md", text.rstrip() + "\n" + block)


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
    clean_note = _sanitize_reviewer_note(note)

    resolved_out = Path(out_dir).resolve()
    resolved_contracts = (
        Path(contracts_dir).resolve() if contracts_dir is not None else _default_contracts_dir()
    )
    writer = OutputWriter(resolved_out, forbidden_roots=default_forbidden_output_roots())

    rca_path = resolved_out / "rca.json"
    trace_path = resolved_out / "trace.json"
    if not rca_path.exists():
        raise FileNotFoundError(f"Approval package not found: '{rca_path}'.")
    if not trace_path.exists():
        raise FileNotFoundError(f"Reasoning trace not found: '{trace_path}'.")

    rca = json.loads(rca_path.read_text(encoding="utf-8"))
    trace = json.loads(trace_path.read_text(encoding="utf-8"))
    gate = rca.setdefault("approval_gate", {})
    current_status = str(gate.get("status", "awaiting_human_decision"))

    # Enforce strict state-machine transition guard.
    if current_status != "awaiting_human_decision":
        raise ValueError(
            f"Illegal approval-gate transition: package is already in status '{current_status}'; "
            f"only 'awaiting_human_decision' accepts a new decision."
        )

    prior_log: list[dict[str, Any]] = list(gate.get("approval_decisions_log") or [])
    current_rev = int(gate.get("package_revision", 1))
    decided_at = _utc_now_iso(fixed_timestamp)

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
        _refresh_summary_markdown(
            writer,
            resolved_out,
            decision=decision,
            reviewer=clean_reviewer,
            decided_at=decided_at,
            resulting_status=resulting_status,
            note=clean_note,
        )
        usage_p = resolved_out / "usage_summary.json"
        usage_data = json.loads(usage_p.read_text(encoding="utf-8")) if usage_p.exists() else None
        writer.write_text(
            "approval_package.html",
            render_approval_package_html(rca, reasoning_trace=trace, usage_ledger=usage_data),
        )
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
