"""Cross-platform Round 2 batch runner for practice incident bundles.

Generates schema-validated Level 02 approval packages (rca.json, summary.md, trace.json,
usage_summary.json, approval_package.html, and proposed_fix.patch where applicable),
validates the aggregate usage_summary.json against contracts/batch_usage_ledger.schema.json,
and writes an offline artifacts/index.html linking every package.

Usage:
    python scripts/run_round2.py --mode offline --fixed-timestamp 2026-12-27T00:00:00Z
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import html
import json
from pathlib import Path
import sys
from typing import Any, Sequence

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.agent.approval_gate import default_forbidden_output_roots
from src.agent.cli import execute_bundle
from src.agent.schema_validator import validate_with_schema_file
from src.gateway.output_writer import OutputWriter


def _render_index_html(batch_summary: dict[str, Any]) -> str:
    rows = []
    for b in batch_summary["bundles"]:
        bid = html.escape(str(b["bundle_id"]))
        rows.append(
            f"<tr>"
            f"<td><a href='{bid}/approval_package.html'><code>{bid}</code></a></td>"
            f"<td><code>{html.escape(str(b['failure_class']))}</code></td>"
            f"<td><code>{html.escape(str(b['first_affected_component']))}</code></td>"
            f"<td><code>{html.escape(str(b['verdict']))}</code></td>"
            f"<td>{float(b['confidence_score']):.2f} ({html.escape(str(b['confidence_level']))})</td>"
            f"<td><code>{html.escape(str(b['remediation_action_type']))}</code></td>"
            f"<td>{int(b['total_tokens'])}</td>"
            f"<td>{float(b['wall_clock_seconds']):.2f}s</td>"
            f"</tr>"
        )
    tot = batch_summary["totals"]
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>SHAASTRA 2027 — Approval Packages Index</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #fafaf9; color: #18181b; margin: 0; padding: 28px; }}
  .wrap {{ max-width: 1120px; margin: 0 auto; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e4e4e7; font-size: 0.9rem; }}
  th, td {{ text-align: left; padding: 9px 10px; border-bottom: 1px solid #e4e4e7; }}
  th {{ background: #f4f4f5; }}
  code {{ font-family: ui-monospace, monospace; font-size: 0.84rem; }}
  a {{ color: #0f766e; text-decoration: none; font-weight: 600; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>SHAASTRA 2027 — Practice Incident Approval Packages</h1>
  <p>Mode: <code>{html.escape(str(batch_summary['execution_mode']))}</code> · Bundles: <strong>{int(batch_summary['bundle_count'])}</strong> ·
  Tokens: <strong>{int(tot['total_tokens'])}</strong> · Tool Calls: <strong>{int(tot['tool_call_count'])}</strong> ·
  Blocked Writes: <strong>{int(tot['blocked_write_attempts'])}</strong> · Redactions: <strong>{int(tot['redactions_applied'])}</strong></p>
  <table>
    <thead><tr><th>Bundle</th><th>Failure Class</th><th>Root</th><th>Verdict</th><th>Confidence</th><th>Action</th><th>Tokens</th><th>Time</th></tr></thead>
    <tbody>{"".join(rows)}</tbody>
  </table>
</div>
</body>
</html>
"""


def run_batch(
    *,
    bundles_dir: Path,
    out_root: Path,
    mode: str = "offline",
    fixed_timestamp: str | None = None,
) -> dict[str, Any]:
    bundle_files = sorted(bundles_dir.glob("*.json"))
    if not bundle_files:
        raise FileNotFoundError(f"No incident bundles found in '{bundles_dir}'.")

    entries: list[dict[str, Any]] = []
    tot_llm_calls = 0
    tot_in = 0
    tot_out = 0
    tot_tok = 0
    tot_tools = 0
    tot_loops = 0
    tot_wall = 0.0
    tot_red = 0
    tot_blocked = 0
    tot_inj = 0

    for bundle_file in bundle_files:
        raw_meta = json.loads(bundle_file.read_text(encoding="utf-8"))
        bundle_id = str(raw_meta["bundle_id"])
        pkg_dir = out_root / bundle_id
        res = execute_bundle(
            bundle_path=bundle_file,
            out_dir=pkg_dir,
            execution_mode=mode,
            fixed_timestamp=fixed_timestamp,
        )
        rca = res.rca_report
        usage = res.usage_ledger
        u_tot = usage["totals"]
        det = rca["detection"]
        diag = rca["diagnosis"]
        rem = rca["remediation"]
        sec = rca["security_and_guardrails"]

        tot_llm_calls += len(usage.get("llm_calls") or [])
        tot_in += int(u_tot["input_tokens"])
        tot_out += int(u_tot["output_tokens"])
        tot_tok += int(u_tot["total_tokens"])
        tot_tools += int(u_tot["tool_call_count"])
        tot_loops += int(rca["investigation"]["loop_back_count"])
        wall_sec = float(
            u_tot.get("wall_clock_seconds")
            or (usage.get("timing") or {}).get("wall_clock_seconds")
            or 0.0
        )
        tot_wall += wall_sec
        tot_red += int(sec["redactions_applied"])
        tot_blocked += int(sec["blocked_write_attempts"])
        tot_inj += len(sec["untrusted_injection_flags"])

        entries.append(
            {
                "bundle_id": bundle_id,
                "outcome_stage": rca["outcome_stage"],
                "is_real_incident": bool(det["is_real_incident"]),
                "failure_class": str(det["failure_class"]),
                "first_affected_component": str(det["first_affected_component"]),
                "verdict": str(diag["verdict"]),
                "confidence_score": float(diag["confidence"]["score"]),
                "confidence_level": str(diag["confidence"]["level"]),
                "remediation_action_type": str(rem["action_type"]),
                "changes_applied": False,
                "tool_call_count": int(u_tot["tool_call_count"]),
                "total_tokens": int(u_tot["total_tokens"]),
                "wall_clock_seconds": round(wall_sec, 4),
                "redactions_applied": int(sec["redactions_applied"]),
                "injection_flags_raised": len(sec["untrusted_injection_flags"]),
            }
        )

    batch_summary: dict[str, Any] = {
        "schema_version": "1.0.0",
        "generated_at": fixed_timestamp or datetime.now(timezone.utc).isoformat(),
        "execution_mode": mode,
        "bundle_count": len(entries),
        "totals": {
            "llm_call_count": tot_llm_calls,
            "input_tokens": tot_in,
            "output_tokens": tot_out,
            "total_tokens": tot_tok,
            "tool_call_count": tot_tools,
            "loop_back_count": tot_loops,
            "wall_clock_seconds": round(tot_wall, 4),
            "redactions_applied": tot_red,
            "blocked_write_attempts": tot_blocked,
            "injection_flags_raised": tot_inj,
        },
        "bundles": entries,
    }

    validate_with_schema_file(
        batch_summary,
        REPO_ROOT / "contracts" / "batch_usage_ledger.schema.json",
    )

    writer = OutputWriter(out_root, forbidden_roots=default_forbidden_output_roots(REPO_ROOT))
    writer.write_json("usage_summary.json", batch_summary)
    writer.write_text("index.html", _render_index_html(batch_summary))
    return batch_summary


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Round 2 approval-package batch over practice incidents.")
    parser.add_argument("--bundles-dir", default=str(REPO_ROOT / "fixtures" / "incidents"))
    parser.add_argument("--out-dir", default=str(REPO_ROOT / "artifacts"))
    parser.add_argument("--mode", choices=["auto", "llm", "offline"], default="offline")
    parser.add_argument("--fixed-timestamp", default="2026-12-27T00:00:00Z")
    args = parser.parse_args(argv)

    summary = run_batch(
        bundles_dir=Path(args.bundles_dir),
        out_root=Path(args.out_dir),
        mode=args.mode,
        fixed_timestamp=args.fixed_timestamp,
    )
    print(
        f"Generated {summary['bundle_count']} Level 02 approval packages in '{args.out_dir}' "
        f"(mode={summary['execution_mode']}, tokens={summary['totals']['total_tokens']}, "
        f"tools={summary['totals']['tool_call_count']}, redactions={summary['totals']['redactions_applied']}, "
        f"injections={summary['totals']['injection_flags_raised']})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
