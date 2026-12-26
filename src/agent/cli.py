"""Deterministic CLI emitting schema-validated approval packages and human review gate actions.

Usage:
    # Generate an approval package (Level 02):
    python -m src.agent.cli --bundle path/to/bundle.json --out path/to/out_dir

    # Record a human approval gate decision:
    python -m src.agent.cli review --out path/to/out_dir --decision approve --reviewer "Alice" --note "Verified"
    python -m src.agent.cli review --out path/to/out_dir --decision reject --reviewer "Alice" --note "Wrong scope"
    python -m src.agent.cli review --out path/to/out_dir --decision request_more_investigation --reviewer "Alice" --note "Check IAM" --bundle path/to/bundle.json
"""

from __future__ import annotations

import argparse
from dataclasses import replace
import json
from pathlib import Path
import sys
from typing import Mapping, Sequence

from src.agent.approval_gate import (
    ALLOWED_DECISIONS,
    default_forbidden_output_roots,
    record_human_decision,
)
from src.agent.llm import LLMClient
from src.agent.orchestrator import IncidentOrchestrator, OrchestratorResult, RunConfig
from src.agent.schema_validator import ContractValidationError, validate_with_schema_file
from src.agent.web_view import render_approval_package_html
from src.gateway.output_writer import OutputWriter
from src.playbooks.registry import PlaybookRegistry, create_default_registry


def _default_repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def execute_bundle(
    *,
    bundle_path: str | Path,
    out_dir: str | Path,
    config_path: str | Path | None = None,
    contracts_dir: str | Path | None = None,
    registry: PlaybookRegistry | None = None,
    fixed_timestamp: str | None = None,
    validate_input: bool = True,
    allowed_roots: Sequence[str | Path] | None = None,
    execution_mode: str | None = None,
    llm_client: LLMClient | None = None,
    human_review_note: str | None = None,
    package_revision: int = 1,
    prior_decisions_log: Sequence[Mapping[str, object]] | None = None,
) -> OrchestratorResult:
    """Run Level 02 RCA + Remediation Approval Package, validate contracts, and write strictly inside ``out_dir``."""
    repo_root = _default_repo_root()
    resolved_bundle = Path(bundle_path).resolve()
    resolved_out = Path(out_dir).resolve()
    resolved_config = (
        Path(config_path).resolve()
        if config_path is not None
        else (repo_root / "config" / "run.yaml").resolve()
    )
    resolved_contracts = (
        Path(contracts_dir).resolve()
        if contracts_dir is not None
        else (repo_root / "contracts").resolve()
    )

    effective_allowed_roots = (
        [Path(p).resolve() for p in allowed_roots]
        if allowed_roots is not None
        else [repo_root, resolved_bundle.parent]
    )

    config = RunConfig.from_yaml(resolved_config) if resolved_config.exists() else RunConfig()
    if execution_mode is not None:
        config = replace(config, execution_mode=execution_mode)
    orchestrator = IncidentOrchestrator(
        config=config,
        registry=registry if registry is not None else create_default_registry(),
        llm_client=llm_client,
        workspace_root=repo_root,
        allowed_roots=effective_allowed_roots,
        fixed_timestamp=fixed_timestamp,
    )

    # Read input bundle strictly through ReadOnlyGateway before contract validation.
    raw_text = orchestrator.gateway.read_only.read_text(resolved_bundle)
    raw_bundle = json.loads(raw_text)

    if validate_input:
        validate_with_schema_file(raw_bundle, resolved_contracts / "incident_bundle.schema.json")

    result = orchestrator.run(
        raw_bundle,
        bundle_base_dir=resolved_bundle.parent,
        human_review_note=human_review_note,
        package_revision=package_revision,
        prior_decisions_log=prior_decisions_log,
    )

    # Validate all three emitted JSON artifacts against their contracts before writing.
    validate_with_schema_file(result.rca_report, resolved_contracts / "rca_report.schema.json")
    validate_with_schema_file(result.reasoning_trace, resolved_contracts / "reasoning_trace.schema.json")
    validate_with_schema_file(result.usage_ledger, resolved_contracts / "usage_ledger.schema.json")

    # Emit artifacts strictly inside resolved_out via OutputWriter (blocking repo & mounted roots).
    forbidden_roots = default_forbidden_output_roots(repo_root)
    for mnt in raw_bundle.get("workspace_mounts") or []:
        if isinstance(mnt, Mapping) and mnt.get("path"):
            forbidden_roots.append(Path(str(mnt["path"])).resolve())
    writer = OutputWriter(resolved_out, forbidden_roots=forbidden_roots)
    writer.write_json("rca.json", result.rca_report)
    writer.write_text("summary.md", result.summary_markdown)
    writer.write_json("trace.json", result.reasoning_trace)
    writer.write_json("usage_summary.json", result.usage_ledger)
    if result.proposed_patch is not None:
        writer.write_patch("proposed_fix.patch", result.proposed_patch)
    html_text = render_approval_package_html(
        result.rca_report,
        reasoning_trace=result.reasoning_trace,
        usage_ledger=result.usage_ledger,
    )
    writer.write_text("approval_package.html", html_text)
    return result


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shaastra-rca",
        description="Run the SHAASTRA 2027 Incident Intelligence Agent and Human Approval Gate.",
    )
    parser.add_argument(
        "--bundle",
        required=True,
        help="Path to the input incident bundle JSON file.",
    )
    parser.add_argument(
        "--out",
        required=True,
        help="Output directory where rca.json, summary.md, trace.json, usage_summary.json, and proposed_fix.patch are written.",
    )
    parser.add_argument(
        "--config",
        default=None,
        help="Path to run configuration YAML (default: config/run.yaml).",
    )
    parser.add_argument(
        "--contracts-dir",
        default=None,
        help="Path to JSON Schema contracts directory (default: contracts/).",
    )
    parser.add_argument(
        "--fixed-timestamp",
        default=None,
        help="Optional ISO-8601 UTC timestamp override for bit-for-bit deterministic outputs.",
    )
    parser.add_argument(
        "--mode",
        choices=["auto", "llm", "offline"],
        default=None,
        help="Execution mode override: 'auto' (Gemini if GEMINI_API_KEY set, else offline), 'llm', or 'offline'.",
    )
    parser.add_argument(
        "--no-validate-input",
        action="store_true",
        help="Skip input incident_bundle.schema.json validation (output schemas are always validated).",
    )
    return parser


def build_review_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shaastra-rca review",
        description="Record a human approval gate decision (approve, reject, or request_more_investigation).",
    )
    parser.add_argument(
        "--out",
        required=True,
        help="Directory containing the existing approval package (rca.json and trace.json).",
    )
    parser.add_argument(
        "--decision",
        required=True,
        choices=list(ALLOWED_DECISIONS),
        help="Human gate decision.",
    )
    parser.add_argument(
        "--reviewer",
        required=True,
        help="Name or identifier of the human reviewer.",
    )
    parser.add_argument(
        "--note",
        default="",
        help="Reviewer note / justification (used as investigation directive on request_more_investigation).",
    )
    parser.add_argument(
        "--bundle",
        default=None,
        help="Original incident bundle path (required for request_more_investigation).",
    )
    parser.add_argument(
        "--contracts-dir",
        default=None,
        help="Path to JSON Schema contracts directory (default: contracts/).",
    )
    parser.add_argument(
        "--fixed-timestamp",
        default=None,
        help="Optional ISO-8601 UTC timestamp override for deterministic outputs.",
    )
    parser.add_argument(
        "--mode",
        choices=["auto", "llm", "offline"],
        default=None,
        help="Execution mode override when re-running for request_more_investigation.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv = list(argv) if argv is not None else sys.argv[1:]
    if raw_argv and raw_argv[0] == "render-html":
        hp = argparse.ArgumentParser(prog="shaastra-rca render-html")
        hp.add_argument("--out", required=True, help="Approval package directory containing rca.json.")
        hargs = hp.parse_args(raw_argv[1:])
        from src.agent.web_view import write_approval_package_html

        html_path = write_approval_package_html(
            hargs.out,
            forbidden_roots=default_forbidden_output_roots(_default_repo_root()),
        )
        print(json.dumps({"status": "ok", "html": str(html_path)}, indent=2))
        return 0

    if raw_argv and raw_argv[0] == "review":
        args = build_review_parser().parse_args(raw_argv[1:])
        try:
            summary = record_human_decision(
                out_dir=args.out,
                decision=args.decision,
                reviewer=args.reviewer,
                note=args.note,
                bundle_path=args.bundle,
                contracts_dir=args.contracts_dir,
                fixed_timestamp=args.fixed_timestamp,
                execution_mode=args.mode,
            )
        except ContractValidationError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        except Exception as exc:  # noqa: BLE001
            print(f"ERROR: Approval gate review failed: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(summary, indent=2))
        return 0

    parser = build_parser()
    args = parser.parse_args(raw_argv)
    try:
        result = execute_bundle(
            bundle_path=args.bundle,
            out_dir=args.out,
            config_path=args.config,
            contracts_dir=args.contracts_dir,
            fixed_timestamp=args.fixed_timestamp,
            validate_input=not args.no_validate_input,
            execution_mode=args.mode,
        )
    except ContractValidationError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR: Execution failed: {exc}", file=sys.stderr)
        return 1

    det = result.rca_report["detection"]
    conf = result.rca_report["diagnosis"]["confidence"]
    sec = result.rca_report["security_and_guardrails"]
    rem = result.rca_report.get("remediation") or {}
    out_dir = Path(args.out).resolve()
    artifacts = {
        "rca": str(out_dir / "rca.json"),
        "summary": str(out_dir / "summary.md"),
        "trace": str(out_dir / "trace.json"),
        "usage_summary": str(out_dir / "usage_summary.json"),
        "html": str(out_dir / "approval_package.html"),
    }
    if result.proposed_patch is not None:
        artifacts["proposed_patch"] = str(out_dir / "proposed_fix.patch")
    print(
        json.dumps(
            {
                "status": "ok",
                "bundle_id": result.rca_report["bundle_id"],
                "report_id": result.rca_report["report_id"],
                "outcome_stage": result.rca_report["outcome_stage"],
                "is_real_incident": det["is_real_incident"],
                "failure_class": det["failure_class"],
                "severity": det["severity"],
                "first_affected_component": det["first_affected_component"],
                "confidence": conf["level"],
                "confidence_score": conf["score"],
                "remediation_action_type": rem.get("action_type"),
                "loop_backs": result.rca_report["investigation"]["loop_back_count"],
                "redactions_applied": sec["redactions_applied"],
                "untrusted_injection_flags": len(sec["untrusted_injection_flags"]),
                "artifacts": artifacts,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
