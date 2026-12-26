"""Deterministic Level 01 CLI emitting schema-validated RCA, trace, usage, and summary artifacts.

Usage:
    python -m src.agent.cli --bundle path/to/bundle.json --out path/to/out_dir
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from src.agent.llm import LLMClient
from src.agent.orchestrator import IncidentOrchestrator, OrchestratorResult, RunConfig
from src.agent.schema_validator import ContractValidationError, validate_with_schema_file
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
) -> OrchestratorResult:
    """Run Level 01 RCA on a bundle file, validate all JSON contracts, and emit the 4 outputs."""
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
        from dataclasses import replace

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

    result = orchestrator.run(raw_bundle, bundle_base_dir=resolved_bundle.parent)

    # Validate all three emitted JSON artifacts against their contracts before writing.
    validate_with_schema_file(result.rca_report, resolved_contracts / "rca_report.schema.json")
    validate_with_schema_file(result.reasoning_trace, resolved_contracts / "reasoning_trace.schema.json")
    validate_with_schema_file(result.usage_ledger, resolved_contracts / "usage_ledger.schema.json")

    # Emit the 4 Level 01 artifacts (outside read-only tool scope).
    resolved_out.mkdir(parents=True, exist_ok=True)
    (resolved_out / "rca.json").write_text(
        json.dumps(result.rca_report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    (resolved_out / "summary.md").write_text(
        result.summary_markdown,
        encoding="utf-8",
    )
    (resolved_out / "trace.json").write_text(
        json.dumps(result.reasoning_trace, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    (resolved_out / "usage_summary.json").write_text(
        json.dumps(result.usage_ledger, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return result


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shaastra-level1-rca",
        description="Run the deterministic Level 01 Incident Intelligence Agent (Observe -> Detect -> Investigate -> Diagnose).",
    )
    parser.add_argument(
        "--bundle",
        required=True,
        help="Path to the input incident bundle JSON file.",
    )
    parser.add_argument(
        "--out",
        required=True,
        help="Output directory where rca.json, summary.md, trace.json, and usage_summary.json are written.",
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


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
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
        print(f"ERROR: Level 01 execution failed: {exc}", file=sys.stderr)
        return 1

    det = result.rca_report["detection"]
    conf = result.rca_report["diagnosis"]["confidence"]
    sec = result.rca_report["security_and_guardrails"]
    out_dir = Path(args.out).resolve()
    print(
        json.dumps(
            {
                "status": "ok",
                "bundle_id": result.rca_report["bundle_id"],
                "report_id": result.rca_report["report_id"],
                "is_real_incident": det["is_real_incident"],
                "failure_class": det["failure_class"],
                "severity": det["severity"],
                "first_affected_component": det["first_affected_component"],
                "confidence": conf["level"],
                "confidence_score": conf["score"],
                "loop_backs": result.rca_report["investigation"]["loop_back_count"],
                "redactions_applied": sec["redactions_applied"],
                "untrusted_injection_flags": len(sec["untrusted_injection_flags"]),
                "artifacts": {
                    "rca": str(out_dir / "rca.json"),
                    "summary": str(out_dir / "summary.md"),
                    "trace": str(out_dir / "trace.json"),
                    "usage_summary": str(out_dir / "usage_summary.json"),
                },
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
