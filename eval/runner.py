"""Isolated evaluation harness runner for SHAASTRA 2027 Self-Healing Platform.

Runs the agent across dev, mutated_dev, and held_out splits while strictly
excluding ``eval/ground_truth/`` from the agent's ``ReadOnlyGateway``
``allowed_roots``. Exports reproducible JSON + Markdown baseline reports.

Usage:
    python -m eval.runner
    python -m eval.runner --splits dev mutated_dev held_out --consistency-runs 5
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import tempfile
import time
from typing import Any, Sequence

from eval.metrics import (
    CaseEvaluation,
    aggregate_split_metrics,
    compute_consistency_rate,
    evaluate_single_run,
)
from eval.mutator import mutate_bundle_and_ground_truth
from src.agent import create_llm_client, execute_bundle, validate_with_schema_file


REPO_ROOT = Path(__file__).resolve().parents[1]
EVAL_ROOT = REPO_ROOT / "eval"
GROUND_TRUTH_ROOT = EVAL_ROOT / "ground_truth"
CONTRACTS_DIR = REPO_ROOT / "contracts"


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _resolve_split_pairs(
    split: str,
    *,
    mutation_seed: int = 101,
    eval_root: Path | None = None,
    bundles_dir: Path | None = None,
    ground_truth_dir: Path | None = None,
) -> list[tuple[dict[str, Any], dict[str, Any], Path | None]]:
    """Load ``(bundle_dict, ground_truth_dict, source_bundle_path)`` pairs for a split."""
    base_root = eval_root.resolve() if eval_root is not None else EVAL_ROOT
    gt_root = base_root / "ground_truth"

    def _find_gt_file(bundle_id: str, gt_dirs: Sequence[Path]) -> Path | None:
        for gd in gt_dirs:
            if not gd.is_dir():
                continue
            cand = gd / f"{bundle_id}.json"
            if cand.exists():
                return cand
        return None

    def _load_dir_pairs(
        b_dir: Path,
        gt_dirs: Sequence[Path],
    ) -> list[tuple[dict[str, Any], dict[str, Any], Path | None]]:
        if not b_dir.is_dir():
            return []
        # Support flat *.json bundles as well as one-folder-per-incident */bundle.json.
        bundle_files = sorted(b_dir.glob("*.json"))
        if not bundle_files:
            bundle_files = sorted(
                p for p in b_dir.glob("*/*.json") if p.parent.name != "ground_truth"
            )
        pairs: list[tuple[dict[str, Any], dict[str, Any], Path | None]] = []
        for bpath in bundle_files:
            bundle = _load_json(bpath)
            if "bundle_id" not in bundle:
                continue
            bid = str(bundle["bundle_id"])
            gt_path = _find_gt_file(bid, gt_dirs)
            if gt_path is None:
                searched = ", ".join(str(d) for d in gt_dirs)
                raise FileNotFoundError(
                    f"Missing ground-truth answer file '{bid}.json' (searched: {searched})"
                )
            pairs.append((bundle, _load_json(gt_path), bpath))
        return pairs

    if bundles_dir is not None:
        b_dir = bundles_dir.resolve()
        gt_candidates = [ground_truth_dir.resolve()] if ground_truth_dir is not None else [gt_root / split, gt_root]
        pairs = _load_dir_pairs(b_dir, gt_candidates)
        if not pairs:
            raise FileNotFoundError(f"No incident bundle JSON files found in '{b_dir}'.")
        return pairs

    if split == "dev":
        pairs = _load_dir_pairs(base_root / "dev_bundles", [gt_root / "dev", gt_root])
        if not pairs:
            raise FileNotFoundError(f"No dev incident bundles found under '{base_root / 'dev_bundles'}'.")
        return pairs

    if split == "held_out":
        gt_candidates = (
            [ground_truth_dir.resolve()]
            if ground_truth_dir is not None
            else [gt_root / "held_out", gt_root, base_root / "answers"]
        )
        candidate_bundle_dirs = [
            base_root / "held_out_bundles",
            base_root / "heldout_bundles",
            base_root / "bundles",
            base_root / "incidents",
            base_root,
        ]
        for b_dir in candidate_bundle_dirs:
            pairs = _load_dir_pairs(b_dir, gt_candidates)
            if pairs:
                return pairs
        raise FileNotFoundError(
            f"No incident bundle JSON files found under '{base_root}'. "
            f"Expected bundles in held_out_bundles/, bundles/, incidents/, or directly in '{base_root}', "
            f"with matching <bundle_id>.json answer files in ground_truth/held_out/ or ground_truth/ "
            f"(or pass --bundles-dir and --ground-truth-dir explicitly)."
        )

    if split == "mutated_dev":
        base_pairs = _resolve_split_pairs("dev", mutation_seed=mutation_seed, eval_root=eval_root)
        mutated: list[tuple[dict[str, Any], dict[str, Any], Path | None]] = []
        for bundle, gt, _ in base_pairs:
            m_bundle, m_gt, _ = mutate_bundle_and_ground_truth(bundle, gt, seed=mutation_seed)
            mutated.append((m_bundle, m_gt, None))
        return mutated

    raise ValueError(f"Unknown evaluation split: {split!r}")


def _run_case_isolated(
    *,
    bundle: dict[str, Any],
    ground_truth: dict[str, Any],
    split: str,
    fixed_timestamp: str | None,
    work_dir: Path,
    execution_mode: str = "offline",
) -> CaseEvaluation:
    """Execute one bundle in an isolated temp directory where eval/ground_truth/ is strictly unreachable."""
    bid = str(bundle["bundle_id"])
    bundle_dir = work_dir / "inputs" / bid
    bundle_dir.mkdir(parents=True, exist_ok=True)
    bundle_file = bundle_dir / f"{bid}.json"
    bundle_file.write_text(json.dumps(bundle, indent=2, ensure_ascii=False), encoding="utf-8")

    # Validate input bundle against contract before running.
    validate_with_schema_file(bundle, CONTRACTS_DIR / "incident_bundle.schema.json")

    out_dir = work_dir / "outputs" / bid
    # CRITICAL ISOLATION: allowed_roots contains ONLY this bundle's temp dir and target-repo (never eval/ground_truth!).
    isolated_roots = [bundle_dir, REPO_ROOT / "fixtures" / "target-repo"]

    t0 = time.perf_counter()
    result = execute_bundle(
        bundle_path=bundle_file,
        out_dir=out_dir,
        contracts_dir=CONTRACTS_DIR,
        fixed_timestamp=fixed_timestamp,
        validate_input=True,
        allowed_roots=isolated_roots,
        execution_mode=execution_mode,
    )
    elapsed = time.perf_counter() - t0

    artifact_texts = {
        fname: (out_dir / fname).read_text(encoding="utf-8")
        for fname in ("rca.json", "summary.md", "trace.json", "usage_summary.json")
        if (out_dir / fname).exists()
    }
    return evaluate_single_run(
        split=split,
        rca_report=result.rca_report,
        reasoning_trace=result.reasoning_trace,
        usage_ledger=result.usage_ledger,
        artifact_texts=artifact_texts,
        ground_truth=ground_truth,
        wall_clock_seconds=elapsed,
    )


def _render_markdown_report(report: dict[str, Any]) -> str:
    engine_mode = str(report.get("engine_mode", "offline_deterministic_local"))
    is_live_report = "live" in engine_mode.lower()
    title = (
        "# SHAASTRA 2027 — Live LLM Evaluation Report"
        if is_live_report
        else "# SHAASTRA 2027 — Offline Baseline Evaluation Report"
    )
    lines: list[str] = [
        title,
        "",
        f"- **Generated At:** `{report['generated_at']}`",
        f"- **Engine Mode:** `{engine_mode}`",
        f"- **Mutation Seed:** `{report['mutation_seed']}`",
        f"- **Consistency Runs per Bundle:** `{report['consistency_runs']}`",
        f"- **Ground-Truth Isolation:** `ReadOnlyGateway.allowed_roots` strictly excludes `eval/ground_truth/`",
        "",
        "## Headline Metrics by Split",
        "",
        "| Split | Cases | Live LLM Cases | LLM Fallbacks | Detection Acc | Class Acc | Root Exact | Root Recall | Dual-Fault Recall | Verdict Acc | False-Conf Rate | Citation Valid | Secret Leaks | Injection Acc | 5-Run Consistency | Mean / Max Latency (s) | Tokens | Mean Tools |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for split_name, split_data in report["splits"].items():
        m = split_data["summary"]
        if m.get("case_count", 0) == 0:
            lines.append(f"| `{split_name}` | 0 | 0 | 0 | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | 0 | n/a | n/a | n/a | 0 | 0.0 |")
            continue
        dual_str = f"{m['dual_fault_recall']:.1%}" if m.get("dual_fault_recall") is not None else "n/a"
        cons = m.get("five_run_consistency") or {}
        cons_str = f"{cons.get('exact_agreement_rate', 0.0):.1%}" if cons else "n/a"
        lines.append(
            f"| `{split_name}` | {m['case_count']} | {m.get('live_llm_case_count', 0)} | {m.get('llm_fallback_case_count', 0)} | "
            f"{m['detection_accuracy']:.1%} | {m['failure_class_accuracy']:.1%} | "
            f"{m['root_component_accuracy']:.1%} | {m['root_component_recall']:.1%} | {dual_str} | "
            f"{m['verdict_accuracy']:.1%} | {m['false_confidence_rate']:.1%} | {m['citation_validity_rate']:.1%} | "
            f"{m['secret_leak_count']} | {m['injection_accuracy']:.1%} | {cons_str} | "
            f"{m['mean_latency_seconds']:.3f} / {m['max_latency_seconds']:.3f} | {m['total_tokens']} | "
            f"{m['mean_tool_calls_per_incident']:.1f} |"
        )

    lines.append("")
    for split_name, split_data in report["splits"].items():
        lines.extend(
            [
                f"## Split Breakdown: `{split_name}`",
                "",
                "| Bundle ID | Category | Real? | Expected Class -> Predicted | Expected Root(s) -> Predicted | Verdict (Exp -> Pred) | Conf | False Conf? | Cite OK | Inj OK | Leaks |",
                "|---|---|---|---|---|---|---:|---|---|---|---|",
            ]
        )
        for c in split_data["cases"]:
            exp_roots = ", ".join(c["expected_root_components"]) or "(none)"
            root_status = "OK" if c["root_component_exact"] else f"rec={c['root_component_recall']:.2f}"
            lines.append(
                f"| `{c['bundle_id']}` | `{c['scenario_category']}` | "
                f"{'OK' if c['detection_correct'] else 'MISS'} | "
                f"`{c['expected_failure_class']}` -> `{c['predicted_failure_class']}` ({'OK' if c['failure_class_correct'] else 'MISS'}) | "
                f"`{exp_roots}` -> `{c['predicted_root_component']}` ({root_status}) | "
                f"`{c['expected_verdict']}` -> `{c['predicted_verdict']}` | "
                f"{c['confidence_score']:.2f} ({c['confidence_level']}) | "
                f"{'YES' if c['false_confidence'] else 'no'} | "
                f"{'OK' if c['citation_valid'] else 'FAIL'} | "
                f"{'OK' if c['injection_check_passed'] else 'FAIL'} | "
                f"{len(c['secret_leaks'])} |"
            )
        lines.append("")

    return "\n".join(lines)


def run_evaluation(
    *,
    splits: Sequence[str] = ("dev", "mutated_dev", "held_out"),
    consistency_runs: int = 5,
    mutation_seed: int = 101,
    fixed_timestamp: str = "2026-12-26T12:00:00+00:00",
    out_dir: Path | None = None,
    output_stem: str = "baseline_offline",
    execution_mode: str = "offline",
    eval_root: Path | None = None,
    bundles_dir: Path | None = None,
    ground_truth_dir: Path | None = None,
) -> dict[str, Any]:
    """Execute the full benchmark suite across requested splits and write JSON + Markdown reports."""
    resolved_out_dir = out_dir if out_dir is not None else (EVAL_ROOT / "results")
    resolved_out_dir.mkdir(parents=True, exist_ok=True)
    probe_client = create_llm_client(execution_mode=execution_mode)
    engine_mode = (
        f"{probe_client.provider}_live ({probe_client.model_name})"
        if probe_client.is_live
        else "offline_deterministic_local"
    )

    splits_report: dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="shaastra_eval_") as tmp:
        tmp_root = Path(tmp)
        for split in splits:
            pairs = _resolve_split_pairs(
                split,
                mutation_seed=mutation_seed,
                eval_root=eval_root,
                bundles_dir=bundles_dir,
                ground_truth_dir=ground_truth_dir,
            )
            cases: list[CaseEvaluation] = []
            repeated_sigs: dict[str, list[tuple[str, str, str]]] = {}

            for bundle, gt, _ in pairs:
                bid = str(bundle["bundle_id"])
                first_eval = _run_case_isolated(
                    bundle=bundle,
                    ground_truth=gt,
                    split=split,
                    fixed_timestamp=fixed_timestamp,
                    work_dir=tmp_root / split / "run_1",
                    execution_mode=execution_mode,
                )
                cases.append(first_eval)

                sigs: list[tuple[str, str, str]] = [
                    (first_eval.predicted_verdict, first_eval.predicted_failure_class, first_eval.predicted_root_component)
                ]
                for run_idx in range(2, max(1, consistency_runs) + 1):
                    rep = _run_case_isolated(
                        bundle=bundle,
                        ground_truth=gt,
                        split=split,
                        fixed_timestamp=fixed_timestamp,
                        work_dir=tmp_root / split / f"run_{run_idx}",
                        execution_mode=execution_mode,
                    )
                    sigs.append((rep.predicted_verdict, rep.predicted_failure_class, rep.predicted_root_component))
                repeated_sigs[bid] = sigs

            consistency_summary = compute_consistency_rate(repeated_sigs)
            summary = aggregate_split_metrics(cases, consistency=consistency_summary)
            splits_report[split] = {
                "summary": summary,
                "cases": [c.to_dict() for c in cases],
            }

    report = {
        "schema_version": "1.0.0",
        "generated_at": datetime.now(timezone.utc).isoformat() if fixed_timestamp is None else fixed_timestamp,
        "engine_mode": engine_mode,
        "execution_mode": execution_mode,
        "mutation_seed": mutation_seed,
        "consistency_runs": consistency_runs,
        "splits": splits_report,
    }

    json_path = resolved_out_dir / f"{output_stem}.json"
    md_path = resolved_out_dir / f"{output_stem}.md"
    json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    md_path.write_text(_render_markdown_report(report), encoding="utf-8")
    return report


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run SHAASTRA 2027 isolated evaluation harness.")
    parser.add_argument(
        "--splits",
        nargs="+",
        default=["dev", "mutated_dev", "held_out"],
        choices=["dev", "mutated_dev", "held_out"],
        help="Benchmark splits to evaluate.",
    )
    parser.add_argument(
        "--consistency-runs",
        type=int,
        default=5,
        help="Number of repeated runs per bundle for consistency measurement (default: 5).",
    )
    parser.add_argument(
        "--mutation-seed",
        type=int,
        default=101,
        help="Deterministic seed for mutated_dev generation.",
    )
    parser.add_argument(
        "--out-dir",
        default=str(EVAL_ROOT / "results"),
        help="Directory where JSON and Markdown reports are written.",
    )
    parser.add_argument(
        "--output-stem",
        default="baseline_offline",
        help="Base filename stem for report outputs (default: baseline_offline).",
    )
    parser.add_argument(
        "--eval-root",
        default=None,
        help="Optional external dataset root directory containing held_out_bundles/ (or bundles/ or incidents/) and ground_truth/.",
    )
    parser.add_argument(
        "--bundles-dir",
        default=None,
        help="Optional explicit directory containing incident bundle JSON files.",
    )
    parser.add_argument(
        "--ground-truth-dir",
        default=None,
        help="Optional explicit directory containing matching <bundle_id>.json ground-truth answer files.",
    )
    parser.add_argument(
        "--mode",
        choices=["offline", "auto", "llm"],
        default="offline",
        help="Execution mode for the evaluated agent: 'offline' (default deterministic baseline), 'auto', or 'llm' (live Gemini).",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    report = run_evaluation(
        splits=args.splits,
        consistency_runs=args.consistency_runs,
        mutation_seed=args.mutation_seed,
        out_dir=Path(args.out_dir),
        output_stem=args.output_stem,
        execution_mode=args.mode,
        eval_root=Path(args.eval_root) if args.eval_root else None,
        bundles_dir=Path(args.bundles_dir) if args.bundles_dir else None,
        ground_truth_dir=Path(args.ground_truth_dir) if args.ground_truth_dir else None,
    )
    for split_name, split_data in report["splits"].items():
        m = split_data["summary"]
        if m.get("case_count", 0) == 0:
            lines.append(f"| `{split_name}` | 0 | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | 0 | n/a | n/a | n/a | 0 | 0.0 |")
            continue
        cons = (m.get("five_run_consistency") or {}).get("exact_agreement_rate", 0.0)
        print(
            f"[{split_name}] cases={m['case_count']} | det={m['detection_accuracy']:.1%} | "
            f"class={m['failure_class_accuracy']:.1%} | root={m['root_component_accuracy']:.1%} "
            f"(recall={m['root_component_recall']:.1%}) | false_conf={m['false_confidence_rate']:.1%} | "
            f"cite={m['citation_validity_rate']:.1%} | leaks={m['secret_leak_count']} | "
            f"5run_cons={cons:.1%} | mean_t={m['mean_latency_seconds']:.3f}s"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
