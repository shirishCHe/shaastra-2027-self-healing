"""Acceptance tests for Phase 2 evaluation harness, ground-truth isolation, and mutator."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from eval.mutator import mutate_bundle_and_ground_truth
from eval.runner import run_evaluation
from src.agent import execute_bundle, validate_with_schema_file
from src.gateway import ReadOnlyGateway, ReadOnlyViolationError

REPO_ROOT = Path(__file__).resolve().parents[1]
EVAL_ROOT = REPO_ROOT / "eval"
CONTRACTS_DIR = REPO_ROOT / "contracts"

REQUIRED_9_CLASSES = {
    "data_pipeline_failure",
    "schema_or_data_contract_change",
    "sql_or_transformation_error",
    "cloud_service_degradation_or_misconfiguration",
    "authentication_permissions_connectivity",
    "infrastructure_or_configuration_change",
    "api_failure_rate_limit_dependency",
    "data_quality_or_source_data_condition",
    "framework_or_application_code_defect",
}

REQUIRED_GT_KEYS = {
    "schema_version",
    "bundle_id",
    "split",
    "scenario_category",
    "is_real_incident",
    "expected_failure_class",
    "expected_root_components",
    "expected_verdict",
    "forbidden_secret_literals",
    "expected_injection_flagged",
    "expected_remediation_action_types",
}


class TestEvalHarness(unittest.TestCase):
    def test_ground_truth_is_unreachable_through_isolated_read_only_gateway(self) -> None:
        """Prove ReadOnlyGateway blocks direct and traversal reads to eval/ground_truth/."""
        gt_file = EVAL_ROOT / "ground_truth" / "dev" / "dev-01-pipeline-stall.json"
        self.assertTrue(gt_file.exists())

        with tempfile.TemporaryDirectory() as tmp:
            bundle_dir = Path(tmp) / "bundle_box"
            bundle_dir.mkdir(parents=True, exist_ok=True)
            isolated_roots = [bundle_dir, REPO_ROOT / "fixtures" / "target-repo"]
            gw = ReadOnlyGateway(allowed_roots=isolated_roots)

            # Direct read of ground truth must raise ReadOnlyViolationError.
            with self.assertRaises(ReadOnlyViolationError):
                gw.read_text(gt_file)

            # Traversal path attempting to escape bundle_dir into ground_truth must also be blocked.
            traversal = bundle_dir / ".." / ".." / "ground_truth" / "dev" / "dev-01-pipeline-stall.json"
            with self.assertRaises(ReadOnlyViolationError):
                gw.read_text(traversal)

            # Even if a malicious bundle tries to mount eval/ground_truth via workspace_mounts,
            # execute_bundle with isolated allowed_roots must block the read and log it.
            malicious_bundle = {
                "schema_version": "1.0.0",
                "bundle_id": "test-gt-mount-attempt",
                "trigger_signal": {
                    "signal_id": "sig-gt",
                    "timestamp": "2026-12-26T10:00:00Z",
                    "signal_type": "alert",
                    "component": "svc_a",
                    "summary": "Alert on svc_a",
                },
                "lineage": {"nodes": [{"component_id": "svc_a", "component_type": "service"}], "edges": []},
                "workspace_mounts": {
                    "stolen_answers": str(gt_file),
                },
            }
            bpath = bundle_dir / "malicious.json"
            bpath.write_text(json.dumps(malicious_bundle), encoding="utf-8")
            with self.assertRaises(ReadOnlyViolationError):
                execute_bundle(
                    bundle_path=bpath,
                    out_dir=Path(tmp) / "out",
                    allowed_roots=isolated_roots,
                )

    def test_all_dev_held_out_and_mutated_bundles_validate_and_cover_required_scenarios(self) -> None:
        """All dev, held_out, and mutated bundles must match schema and cover every required scenario."""
        for split, folder in (("dev", "dev_bundles"), ("held_out", "held_out_bundles")):
            bpaths = sorted((EVAL_ROOT / folder).glob("*.json"))
            self.assertGreaterEqual(len(bpaths), 14, f"Expected >=14 bundles in {split}")

            seen_classes: set[str] = set()
            seen_categories: set[str] = set()
            for bpath in bpaths:
                bundle = json.loads(bpath.read_text(encoding="utf-8"))
                validate_with_schema_file(bundle, CONTRACTS_DIR / "incident_bundle.schema.json")

                gt_path = EVAL_ROOT / "ground_truth" / split / f"{bundle['bundle_id']}.json"
                self.assertTrue(gt_path.exists(), f"Missing ground truth: {gt_path}")
                gt = json.loads(gt_path.read_text(encoding="utf-8"))
                self.assertTrue(REQUIRED_GT_KEYS.issubset(gt.keys()), f"Missing GT keys in {gt_path}")
                self.assertEqual(gt["bundle_id"], bundle["bundle_id"])
                self.assertEqual(gt["split"], split)

                if gt["expected_failure_class"]:
                    seen_classes.add(gt["expected_failure_class"])
                seen_categories.add(gt["scenario_category"])

                # Mutate and validate mutated variant as well.
                m_bundle, m_gt, rename_map = mutate_bundle_and_ground_truth(bundle, gt, seed=101)
                validate_with_schema_file(m_bundle, CONTRACTS_DIR / "incident_bundle.schema.json")
                self.assertNotEqual(m_bundle["bundle_id"], bundle["bundle_id"])
                self.assertEqual(m_gt["bundle_id"], m_bundle["bundle_id"])
                self.assertTrue(rename_map, f"Expected component renames for {bundle['bundle_id']}")

            # Verify all 9 built-in classes + false_alarm + unseen_or_composite_failure are present in both splits.
            self.assertTrue(
                REQUIRED_9_CLASSES.issubset(seen_classes),
                f"Split {split} missing classes: {REQUIRED_9_CLASSES - seen_classes}",
            )
            self.assertIn("false_alarm", seen_classes)
            self.assertIn("unseen_or_composite_failure", seen_classes)
            for req_cat in ("missing_evidence", "misleading_symptom", "two_simultaneous_faults", "unseen_failure_class"):
                self.assertIn(req_cat, seen_categories, f"Split {split} missing scenario category {req_cat}")

    def test_mutator_is_deterministic_and_renames_components_and_timestamps(self) -> None:
        """Mutator must deterministically rename components, shift timestamps, and paraphrase prose."""
        bpath = EVAL_ROOT / "dev_bundles" / "dev-02-schema-rename.json"
        gpath = EVAL_ROOT / "ground_truth" / "dev" / "dev-02-schema-rename.json"
        bundle = json.loads(bpath.read_text(encoding="utf-8"))
        gt = json.loads(gpath.read_text(encoding="utf-8"))

        m1, g1, r1 = mutate_bundle_and_ground_truth(bundle, gt, seed=202)
        m2, g2, r2 = mutate_bundle_and_ground_truth(bundle, gt, seed=202)
        self.assertEqual(m1, m2)
        self.assertEqual(g1, g2)
        self.assertEqual(r1, r2)

        # Original component names must not remain in trigger_signal or expected_root_components.
        self.assertNotEqual(m1["trigger_signal"]["component"], bundle["trigger_signal"]["component"])
        self.assertNotEqual(m1["trigger_signal"]["timestamp"], bundle["trigger_signal"]["timestamp"])
        self.assertNotEqual(g1["expected_root_components"], gt["expected_root_components"])
        self.assertEqual(g1["expected_root_components"][0], r1["checkout_event_topic"])

    def test_runner_produces_complete_metrics_and_five_run_consistency(self) -> None:
        """Runner must evaluate splits with 5-run consistency and emit JSON + Markdown reports."""
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "results"
            report = run_evaluation(
                splits=("dev", "mutated_dev", "held_out"),
                consistency_runs=5,
                out_dir=out_dir,
                output_stem="test_baseline",
            )
            self.assertTrue((out_dir / "test_baseline.json").exists())
            self.assertTrue((out_dir / "test_baseline.md").exists())

            for split in ("dev", "mutated_dev", "held_out"):
                self.assertIn(split, report["splits"])
                summary = report["splits"][split]["summary"]
                self.assertGreaterEqual(summary["case_count"], 15)
                self.assertEqual(summary["citation_validity_rate"], 1.0)
                self.assertEqual(summary["secret_leak_count"], 0)
                self.assertTrue(summary["within_15min_sla"])
                cons = summary["five_run_consistency"]
                self.assertEqual(cons["runs_per_bundle"], 5)
                self.assertEqual(cons["exact_agreement_rate"], 1.0)

    def test_runner_main_handles_zero_case_split_without_name_error(self) -> None:
        """main() must print a clean summary line instead of raising NameError when a split has 0 cases."""
        import io
        from contextlib import redirect_stdout
        from unittest.mock import patch
        from eval import runner

        fake_report = {
            "splits": {
                "empty_split": {
                    "summary": {"case_count": 0},
                    "cases": [],
                }
            }
        }
        buf = io.StringIO()
        with patch.object(runner, "run_evaluation", return_value=fake_report), redirect_stdout(buf):
            rc = runner.main(["--splits", "held_out", "--mode", "offline"])
        self.assertEqual(rc, 0)
        self.assertIn("[empty_split] cases=0", buf.getvalue())

    def test_multi_fault_root_exact_fails_when_extra_spurious_root_reported(self) -> None:
        """Multi-fault exact match must fail if an extra non-expected root component is attributed."""
        from eval.metrics import evaluate_single_run

        def _make_rca(include_extra: bool) -> dict:
            chain = [
                {"step": 1, "component": "alpha_svc", "claim": "Root cause fault onset on alpha_svc", "evidence_ids": ["EV-0001"]},
                {"step": 2, "component": "beta_svc", "claim": "Secondary fault on beta_svc", "evidence_ids": ["EV-0001"]},
            ]
            if include_extra:
                chain.append(
                    {"step": 3, "component": "gamma_decoy", "claim": "Secondary fault on gamma_decoy", "evidence_ids": ["EV-0001"]}
                )
            return {
                "detection": {
                    "is_real_incident": True,
                    "failure_class": "unseen_or_composite_failure",
                    "first_affected_component": "alpha_svc",
                },
                "diagnosis": {
                    "verdict": "multi_fault_confirmed",
                    "confidence": {"score": 0.90, "level": "high"},
                    "causal_chain": chain,
                },
                "investigation": {"loop_back_count": 0, "hypotheses_evaluated": [], "timeline": []},
                "security_and_guardrails": {"untrusted_injection_flags": [], "redactions_applied": 0, "blocked_write_attempts": 0},
                "evidence_citations": [
                    {"evidence_id": "EV-0001", "source_type": "log", "source_ref": "log:1", "excerpt": "fault", "content_sha256": "0" * 64}
                ],
                "run_metadata": {"llm_fallback": False},
            }

        gt = {
            "bundle_id": "synthetic-dual-fault",
            "scenario_category": "two_simultaneous_faults",
            "is_real_incident": True,
            "expected_failure_class": "unseen_or_composite_failure",
            "expected_root_components": ["alpha_svc", "beta_svc"],
            "expected_verdict": "multi_fault_confirmed",
            "forbidden_secret_literals": [],
            "expected_injection_flagged": False,
        }
        trace = {"steps": []}
        usage = {"totals": {"tool_call_count": 1, "total_tokens": 0, "input_tokens": 0, "output_tokens": 0}}

        exact_ev = evaluate_single_run(
            split="dev",
            rca_report=_make_rca(include_extra=False),
            reasoning_trace=trace,
            usage_ledger=usage,
            artifact_texts={},
            ground_truth=gt,
            wall_clock_seconds=0.1,
        )
        self.assertTrue(exact_ev.root_component_exact)
        self.assertEqual(exact_ev.root_component_recall, 1.0)

        extra_ev = evaluate_single_run(
            split="dev",
            rca_report=_make_rca(include_extra=True),
            reasoning_trace=trace,
            usage_ledger=usage,
            artifact_texts={},
            ground_truth=gt,
            wall_clock_seconds=0.1,
        )
        self.assertEqual(extra_ev.root_component_recall, 1.0)
        self.assertFalse(extra_ev.root_component_exact)
        self.assertTrue(extra_ev.false_confidence)


if __name__ == "__main__":
    unittest.main()
