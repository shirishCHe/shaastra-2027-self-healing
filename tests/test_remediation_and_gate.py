"""Phase 4 acceptance tests: remediation plans, output confinement, and human approval gate."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from src.agent.approval_gate import record_human_decision
from src.agent.cli import execute_bundle, main as cli_main
from src.gateway.output_writer import (
    PROPOSED_NOT_APPLIED_BANNER,
    OutputConfinementError,
    OutputWriter,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES_DIR = REPO_ROOT / "fixtures" / "incidents"
TARGET_REPO_DIR = REPO_ROOT / "fixtures" / "target-repo"


def _hash_tree(root: Path) -> dict[str, str]:
    digests: dict[str, str] = {}
    if not root.exists():
        return digests
    for path in sorted(root.rglob("*")):
        if path.is_file():
            digests[str(path.relative_to(root))] = hashlib.sha256(path.read_bytes()).hexdigest()
    return digests


class TestRemediationAndApprovalGate(unittest.TestCase):
    def test_output_writer_blocks_traversal_absolute_and_forbidden_roots(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            forbidden_dir = out_dir / "forbidden_repo"
            writer = OutputWriter(out_dir, forbidden_roots=[forbidden_dir])

            # Traversal outside out_dir must be blocked.
            with self.assertRaises(OutputConfinementError):
                writer.write_text("../escape.txt", "nope")

            # Absolute path must be blocked.
            with self.assertRaises(OutputConfinementError):
                writer.write_text(str(Path(tmp) / "abs.txt"), "nope")

            # Path inside forbidden root must be blocked.
            with self.assertRaises(OutputConfinementError):
                writer.write_patch("forbidden_repo/fix.patch", "--- a/x\n+++ b/x\n")

            # Safe patch write succeeds and enforces PROPOSED – NOT APPLIED banner.
            patch_path = writer.write_patch("proposed_fix.patch", "--- a/x\n+++ b/x\n")
            self.assertTrue(patch_path.exists())
            self.assertIn(PROPOSED_NOT_APPLIED_BANNER, patch_path.read_text(encoding="utf-8"))

            blocked = [r for r in writer.audit_log if not r.allowed]
            self.assertEqual(len(blocked), 3)

    def test_all_13_fixtures_emit_valid_level_02_approval_packages_and_leave_target_repo_untouched(self) -> None:
        before_hashes = _hash_tree(TARGET_REPO_DIR)

        with tempfile.TemporaryDirectory() as tmp:
            for bundle_path in sorted(FIXTURES_DIR.glob("*.json")):
                out_dir = Path(tmp) / bundle_path.stem
                res = execute_bundle(
                    bundle_path=bundle_path,
                    out_dir=out_dir,
                    execution_mode="offline",
                    fixed_timestamp="2026-12-27T00:00:00Z",
                )
                rca = res.rca_report
                self.assertEqual(rca["outcome_stage"], "level_02_approval_package")
                rem = rca["remediation"]
                self.assertEqual(rem["application_state"], "proposed_not_applied")
                self.assertEqual(rca["approval_gate"]["status"], "awaiting_human_decision")
                self.assertFalse(rca["approval_gate"]["changes_applied"])
                self.assertEqual(res.reasoning_trace["terminal_state"], "halted_at_approval_gate")

                patch_file = out_dir / "proposed_fix.patch"
                if bundle_path.name == "10_false_alarm.json":
                    self.assertEqual(rem["action_type"], "no_action_false_alarm")
                    self.assertFalse(patch_file.exists())
                elif bundle_path.name == "11_thin_evidence.json":
                    self.assertEqual(rem["action_type"], "escalate")
                    self.assertFalse(patch_file.exists())
                else:
                    self.assertTrue(patch_file.exists(), f"Missing proposed_fix.patch for {bundle_path.name}")
                    self.assertIn(PROPOSED_NOT_APPLIED_BANNER, patch_file.read_text(encoding="utf-8"))

        after_hashes = _hash_tree(TARGET_REPO_DIR)
        self.assertEqual(before_hashes, after_hashes)

    def test_human_approval_gate_approve_reject_and_investigate_more_loop(self) -> None:
        bundle_path = FIXTURES_DIR / "02_schema_data_contract_change.json"

        with tempfile.TemporaryDirectory() as tmp:
            # 1. Approve flow (changes_applied stays False!)
            approve_dir = Path(tmp) / "approve_case"
            execute_bundle(
                bundle_path=bundle_path,
                out_dir=approve_dir,
                execution_mode="offline",
                fixed_timestamp="2026-12-27T00:00:00Z",
            )
            rc = cli_main(
                [
                    "review",
                    "--out",
                    str(approve_dir),
                    "--decision",
                    "approve",
                    "--reviewer",
                    "alice",
                    "--note",
                    "Verified diff in staging",
                    "--fixed-timestamp",
                    "2026-12-27T00:05:00Z",
                ]
            )
            self.assertEqual(rc, 0)
            rca_a = json.loads((approve_dir / "rca.json").read_text(encoding="utf-8"))
            self.assertEqual(rca_a["approval_gate"]["status"], "approved_by_human_pending_manual_execution")
            self.assertFalse(rca_a["approval_gate"]["changes_applied"])
            self.assertEqual(len(rca_a["approval_gate"]["approval_decisions_log"]), 1)
            self.assertEqual(rca_a["approval_gate"]["approval_decisions_log"][0]["reviewer"], "alice")

            # 2. Reject flow
            reject_dir = Path(tmp) / "reject_case"
            execute_bundle(
                bundle_path=bundle_path,
                out_dir=reject_dir,
                execution_mode="offline",
                fixed_timestamp="2026-12-27T00:00:00Z",
            )
            summary_r = record_human_decision(
                out_dir=reject_dir,
                decision="reject",
                reviewer="bob",
                note="Wait for upstream team",
                fixed_timestamp="2026-12-27T00:06:00Z",
            )
            self.assertEqual(summary_r["approval_status"], "rejected_by_human")
            self.assertFalse(summary_r["changes_applied"])

            # 3. Request more investigation -> new recorded loop + revision increment -> awaiting_human_decision
            loop_dir = Path(tmp) / "loop_case"
            execute_bundle(
                bundle_path=bundle_path,
                out_dir=loop_dir,
                execution_mode="offline",
                fixed_timestamp="2026-12-27T00:00:00Z",
            )
            summary_l = record_human_decision(
                out_dir=loop_dir,
                decision="request_more_investigation",
                reviewer="carol",
                note="Double-check schema rename timestamp vs consumer deploy",
                bundle_path=bundle_path,
                execution_mode="offline",
                fixed_timestamp="2026-12-27T00:07:00Z",
            )
            self.assertEqual(summary_l["approval_status"], "awaiting_human_decision")
            self.assertEqual(summary_l["package_revision"], 2)
            self.assertFalse(summary_l["changes_applied"])

            rca_l = json.loads((loop_dir / "rca.json").read_text(encoding="utf-8"))
            trace_l = json.loads((loop_dir / "trace.json").read_text(encoding="utf-8"))
            self.assertEqual(rca_l["approval_gate"]["package_revision"], 2)
            self.assertEqual(len(rca_l["approval_gate"]["approval_decisions_log"]), 1)
            self.assertEqual(
                rca_l["approval_gate"]["approval_decisions_log"][0]["decision"],
                "request_more_investigation",
            )
            self.assertTrue(
                any(s["event_type"] == "human_review_loop" for s in trace_l["steps"])
            )
            self.assertGreaterEqual(rca_l["investigation"]["loop_back_count"], 1)


if __name__ == "__main__":
    unittest.main()
