"""Phase 6 acceptance tests: declarative YAML playbooks, RuntimeWarning fix, and batch usage validation."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import yaml

from src.agent.schema_validator import validate_with_schema_file
from src.playbooks.base import TelemetryProfile
from src.playbooks.registry import PlaybookRegistry

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestPhase6Deliverables(unittest.TestCase):
    def test_dropping_11th_yaml_playbook_loads_validates_and_routes_without_agent_code_edits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pb_dir = Path(tmp) / "playbooks"
            shutil.copytree(REPO_ROOT / "playbooks", pb_dir)

            # Drop a brand-new 11th YAML playbook for an unseen failure class (tls_certificate_expiry).
            new_pb = {
                "playbook_id": "pb_tls_certificate_expiry",
                "failure_class": "tls_certificate_expiry",
                "failure_domain": "security_and_tls",
                "title": "TLS Certificate Expiry Investigation",
                "description": "Investigates handshake failures caused by expired X.509 certificates.",
                "is_fallback": False,
                "relevant_signal_types": ["alert"],
                "relevant_change_types": ["certificate"],
                "relevant_component_types": ["api_gateway"],
                "relevant_artifact_formats": ["yaml"],
                "relevant_facets": ["tls_handshake_failure"],
                "domain_concepts": ["tls_certificate", "x509_expiry"],
                "steps": [
                    {
                        "step_id": "tls-1",
                        "tool_name": "query_logs",
                        "purpose": "Inspect TLS handshake errors.",
                        "phase_pass": 1,
                        "required_for_high_confidence": True,
                        "params": {},
                    }
                ],
                "hypothesis_templates": [
                    {
                        "template_id": "h-tls-1",
                        "statement_template": "Expired TLS certificate on {first_affected_component}.",
                        "candidate_failure_class": "tls_certificate_expiry",
                        "supporting_source_types": ["log", "change_record"],
                        "supporting_facets": ["tls_handshake_failure"],
                        "refuting_facets": [],
                    }
                ],
            }
            (pb_dir / "10_tls_certificate_expiry.yaml").write_text(
                yaml.safe_dump(new_pb, sort_keys=False), encoding="utf-8"
            )

            reg = PlaybookRegistry.from_directory(pb_dir)
            self.assertEqual(len(reg.list_playbooks()), 11)
            self.assertIsNotNone(reg.get("pb_tls_certificate_expiry"))

            profile = TelemetryProfile(
                signal_types=frozenset({"alert"}),
                change_types=frozenset({"certificate"}),
                component_types=frozenset({"api_gateway"}),
                artifact_formats=frozenset({"yaml"}),
                structural_facets=frozenset({"tls_handshake_failure"}),
                observed_concepts=frozenset({"tls_certificate", "x509_expiry"}),
            )
            matches = reg.select(profile)
            self.assertEqual(matches[0].playbook.playbook_id, "pb_tls_certificate_expiry")

    def test_cli_help_emits_zero_runtime_warning(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "src.agent.cli", "--help"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertNotIn("RuntimeWarning", proc.stderr)

    def test_aggregate_batch_usage_summary_and_index_html_exist_and_validate(self) -> None:
        usage_path = REPO_ROOT / "artifacts" / "usage_summary.json"
        index_path = REPO_ROOT / "artifacts" / "index.html"
        self.assertTrue(usage_path.exists())
        self.assertTrue(index_path.exists())
        data = json.loads(usage_path.read_text(encoding="utf-8"))
        validate_with_schema_file(data, REPO_ROOT / "contracts" / "batch_usage_ledger.schema.json")
        self.assertEqual(data["bundle_count"], 13)


if __name__ == "__main__":
    unittest.main()
