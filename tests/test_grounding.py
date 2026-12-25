"""End-to-end grounding, contract validation, determinism, extensibility, and loop-back tests."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from src.agent import (
    EvidenceStore,
    IncidentOrchestrator,
    RunConfig,
    execute_bundle,
    validate_with_schema_file,
)
from src.agent.cli import main as cli_main
from src.agent.orchestrator import _TraceAndUsageRecorder
from src.playbooks import (
    HypothesisTemplate,
    InvestigationPlaybook,
    InvestigationStep,
    create_default_registry,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACTS_DIR = REPO_ROOT / "contracts"
FIXTURES_DIR = REPO_ROOT / "fixtures" / "incidents"


class TestGroundingAndWorkflow(unittest.TestCase):
    def test_all_13_fixtures_conform_to_incident_bundle_schema(self) -> None:
        fixture_files = sorted(FIXTURES_DIR.glob("*.json"))
        self.assertEqual(len(fixture_files), 13)
        for fixture_path in fixture_files:
            with self.subTest(fixture=fixture_path.name):
                payload = json.loads(fixture_path.read_text(encoding="utf-8"))
                validate_with_schema_file(payload, CONTRACTS_DIR / "incident_bundle.schema.json")

    def test_all_9_failure_classes_classify_and_ground_every_claim(self) -> None:
        expected_classes = {
            "01_data_pipeline_failure.json": ("data_pipeline_failure", "daily_rollup_pipeline"),
            "02_schema_data_contract_change.json": ("schema_or_data_contract_change", "raw_events_stream"),
            "03_sql_transformation_error.json": ("sql_or_transformation_error", "daily_metrics_transform"),
            "04_cloud_service_degradation.json": ("cloud_service_degradation_or_misconfiguration", "gcp_warehouse_reservation"),
            "05_auth_permissions_connectivity.json": ("authentication_permissions_connectivity", "iam_policy_binding"),
            "06_infra_config_change.json": ("infrastructure_or_configuration_change", "analytics_worker_pool"),
            "07_api_rate_limit_dependency.json": ("api_failure_rate_limit_dependency", "partner_api_gateway"),
            "08_data_quality_source_condition.json": ("data_quality_or_source_data_condition", "vendor_feed_source"),
            "09_app_code_defect.json": ("framework_or_application_code_defect", "event_enrichment_app"),
        }

        with tempfile.TemporaryDirectory() as tmp:
            for fname, (expected_class, expected_root_comp) in expected_classes.items():
                with self.subTest(fixture=fname):
                    out_dir = Path(tmp) / fname.replace(".json", "")
                    res = execute_bundle(
                        bundle_path=FIXTURES_DIR / fname,
                        out_dir=out_dir,
                        fixed_timestamp="2026-12-20T18:00:00+00:00",
                    )
                    rca = res.rca_report
                    self.assertTrue(rca["detection"]["is_real_incident"])
                    self.assertEqual(rca["detection"]["failure_class"], expected_class)
                    self.assertEqual(rca["detection"]["first_affected_component"], expected_root_comp)
                    self.assertFalse(rca["approval_gate"]["changes_applied"])
                    self.assertEqual(rca["approval_gate"]["status"], "awaiting_human_decision")

                    # Verify all 4 files emitted and schema-valid.
                    for artifact in ("rca.json", "summary.md", "trace.json", "usage_summary.json"):
                        self.assertTrue((out_dir / artifact).exists(), artifact)

                    # Verify 100% evidence-ID grounding & SHA-256 integrity.
                    self._assert_strict_grounding(rca)

    def test_workspace_target_repo_artifacts_are_cited_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res = execute_bundle(
                bundle_path=FIXTURES_DIR / "03_sql_transformation_error.json",
                out_dir=Path(tmp) / "out_sql",
            )
            refs = [ev["source_ref"] for ev in res.rca_report["evidence_citations"]]
            self.assertTrue(
                any(ref.startswith("workspace:sql_model:") for ref in refs),
                f"Expected mounted repo citation in {refs}",
            )
            self.assertEqual(res.rca_report["security_and_guardrails"]["blocked_write_attempts"], 0)

    def test_false_alarm_fixture_classified_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res = execute_bundle(
                bundle_path=FIXTURES_DIR / "10_false_alarm.json",
                out_dir=Path(tmp) / "out_fa",
            )
            det = res.rca_report["detection"]
            self.assertFalse(det["is_real_incident"])
            self.assertEqual(det["failure_class"], "false_alarm")
            self.assertEqual(det["severity"], "informational")
            self._assert_strict_grounding(res.rca_report)

    def test_thin_evidence_triggers_bounded_loop_back_and_honest_uncertainty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res = execute_bundle(
                bundle_path=FIXTURES_DIR / "11_thin_evidence.json",
                out_dir=Path(tmp) / "out_thin",
            )
            rca = res.rca_report
            trace = res.reasoning_trace
            usage = res.usage_ledger
            max_loops = trace["config_snapshot"]["max_loop_backs"]

            self.assertIn("pb_generic_fallback", rca["investigation"]["selected_playbooks"])
            self.assertGreaterEqual(rca["investigation"]["loop_back_count"], 1)
            self.assertLessEqual(rca["investigation"]["loop_back_count"], max_loops)
            self.assertEqual(len(trace["loop_backs"]), rca["investigation"]["loop_back_count"])
            self.assertEqual(usage["budgets"]["used_loop_backs"], rca["investigation"]["loop_back_count"])
            self.assertFalse(rca["diagnosis"]["uncertainty"]["is_evidence_sufficient"])
            self.assertIn(rca["diagnosis"]["confidence"]["level"], {"low", "insufficient_evidence"})
            self.assertGreaterEqual(len(rca["diagnosis"]["uncertainty"]["missing_evidence"]), 3)
            self._assert_strict_grounding(rca)

    def test_deterministic_repeated_cli_runs_are_identical(self) -> None:
        fixed_ts = "2026-12-20T19:00:00+00:00"
        with tempfile.TemporaryDirectory() as tmp:
            out1 = Path(tmp) / "run1"
            out2 = Path(tmp) / "run2"
            rc1 = cli_main([
                "--bundle", str(FIXTURES_DIR / "02_schema_data_contract_change.json"),
                "--out", str(out1),
                "--fixed-timestamp", fixed_ts,
            ])
            rc2 = cli_main([
                "--bundle", str(FIXTURES_DIR / "02_schema_data_contract_change.json"),
                "--out", str(out2),
                "--fixed-timestamp", fixed_ts,
            ])
            self.assertEqual(rc1, 0)
            self.assertEqual(rc2, 0)
            self.assertEqual(
                (out1 / "rca.json").read_text(encoding="utf-8"),
                (out2 / "rca.json").read_text(encoding="utf-8"),
            )
            self.assertEqual(
                (out1 / "summary.md").read_text(encoding="utf-8"),
                (out2 / "summary.md").read_text(encoding="utf-8"),
            )
            t1 = json.loads((out1 / "trace.json").read_text(encoding="utf-8"))
            t2 = json.loads((out2 / "trace.json").read_text(encoding="utf-8"))
            self.assertEqual(t1["totals"], t2["totals"])
            self.assertEqual(t1["hypotheses_ledger"], t2["hypotheses_ledger"])
            self.assertEqual(t1["loop_backs"], t2["loop_backs"])

    def test_custom_playbook_registration_requires_no_agent_edits(self) -> None:
        registry = create_default_registry()
        registry.register(
            InvestigationPlaybook(
                playbook_id="pb_custom_streaming_watermark_lag",
                failure_class="streaming_watermark_lag",
                failure_domain="stream_processing",
                title="Streaming Watermark Lag Playbook",
                description="Custom registered playbook for stream watermark lag.",
                relevant_signal_types=frozenset({"metric_anomaly"}),
                relevant_change_types=frozenset({"feature_flag"}),
                relevant_component_types=frozenset({"service"}),
                relevant_facets=frozenset({"has_metric_deviation", "has_recent_changes"}),
                domain_concepts=frozenset({"watermark", "checkpoint", "lag", "window"}),
                steps=(
                    InvestigationStep(
                        step_id="wm_metrics",
                        tool_name="query_metrics",
                        purpose="Inspect watermark lag metric vs baseline.",
                        phase_pass=1,
                        required_for_high_confidence=True,
                    ),
                    InvestigationStep(
                        step_id="wm_changes",
                        tool_name="query_changes",
                        purpose="Inspect checkpoint or window feature-flag changes.",
                        phase_pass=1,
                        required_for_high_confidence=True,
                    ),
                ),
                hypothesis_templates=(
                    HypothesisTemplate(
                        template_id="hyp_watermark_lag",
                        statement_template="A {change_type} update caused streaming watermark lag on '{focus_component}'.",
                        candidate_failure_class="streaming_watermark_lag",
                        supporting_source_types=("metric", "change_record"),
                        supporting_facets=("has_metric_deviation", "has_recent_changes"),
                    ),
                ),
            )
        )

        custom_bundle = {
            "bundle_id": "synth-custom-watermark",
            "trigger_signal": {
                "signal_id": "sig-wm-1",
                "timestamp": "2026-12-20T18:30:00Z",
                "signal_type": "metric_anomaly",
                "component": "stream_aggregator",
                "summary": "Streaming watermark lag and checkpoint window latency surged",
            },
            "lineage": {
                "nodes": [{"component_id": "stream_aggregator", "component_type": "service"}],
                "edges": [],
            },
            "change_history": [
                {
                    "change_id": "chg-wm-1",
                    "timestamp": "2026-12-20T18:20:00Z",
                    "change_type": "feature_flag",
                    "component": "stream_aggregator",
                    "summary": "Adjusted streaming watermark checkpoint window flag",
                }
            ],
            "metrics": [
                {
                    "metric_id": "met-wm-1",
                    "name": "watermark_lag_seconds",
                    "component": "stream_aggregator",
                    "baseline": {"expected_min": 0, "expected_max": 10},
                    "datapoints": [{"timestamp": "2026-12-20T18:29:00Z", "value": 420}],
                }
            ],
        }

        with tempfile.TemporaryDirectory() as tmp:
            bundle_path = Path(tmp) / "custom_bundle.json"
            bundle_path.write_text(json.dumps(custom_bundle), encoding="utf-8")
            res = execute_bundle(
                bundle_path=bundle_path,
                out_dir=Path(tmp) / "out_custom",
                registry=registry,
            )
            det = res.rca_report["detection"]
            self.assertEqual(
                res.rca_report["investigation"]["selected_playbooks"][0],
                "pb_custom_streaming_watermark_lag",
            )
            self.assertEqual(det["failure_class"], "unseen_or_composite_failure")
            self.assertEqual(det["custom_failure_subclass"], "streaming_watermark_lag")
            self._assert_strict_grounding(res.rca_report)

    def test_grounding_auditor_rejects_fabricated_evidence_ids(self) -> None:
        orch = IncidentOrchestrator(config=RunConfig())
        store = EvidenceStore()
        real_ev = store.add(
            source_type="log",
            source_ref="log:real-1",
            excerpt="[ERROR] real retrieved excerpt",
        )
        recorder = _TraceAndUsageRecorder(bundle_id="audit-test", config=RunConfig())
        mock_report = {
            "investigation": {
                "hypotheses_evaluated": [
                    {
                        "hypothesis_id": "H-01",
                        "supporting_evidence_ids": [real_ev.evidence_id, "EV-9999"],
                        "refuting_evidence_ids": ["EV-8888"],
                    }
                ],
                "timeline": [
                    {"evidence_ids": [real_ev.evidence_id, "EV-7777"]}
                ],
            },
            "diagnosis": {
                "causal_chain": [
                    {"step": 1, "evidence_ids": [real_ev.evidence_id, "EV-6666"]}
                ],
            },
            "evidence_citations": [real_ev.to_citation_dict()],
        }

        fabricated = orch._audit_grounding(
            rca_report=mock_report,
            evidence_store=store,
            recorder=recorder,
        )
        self.assertEqual(fabricated, 4)
        self.assertEqual(
            mock_report["diagnosis"]["causal_chain"][0]["evidence_ids"],
            [real_ev.evidence_id],
        )
        self.assertEqual(
            mock_report["investigation"]["hypotheses_evaluated"][0]["supporting_evidence_ids"],
            [real_ev.evidence_id],
        )
        auditor_events = [
            s["guardrail_event"]
            for s in recorder.steps
            if "guardrail_event" in s and s["guardrail_event"]["guard_type"] == "grounding_auditor"
        ]
        self.assertEqual(len(auditor_events), 4)
        self.assertTrue(all(e["action_taken"] == "rejected_ungrounded_claim" for e in auditor_events))

    def test_grounding_auditor_rejects_misquoted_excerpt_and_tampered_sha256(self) -> None:
        """Bug 2 (TDD): Auditor must reject tampered excerpts, bad hashes, and misquoted claims."""
        orch = IncidentOrchestrator(config=RunConfig())
        store = EvidenceStore()
        real_ev = store.add(
            source_type="log",
            source_ref="log:auth-99",
            excerpt="[ERROR] component=auth_svc: token expired after 3600s",
        )
        # Case A: Tampered excerpt with recomputed hash (attempting to smuggle a misquote).
        tampered_excerpt = "[ERROR] component=auth_svc: fabricated disk full error"
        tampered_citation = real_ev.to_citation_dict()
        tampered_citation["excerpt"] = tampered_excerpt
        tampered_citation["content_sha256"] = hashlib.sha256(tampered_excerpt.encode("utf-8")).hexdigest()

        # Case B: Claim containing an explicit misquote not found in the cited EvidenceStore item.
        recorder = _TraceAndUsageRecorder(bundle_id="bug2-audit", config=RunConfig())
        mock_report = {
            "investigation": {
                "hypotheses_evaluated": [],
                "timeline": [],
            },
            "diagnosis": {
                "causal_chain": [
                    {
                        "step": 1,
                        "component": "auth_svc",
                        "claim": 'Auth failed with message "fabricated connection refused on port 9999".',
                        "evidence_ids": [real_ev.evidence_id],
                    }
                ],
            },
            "evidence_citations": [tampered_citation],
        }

        violations = orch._audit_grounding(
            rca_report=mock_report,
            evidence_store=store,
            recorder=recorder,
        )
        # Both the tampered citation AND the misquoted claim must be rejected!
        self.assertGreaterEqual(violations, 2)
        # Tampered citation must NOT be preserved with fabricated text.
        self.assertEqual(mock_report["evidence_citations"][0]["excerpt"], real_ev.excerpt)
        self.assertEqual(mock_report["evidence_citations"][0]["content_sha256"], real_ev.content_sha256)
        # Guardrail events must record both rejections.
        auditor_events = [
            s["guardrail_event"]
            for s in recorder.steps
            if "guardrail_event" in s and s["guardrail_event"]["guard_type"] == "grounding_auditor"
        ]
        self.assertGreaterEqual(len(auditor_events), 2)
        self.assertTrue(all(e["action_taken"] == "rejected_ungrounded_claim" for e in auditor_events))

    def test_competing_hypotheses_populate_refuting_evidence_and_single_winner_or_inconclusive(self) -> None:
        """Bug 3 (TDD): Competing classes cannot both be confirmed; refuting evidence & inconclusive verdict required."""
        # Case 1: Permission change on auth component with healthy metrics -> auth confirmed, competing class refuted/not confirmed.
        bundle = {
            "bundle_id": "tdd-bug3-competing",
            "trigger_signal": {
                "signal_id": "sig-b3",
                "timestamp": "2026-12-25T11:10:00Z",
                "signal_type": "log_pattern",
                "component": "export_worker",
                "summary": "Unauthorized IAM permission denied error during export",
            },
            "lineage": {
                "nodes": [
                    {"component_id": "upstream_benign", "component_type": "infrastructure"},
                    {"component_id": "iam_binding", "component_type": "infrastructure"},
                    {"component_id": "export_worker", "component_type": "service"},
                ],
                "edges": [
                    {"upstream": "upstream_benign", "downstream": "iam_binding", "relationship": "hosts"},
                    {"upstream": "iam_binding", "downstream": "export_worker", "relationship": "authorizes"},
                ],
            },
            "change_history": [
                {
                    "change_id": "chg-iam",
                    "timestamp": "2026-12-25T11:00:00Z",
                    "change_type": "permission",
                    "component": "iam_binding",
                    "summary": "Revoked IAM role binding on export principal",
                },
                {
                    # Red herring: upstream change occurred AFTER the fault started!
                    "change_id": "chg-late-upstream",
                    "timestamp": "2026-12-25T11:15:00Z",
                    "change_type": "infrastructure",
                    "component": "upstream_benign",
                    "summary": "Routine post-incident tag update",
                },
            ],
            "metrics": [
                {
                    "metric_id": "met-ok",
                    "name": "service_latency_ms",
                    "component": "export_worker",
                    "baseline": {"expected_min": 0.0, "expected_max": 200.0},
                    "datapoints": [{"timestamp": "2026-12-25T11:09:00Z", "value": 45.0}],
                }
            ],
            "logs": [
                {
                    "log_id": "log-b3",
                    "timestamp": "2026-12-25T11:08:00Z",
                    "component": "export_worker",
                    "level": "ERROR",
                    "message": "IAM authentication permission forbidden on export read",
                }
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            bpath = Path(tmp) / "b3.json"
            bpath.write_text(json.dumps(bundle), encoding="utf-8")
            res = execute_bundle(bundle_path=bpath, out_dir=Path(tmp) / "out_b3")
            rca = res.rca_report

            # Post-fault upstream change must NOT hijack first_affected_component.
            self.assertEqual(rca["detection"]["first_affected_component"], "iam_binding")

            # At most ONE failure class may be confirmed among competing hypotheses.
            confirmed_classes = {
                h["candidate_failure_class"]
                for h in rca["investigation"]["hypotheses_evaluated"]
                if h["status"] == "confirmed"
            }
            self.assertEqual(confirmed_classes, {"authentication_permissions_connectivity"})

            # Non-winning competing hypotheses must cite concrete refuting evidence when contradicting telemetry exists.
            non_winners = [
                h for h in rca["investigation"]["hypotheses_evaluated"]
                if h["candidate_failure_class"] != "authentication_permissions_connectivity"
            ]
            if non_winners:
                self.assertTrue(
                    any(len(h["refuting_evidence_ids"]) >= 1 for h in non_winners),
                    f"Expected refuting evidence on competing hypotheses: {non_winners}",
                )

            # Case 2: Thin evidence fixture must explicitly report diagnosis.verdict == 'inconclusive'.
            res_thin = execute_bundle(
                bundle_path=FIXTURES_DIR / "11_thin_evidence.json",
                out_dir=Path(tmp) / "out_thin_b3",
            )
            self.assertEqual(res_thin.rca_report["diagnosis"].get("verdict"), "inconclusive")

    def test_confidence_factors_documented_and_penalize_missing_telemetry(self) -> None:
        """Confidence Saturation (TDD): Partial telemetry must NOT saturate at 0.95 and must emit documented factors."""
        with tempfile.TemporaryDirectory() as tmp:
            # fx-12 is missing code_or_config AND execution_history/metrics -> must NOT saturate at 0.95!
            res_partial = execute_bundle(
                bundle_path=FIXTURES_DIR / "12_prompt_injection.json",
                out_dir=Path(tmp) / "out_partial",
            )
            conf_p = res_partial.rca_report["diagnosis"]["confidence"]
            self.assertIn("factors", conf_p)
            self.assertGreaterEqual(len(conf_p["factors"]), 4)
            # Factors sum (clamped to [0.05, 0.95]) must transparently explain the final score.
            factor_sum = sum(f["contribution"] for f in conf_p["factors"])
            self.assertAlmostEqual(conf_p["score"], max(0.05, min(0.95, round(factor_sum, 3))), places=2)
            # Partial bundle with 2 missing telemetry categories must NOT saturate at 0.95!
            self.assertLess(conf_p["score"], 0.85)

            # Full rich bundle (fx-02 has alerts, lineage, change, data_profile, run, log, mounted contract)
            # must score strictly higher than partial bundle fx-12.
            res_rich = execute_bundle(
                bundle_path=FIXTURES_DIR / "02_schema_data_contract_change.json",
                out_dir=Path(tmp) / "out_rich",
            )
            conf_r = res_rich.rca_report["diagnosis"]["confidence"]
            self.assertGreater(conf_r["score"], conf_p["score"])
            self.assertEqual(conf_r["level"], "high")

    def _assert_strict_grounding(self, rca: dict) -> None:
        citations_by_id = {c["evidence_id"]: c for c in rca["evidence_citations"]}
        self.assertGreaterEqual(len(citations_by_id), 1)
        for ev_id, citation in citations_by_id.items():
            expected_sha = hashlib.sha256(citation["excerpt"].encode("utf-8")).hexdigest()
            self.assertEqual(citation["content_sha256"], expected_sha, ev_id)

        for step in rca["diagnosis"]["causal_chain"]:
            self.assertGreaterEqual(len(step["evidence_ids"]), 1)
            for eid in step["evidence_ids"]:
                self.assertIn(eid, citations_by_id)

        for event in rca["investigation"]["timeline"]:
            self.assertGreaterEqual(len(event["evidence_ids"]), 1)
            for eid in event["evidence_ids"]:
                self.assertIn(eid, citations_by_id)

        for hyp in rca["investigation"]["hypotheses_evaluated"]:
            for eid in hyp["supporting_evidence_ids"] + hyp["refuting_evidence_ids"]:
                self.assertIn(eid, citations_by_id)


if __name__ == "__main__":
    unittest.main()
