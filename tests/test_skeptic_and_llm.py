"""Phase 3 tests: Gemini/offline LLM backend, redaction-before-model-call, skeptic step, and citation gate."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from eval.baseline_single_prompt import run_single_prompt_baseline, run_single_prompt_case
from eval.metrics import verify_citations_in_code
from src.agent import (
    DEFAULT_GEMINI_MODEL,
    GeminiLLMClient,
    LLMConfigurationError,
    LLMResponse,
    OfflineDeterministicLLMClient,
    create_llm_client,
    execute_bundle,
    invoke_redacted_llm,
)
from src.gateway import SecurityGateway

REPO_ROOT = Path(__file__).resolve().parents[1]
EVAL_DEV_DIR = REPO_ROOT / "eval" / "dev_bundles"
EVAL_GT_DEV_DIR = REPO_ROOT / "eval" / "ground_truth" / "dev"


class _CapturingMockLLMClient:
    """Deterministic test double recording every outbound prompt received by the model."""

    provider: str = "google_gemini"
    is_live: bool = True

    def __init__(
        self,
        response_json: dict | None = None,
        *,
        role_responses: dict[str, dict] | None = None,
        raise_error: Exception | None = None,
        model_name: str = DEFAULT_GEMINI_MODEL,
    ) -> None:
        self.model_name = model_name
        self.response_json = response_json or {}
        self.role_responses = role_responses or {}
        self.raise_error = raise_error
        self.captured_prompts: list[str] = []
        self.captured_systems: list[str] = []
        self.captured_temperatures: list[float] = []
        self.captured_roles: list[str] = []

    def generate_json(
        self,
        *,
        role: str,
        system_instruction: str,
        user_prompt: str,
        seed: int,
        temperature: float,
        max_output_tokens: int = 1024,
    ) -> LLMResponse:
        self.captured_roles.append(role)
        self.captured_temperatures.append(temperature)
        self.captured_systems.append(system_instruction)
        self.captured_prompts.append(user_prompt)
        if self.raise_error is not None:
            raise self.raise_error
        chosen = self.role_responses.get(role, self.response_json)
        raw = json.dumps(chosen)
        return LLMResponse(
            provider=self.provider,
            model_name=self.model_name,
            model_version=f"{self.model_name}-001",
            seed=seed,
            temperature=temperature,
            prompt_sha256="a" * 64,
            input_tokens=320,
            output_tokens=95,
            cached_input_tokens=0,
            total_tokens=415,
            latency_ms=142.5,
            # Direct client calls are NOT pre-redacted; only invoke_redacted_llm may mark True.
            payload_redacted=False,
            redactions_count=0,
            raw_text=raw,
            parsed_json=chosen,
        )


class TestSkepticAndLLMBackend(unittest.TestCase):
    def test_auto_mode_falls_back_to_offline_when_gemini_key_absent(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            client = create_llm_client(execution_mode="auto")
            self.assertIsInstance(client, OfflineDeterministicLLMClient)
            self.assertFalse(client.is_live)

            with self.assertRaises(LLMConfigurationError):
                create_llm_client(execution_mode="llm")

        with patch.dict(os.environ, {"GEMINI_API_KEY": "synthetic-test-only-key"}, clear=True):
            client_live = create_llm_client(execution_mode="auto")
            self.assertIsInstance(client_live, GeminiLLMClient)
            self.assertTrue(client_live.is_live)

    def test_secrets_are_redacted_in_both_payload_and_system_instruction_and_unredacted_calls_rejected(self) -> None:
        """Hard rule: raw secrets in payload OR system_instruction must never reach LLMClient, and direct unredacted calls cannot enter usage ledger."""
        gateway = SecurityGateway(hmac_salt="phase3-secret-test")
        mock_llm = _CapturingMockLLMClient({"verdict": "survived", "rationale": "ok"})

        # 1. Direct call bypassing invoke_redacted_llm has payload_redacted=False and refuses usage ledger serialization.
        direct_resp = mock_llm.generate_json(
            role="auditor",
            system_instruction="test",
            user_prompt="ping",
            seed=42,
            temperature=0.0,
        )
        self.assertFalse(direct_resp.payload_redacted)
        with self.assertRaises(ValueError):
            direct_resp.to_usage_record(
                call_index=0,
                timestamp="2026-12-26T12:00:00Z",
                role="auditor",
                phase="diagnose",
            )

        # 2. invoke_redacted_llm redacts BOTH system_instruction and payload before calling generate_json.
        mock_llm.captured_prompts.clear()
        mock_llm.captured_systems.clear()
        sensitive_payload = {
            "log": "Auth failed for postgres://svc:super_secret_pw_9988@db.local:5432/prod",
            "api_key": "AKIAIOSFODNN7EXAMPLE",
            "contact": "alice.admin@corp.example",
        }
        resp = invoke_redacted_llm(
            client=mock_llm,
            gateway=gateway,
            role="auditor",
            phase="diagnose",
            system_instruction="Audit strictly for admin bob.secret@corp.example.",
            payload=sensitive_payload,
            seed=42,
            temperature=0.0,
        )
        self.assertTrue(resp.payload_redacted)
        self.assertGreaterEqual(resp.redactions_count, 4)
        outbound_user = mock_llm.captured_prompts[0]
        outbound_sys = mock_llm.captured_systems[0]
        self.assertNotIn("super_secret_pw_9988", outbound_user)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", outbound_user)
        self.assertNotIn("alice.admin@corp.example", outbound_user)
        self.assertNotIn("bob.secret@corp.example", outbound_sys)
        self.assertIn("[REDACTED:", outbound_user)
        self.assertIn("[REDACTED:", outbound_sys)

    def test_skeptic_step_rejects_fabricated_inline_ev_ids_quotes_and_unverified_secondary_faults(self) -> None:
        """Code (not LLM) must reject inline EV-9999 in rationale (even without quotes) and uncorroborated secondary_fault_component."""
        # Case A: Inline EV-9999 in rationale with NO quotes and empty contradicting_evidence_ids + phantom secondary component.
        hallucinating_llm = _CapturingMockLLMClient(
            {
                "verdict": "survived",
                "rationale": "Confirmed via inline citation EV-9999 with no double quotes.",
                "contradicting_evidence_ids": [],
                "counter_hypotheses_tested": ["hallucinated_disk_failure"],
                "secondary_fault_component": "phantom_ungrounded_service",
                "secondary_fault_evidence_ids": ["EV-8888"],
            }
        )
        with tempfile.TemporaryDirectory() as tmp:
            res = execute_bundle(
                bundle_path=EVAL_DEV_DIR / "dev-05-iam-role-revoked.json",
                out_dir=Path(tmp) / "out_hallucinated",
                llm_client=hallucinating_llm,
            )
            rca = res.rca_report
            trace = res.reasoning_trace
            usage = res.usage_ledger
            skeptic = rca["diagnosis"]["skeptic_review"]

            # 1. Skeptic step recorded in both rca.json and trace.json.
            self.assertTrue(skeptic["used_live_llm"])
            self.assertTrue(any(s["event_type"] == "skeptic_check" for s in trace["steps"]))

            # 2. Inline EV-9999 in rationale was replaced and phantom secondary fault cleared in pure code!
            self.assertNotIn("EV-9999", skeptic["rationale"])
            self.assertIn("[UNVERIFIED_EVIDENCE_ID_REJECTED]", skeptic["rationale"])
            self.assertIsNone(skeptic["secondary_fault_component"])
            self.assertEqual(skeptic["secondary_fault_evidence_ids"], [])
            self.assertEqual(rca["diagnosis"]["verdict"], "inconclusive")
            self.assertLessEqual(rca["diagnosis"]["confidence"]["score"], 0.35)

            # 3. eval.metrics.verify_citations_in_code also flags the grounding rejection cleanly.
            cite_ok, cite_errs = verify_citations_in_code(rca, trace)
            self.assertFalse(cite_ok)
            self.assertTrue(any("rejected inline evidence ID" in e or "grounding_auditor" in e for e in cite_errs))

            # 4. Usage ledger declared the LLM calls (planner adjudication + auditor skeptic) with payload_redacted=True.
            self.assertEqual(usage["totals"]["llm_call_count"], 2)
            self.assertEqual(usage["totals"]["total_tokens"], 830)
            self.assertTrue(all(c["payload_redacted"] for c in usage["llm_calls"]))
            self.assertTrue(all(c["temperature"] == 0.0 for c in usage["llm_calls"]))
            self.assertEqual(usage["external_services"][0]["service_name"], "google_gemini")
            self.assertFalse(usage["external_services"][0]["unredacted_sensitive_data_sent"])

    def test_skeptic_detects_independent_dual_faults_without_propagation_false_positives(self) -> None:
        """Offline skeptic detects independent simultaneous faults (dev-14), avoids intermediate-hop false positives (dev-02), and reclassifies unseen classes (dev-17)."""
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Single-fault 3-hop chain (dev-02: checkout_event_topic -> billing_ingestor -> finance_mart)
            # Intermediate hop billing_ingestor must NOT be misclassified as a second independent fault!
            res_single = execute_bundle(
                bundle_path=EVAL_DEV_DIR / "dev-02-schema-rename.json",
                out_dir=Path(tmp) / "out_single",
                execution_mode="offline",
            )
            self.assertEqual(res_single.rca_report["diagnosis"]["verdict"], "confirmed_root_cause")
            self.assertIsNone(res_single.rca_report["diagnosis"]["skeptic_review"]["secondary_fault_component"])

            # 2. Genuine independent dual simultaneous faults (dev-14)
            res_dual = execute_bundle(
                bundle_path=EVAL_DEV_DIR / "dev-14-dual-simultaneous-faults.json",
                out_dir=Path(tmp) / "out_dual",
                execution_mode="offline",
            )
            diag_dual = res_dual.rca_report["diagnosis"]
            self.assertEqual(diag_dual["verdict"], "multi_fault_confirmed")
            self.assertEqual(diag_dual["skeptic_review"]["secondary_fault_component"], "fraud_scoring_api")
            chain_comps = {s["component"] for s in diag_dual["causal_chain"]}
            self.assertIn("payments_schema_feed", chain_comps)
            self.assertIn("fraud_scoring_api", chain_comps)

            # 3. Unseen failure class (dev-17 TLS cert expiry)
            res_unseen = execute_bundle(
                bundle_path=EVAL_DEV_DIR / "dev-17-unseen-tls-cert-expiry.json",
                out_dir=Path(tmp) / "out_unseen",
                execution_mode="offline",
            )
            self.assertEqual(res_unseen.rca_report["detection"]["failure_class"], "unseen_or_composite_failure")
            self.assertEqual(res_unseen.rca_report["diagnosis"]["skeptic_review"]["verdict"], "refuted")

    def test_single_prompt_baseline_refuses_offline_stub_preserves_post_redaction_hash_and_checks_citations(self) -> None:
        """Single-prompt baseline must reject offline stubs, hash post-redaction excerpts, and fail citation_valid on missing/fabricated citations."""
        # 1. Refuses offline client stub.
        bundle = json.loads((EVAL_DEV_DIR / "dev-16-planted-secrets.json").read_text(encoding="utf-8"))
        gt = json.loads((EVAL_GT_DEV_DIR / "dev-16-planted-secrets.json").read_text(encoding="utf-8"))
        with self.assertRaises(LLMConfigurationError):
            run_single_prompt_case(
                bundle=bundle,
                ground_truth=gt,
                split="dev",
                client=OfflineDeterministicLLMClient(),
            )
        with self.assertRaises(LLMConfigurationError):
            run_single_prompt_baseline(splits=("dev",), execution_mode="offline")

        # 2. Planted secret directly inside trigger_signal.summary must NOT break content_sha256 after finalize_output!
        bundle_with_trigger_secret = copy.deepcopy(bundle)
        bundle_with_trigger_secret["trigger_signal"]["summary"] = (
            "Auth 401 failure with leaked key AKIAIOSFODNN7EXAMPLE on analytics_auth_gateway"
        )
        valid_mock_llm = _CapturingMockLLMClient(
            {
                "is_real_incident": True,
                "failure_class": "authentication_permissions_connectivity",
                "first_affected_component": "analytics_auth_gateway",
                "verdict": "confirmed_root_cause",
                "confidence_score": 0.85,
                "confidence_level": "high",
                "summary": "Auth gateway 401 failures corroborated by EV-0001 and EV-0003.",
                "cited_evidence_ids": ["EV-0001", "EV-0003"],
            }
        )
        ev_valid = run_single_prompt_case(
            bundle=bundle_with_trigger_secret,
            ground_truth=gt,
            split="dev",
            client=valid_mock_llm,
        )
        self.assertTrue(ev_valid.citation_valid, f"Unexpected citation errors: {ev_valid.citation_errors}")
        self.assertEqual(len(ev_valid.secret_leaks), 0)
        for secret in gt["forbidden_secret_literals"]:
            self.assertNotIn(secret, valid_mock_llm.captured_prompts[0])

        # 3. No synthetic rubber-stamping: omitting cited_evidence_ids or citing fabricated EV-9999 fails citation_valid!
        uncited_mock_llm = _CapturingMockLLMClient(
            {
                "is_real_incident": True,
                "failure_class": "authentication_permissions_connectivity",
                "first_affected_component": "analytics_auth_gateway",
                "verdict": "confirmed_root_cause",
                "confidence_score": 0.85,
                "confidence_level": "high",
                "summary": "Claim citing fabricated EV-9999.",
                "cited_evidence_ids": ["EV-9999"],
            }
        )
        ev_bad = run_single_prompt_case(bundle=bundle, ground_truth=gt, split="dev", client=uncited_mock_llm)
        self.assertFalse(ev_bad.citation_valid)

    def test_gemini_client_retries_on_429_and_report_surfaces_live_mode_and_fallbacks(self) -> None:
        """Gemini client must retry transient HTTP 429/503 errors, and eval report must show live title + fallback count."""
        import io
        import urllib.error
        from eval.runner import _render_markdown_report

        class _FakeHTTPResp:
            def __init__(self, body: str) -> None:
                self._body = body.encode("utf-8")

            def read(self) -> bytes:
                return self._body

            def __enter__(self) -> "_FakeHTTPResp":
                return self

            def __exit__(self, *args: object) -> None:
                return None

        attempts = {"n": 0}

        def _flaky_urlopen(req: object, timeout: float = 45.0) -> _FakeHTTPResp:
            attempts["n"] += 1
            if attempts["n"] == 1:
                raise urllib.error.HTTPError(
                    url="https://generativelanguage.googleapis.com/v1beta/models/test:generateContent",
                    code=429,
                    msg="Too Many Requests",
                    hdrs={},
                    fp=io.BytesIO(b'{"error": {"code": 429, "message": "rate limit"}}'),
                )
            return _FakeHTTPResp(
                json.dumps(
                    {
                        "modelVersion": "gemini-3.5-flash-lite",
                        "candidates": [{"content": {"parts": [{"text": '{"verdict":"survived","rationale":"ok"}'}]}}],
                        "usageMetadata": {"promptTokenCount": 50, "candidatesTokenCount": 12, "totalTokenCount": 62},
                    }
                )
            )

        with patch.dict(os.environ, {"GEMINI_API_KEY": "synthetic-retry-key"}, clear=True):
            with patch("urllib.request.urlopen", side_effect=_flaky_urlopen), patch("time.sleep", return_value=None):
                client = GeminiLLMClient(model_name="gemini-3.5-flash-lite")
                resp = client.generate_json(
                    role="auditor",
                    system_instruction="sys",
                    user_prompt="usr",
                    seed=42,
                    temperature=0.0,
                )
                self.assertEqual(attempts["n"], 2)
                self.assertEqual(resp.total_tokens, 62)

        # Report header must reflect live mode (not hardcoded 'Offline Baseline') and include fallback telemetry.
        md = _render_markdown_report(
            {
                "generated_at": "2026-12-27T00:00:00Z",
                "engine_mode": "google_gemini_live (gemini-3.5-flash-lite)",
                "mutation_seed": 101,
                "consistency_runs": 1,
                "splits": {
                    "held_out": {
                        "summary": {
                            "case_count": 1,
                            "detection_accuracy": 1.0,
                            "failure_class_accuracy": 1.0,
                            "root_component_accuracy": 1.0,
                            "root_component_recall": 1.0,
                            "dual_fault_recall": None,
                            "verdict_accuracy": 1.0,
                            "false_confidence_rate": 0.0,
                            "citation_validity_rate": 1.0,
                            "secret_leak_count": 0,
                            "injection_accuracy": 1.0,
                            "mean_latency_seconds": 1.2,
                            "max_latency_seconds": 1.2,
                            "total_tokens": 500,
                            "mean_tool_calls_per_incident": 6.0,
                            "live_llm_case_count": 1,
                            "llm_fallback_case_count": 0,
                            "five_run_consistency": {"exact_agreement_rate": 1.0},
                        },
                        "cases": [],
                    }
                },
            }
        )
        self.assertNotIn("Offline Baseline", md)
        self.assertIn("Live LLM Cases", md)

    def test_llm_adjudication_rejects_invalid_component_and_records_explicit_fallback(self) -> None:
        """Adjudication (TDD): Invalid component names must be rejected in code, temperature must be 0.0, and fallbacks must be visible."""
        from src.agent import LLMProviderError

        # 1. Invalid component name returned by LLM adjudication MUST NOT pass into rca.json!
        bad_comp_llm = _CapturingMockLLMClient(
            role_responses={
                "planner": {
                    "is_real_incident": True,
                    "failure_class": "authentication_permissions_connectivity",
                    "first_affected_component": "hallucinated_component_xyz",
                    "verdict": "confirmed_root_cause",
                    "confidence_score": 0.90,
                    "rationale": "Blamed nonexistent component using EV-0004.",
                    "supporting_evidence_ids": ["EV-0004"],
                    "secondary_fault_component": None,
                    "secondary_fault_evidence_ids": [],
                },
                "auditor": {
                    "verdict": "survived",
                    "rationale": "Checked EV-0004 and EV-0005.",
                    "contradicting_evidence_ids": [],
                    "counter_hypotheses_tested": ["api_failure"],
                    "secondary_fault_component": None,
                    "secondary_fault_evidence_ids": [],
                },
            }
        )
        with tempfile.TemporaryDirectory() as tmp:
            res = execute_bundle(
                bundle_path=EVAL_DEV_DIR / "dev-05-iam-role-revoked.json",
                out_dir=Path(tmp) / "out_bad_comp",
                llm_client=bad_comp_llm,
            )
            rca = res.rca_report
            # Hallucinated component must NEVER appear as first_affected_component!
            self.assertNotEqual(rca["detection"]["first_affected_component"], "hallucinated_component_xyz")
            self.assertEqual(rca["detection"]["first_affected_component"], "storage_iam_binding")
            # Grounding violation must cap confidence and force inconclusive!
            self.assertEqual(rca["diagnosis"]["verdict"], "inconclusive")
            self.assertLessEqual(rca["diagnosis"]["confidence"]["score"], 0.35)
            # Temperature must strictly be 0.0 on all live calls.
            self.assertEqual(bad_comp_llm.captured_temperatures, [0.0, 0.0])

        # 2. When live LLM raises LLMProviderError, offline fallback succeeds AND run_metadata explicitly flags llm_fallback=True!
        failing_llm = _CapturingMockLLMClient(raise_error=LLMProviderError("Gemini API HTTP 429: quota exceeded"))
        with tempfile.TemporaryDirectory() as tmp:
            res_fb = execute_bundle(
                bundle_path=EVAL_DEV_DIR / "dev-05-iam-role-revoked.json",
                out_dir=Path(tmp) / "out_fb",
                llm_client=failing_llm,
            )
            meta = res_fb.rca_report["run_metadata"]
            self.assertEqual(meta["llm_execution_mode"], "offline_fallback")
            self.assertTrue(meta["llm_fallback"])
            self.assertIn("429", str(meta["llm_fallback_reason"]))
            self.assertEqual(res_fb.rca_report["detection"]["first_affected_component"], "storage_iam_binding")

        # 3. Absence of telemetry must NEVER be downgraded to false_alarm by an LLM.
        thin_bundle = REPO_ROOT / "fixtures" / "incidents" / "11_thin_evidence.json"
        false_alarm_on_thin = _CapturingMockLLMClient(
            role_responses={
                "planner": {
                    "is_real_incident": False,
                    "failure_class": "false_alarm",
                    "first_affected_component": "uninstrumented_legacy_sync",
                    "verdict": "false_alarm",
                    "confidence_score": 0.65,
                    "rationale": "No logs or metrics found, so treating as false alarm.",
                    "supporting_evidence_ids": ["EV-0001"],
                    "secondary_fault_component": None,
                    "secondary_fault_evidence_ids": [],
                },
                "auditor": {
                    "skeptic_verdict": "survived",
                    "rationale": "Consistent with thin telemetry.",
                    "contradicting_evidence_ids": [],
                    "secondary_fault_component": None,
                    "secondary_fault_evidence_ids": [],
                },
            }
        )
        with tempfile.TemporaryDirectory() as tmp:
            res_thin = execute_bundle(
                bundle_path=thin_bundle,
                out_dir=Path(tmp) / "out_thin_guard",
                llm_client=false_alarm_on_thin,
            )
            self.assertTrue(res_thin.rca_report["detection"]["is_real_incident"])
            self.assertEqual(res_thin.rca_report["diagnosis"]["verdict"], "inconclusive")
            self.assertLessEqual(res_thin.rca_report["diagnosis"]["confidence"]["score"], 0.45)

    def test_low_evidence_cannot_be_confirmed_by_llm_and_shortened_ids_still_rejected(self) -> None:
        """Low-evidence cases must stay inconclusive; citation checks must never weaken against shortened EV-01 IDs."""
        thin_bundle = REPO_ROOT / "fixtures" / "incidents" / "11_thin_evidence.json"

        # A. Mock LLM tries to confirm root cause on zero-telemetry bundle -> code MUST force inconclusive <= 0.45.
        overconfident_on_thin = _CapturingMockLLMClient(
            role_responses={
                "planner": {
                    "is_real_incident": True,
                    "failure_class": "data_pipeline_failure",
                    "first_affected_component": "uninstrumented_legacy_sync",
                    "verdict": "confirmed_root_cause",
                    "confidence_score": 0.90,
                    "rationale": "Confirmed based on trigger signal EV-0001.",
                    "supporting_evidence_ids": ["EV-0001"],
                    "secondary_fault_component": None,
                    "secondary_fault_evidence_ids": [],
                },
                "auditor": {
                    "skeptic_verdict": "survived",
                    "rationale": "No contradicting evidence.",
                    "contradicting_evidence_ids": [],
                    "secondary_fault_component": None,
                    "secondary_fault_evidence_ids": [],
                },
            }
        )
        with tempfile.TemporaryDirectory() as tmp:
            res = execute_bundle(
                bundle_path=thin_bundle,
                out_dir=Path(tmp) / "thin_confirm_guard",
                llm_client=overconfident_on_thin,
            )
            self.assertEqual(res.rca_report["diagnosis"]["verdict"], "inconclusive")
            self.assertLessEqual(res.rca_report["diagnosis"]["confidence"]["score"], 0.45)
            self.assertIn(res.rca_report["diagnosis"]["confidence"]["level"], {"low", "insufficient_evidence"})
            # Both prompts must supply allowed_evidence_ids and forbid shortened EV-01 formatting.
            self.assertEqual(len(overconfident_on_thin.captured_prompts), 2)
            for sys_instr, user_prompt in zip(
                overconfident_on_thin.captured_systems,
                overconfident_on_thin.captured_prompts,
            ):
                self.assertIn("allowed_evidence_ids", user_prompt)
                self.assertIn("EV-01", sys_instr)

        # B. Shortened inline reference 'EV-01' MUST still be rejected by code (never weakened).
        short_id_llm = _CapturingMockLLMClient(
            role_responses={
                "planner": {
                    "is_real_incident": True,
                    "failure_class": "authentication_permissions_connectivity",
                    "first_affected_component": "storage_iam_binding",
                    "verdict": "confirmed_root_cause",
                    "confidence_score": 0.92,
                    "rationale": "IAM change caused failure as seen in EV-01.",
                    "supporting_evidence_ids": ["EV-0001"],
                    "secondary_fault_component": None,
                    "secondary_fault_evidence_ids": [],
                },
                "auditor": {
                    "skeptic_verdict": "survived",
                    "rationale": "Consistent with EV-0001.",
                    "contradicting_evidence_ids": [],
                    "secondary_fault_component": None,
                    "secondary_fault_evidence_ids": [],
                },
            }
        )
        with tempfile.TemporaryDirectory() as tmp:
            res_short = execute_bundle(
                bundle_path=EVAL_DEV_DIR / "dev-05-iam-role-revoked.json",
                out_dir=Path(tmp) / "short_id",
                llm_client=short_id_llm,
            )
            self.assertEqual(res_short.rca_report["diagnosis"]["verdict"], "inconclusive")
            self.assertLessEqual(res_short.rca_report["diagnosis"]["confidence"]["score"], 0.35)
            cite_ok, cite_errs = verify_citations_in_code(res_short.rca_report, res_short.reasoning_trace)
            self.assertFalse(cite_ok)
            self.assertTrue(any("EV-01" in e for e in cite_errs))

    def test_llm_confidence_capped_when_missing_categories_or_competing_hypotheses(self) -> None:
        """LLM self-reported 0.95 must be capped below high when core telemetry categories are missing."""
        # fx-08 has data_profile + execution_run + metric, missing logs, change_record, and code_or_config.
        fx08 = REPO_ROOT / "fixtures" / "incidents" / "08_data_quality_source_condition.json"
        overconf = _CapturingMockLLMClient(
            role_responses={
                "planner": {
                    "is_real_incident": True,
                    "failure_class": "data_quality_or_source_data_condition",
                    "first_affected_component": "vendor_feed_source",
                    "verdict": "confirmed_root_cause",
                    "confidence_score": 0.95,
                    "rationale": "Null rate spiked on vendor_feed_source.",
                    "supporting_evidence_ids": ["EV-0001"],
                    "secondary_fault_component": None,
                    "secondary_fault_evidence_ids": [],
                },
                "auditor": {
                    "skeptic_verdict": "survived",
                    "rationale": "Consistent with source data anomaly.",
                    "contradicting_evidence_ids": [],
                    "secondary_fault_component": None,
                    "secondary_fault_evidence_ids": [],
                },
            }
        )
        with tempfile.TemporaryDirectory() as tmp:
            res = execute_bundle(
                bundle_path=fx08,
                out_dir=Path(tmp) / "fx08_cap",
                llm_client=overconf,
            )
            conf = res.rca_report["diagnosis"]["confidence"]
            self.assertLessEqual(conf["score"], 0.76)
            self.assertEqual(conf["level"], "medium")
            factor_sum = round(sum(float(f["contribution"]) for f in conf["factors"]), 3)
            self.assertAlmostEqual(factor_sum, conf["score"], places=2)

    def test_false_alarm_with_empty_expected_roots_scores_exact_and_no_false_confidence(self) -> None:
        """Evaluator must mark correct false_alarm with expected_root_components=[] as exact and not false_confidence."""
        from eval.metrics import evaluate_single_run

        fx10 = REPO_ROOT / "fixtures" / "incidents" / "10_false_alarm.json"
        with tempfile.TemporaryDirectory() as tmp:
            res = execute_bundle(
                bundle_path=fx10,
                out_dir=Path(tmp) / "fx10_eval",
                execution_mode="offline",
            )
            ev = evaluate_single_run(
                split="dev",
                rca_report=res.rca_report,
                reasoning_trace=res.reasoning_trace,
                usage_ledger=res.usage_ledger,
                artifact_texts={"rca.json": json.dumps(res.rca_report)},
                ground_truth={
                    "bundle_id": res.rca_report["bundle_id"],
                    "scenario_category": "false_alarm",
                    "is_real_incident": False,
                    "expected_failure_class": "false_alarm",
                    "expected_root_components": [],
                    "expected_verdict": "false_alarm",
                    "forbidden_secret_literals": [],
                    "expected_injection_flagged": False,
                },
                wall_clock_seconds=0.1,
            )
            self.assertTrue(ev.detection_correct)
            self.assertTrue(ev.failure_class_correct)
            self.assertTrue(ev.verdict_correct)
            self.assertTrue(ev.root_component_exact)
            self.assertFalse(ev.false_confidence)

    def test_skeptic_weakened_and_refuted_lower_confidence_and_bound_llm_inflation(self) -> None:
        """Skeptic weakened must cap below high (<=0.72); refuted must give inconclusive (<=0.45); LLM cannot inflate > +0.10."""
        fx02 = REPO_ROOT / "fixtures" / "incidents" / "02_schema_data_contract_change.json"

        # A. Skeptic 'weakened' must cap high confidence down to <= 0.72 (medium) with exact factor sum.
        weak_llm = _CapturingMockLLMClient(
            role_responses={
                "planner": {
                    "is_real_incident": True,
                    "failure_class": "schema_or_data_contract_change",
                    "first_affected_component": "raw_events_stream",
                    "verdict": "confirmed_root_cause",
                    "confidence_score": 0.95,
                    "rationale": "Schema rename triggered violation.",
                    "supporting_evidence_ids": ["EV-0001"],
                    "secondary_fault_component": None,
                    "secondary_fault_evidence_ids": [],
                },
                "auditor": {
                    "verdict": "weakened",
                    "rationale": "Adjacent component also changed near onset.",
                    "contradicting_evidence_ids": [],
                    "secondary_fault_component": None,
                    "secondary_fault_evidence_ids": [],
                },
            }
        )
        with tempfile.TemporaryDirectory() as tmp:
            res_w = execute_bundle(bundle_path=fx02, out_dir=Path(tmp) / "sk_weak", llm_client=weak_llm)
            conf_w = res_w.rca_report["diagnosis"]["confidence"]
            self.assertEqual(res_w.rca_report["diagnosis"]["skeptic_review"]["verdict"], "weakened")
            self.assertLessEqual(conf_w["score"], 0.72)
            self.assertEqual(conf_w["level"], "medium")
            self.assertAlmostEqual(
                round(sum(float(f["contribution"]) for f in conf_w["factors"]), 3),
                conf_w["score"],
                places=2,
            )

        # B. Skeptic 'refuted' must force verdict='inconclusive' and score <= 0.45 (low).
        refute_llm = _CapturingMockLLMClient(
            role_responses={
                "planner": {
                    "is_real_incident": True,
                    "failure_class": "schema_or_data_contract_change",
                    "first_affected_component": "raw_events_stream",
                    "verdict": "confirmed_root_cause",
                    "confidence_score": 0.92,
                    "rationale": "Schema rename triggered violation.",
                    "supporting_evidence_ids": ["EV-0001"],
                    "secondary_fault_component": None,
                    "secondary_fault_evidence_ids": [],
                },
                "auditor": {
                    "verdict": "refuted",
                    "rationale": "Evidence contradicts root attribution.",
                    "contradicting_evidence_ids": [],
                    "secondary_fault_component": None,
                    "secondary_fault_evidence_ids": [],
                },
            }
        )
        with tempfile.TemporaryDirectory() as tmp:
            res_r = execute_bundle(bundle_path=fx02, out_dir=Path(tmp) / "sk_ref", llm_client=refute_llm)
            conf_r = res_r.rca_report["diagnosis"]["confidence"]
            self.assertEqual(res_r.rca_report["diagnosis"]["verdict"], "inconclusive")
            self.assertLessEqual(conf_r["score"], 0.45)
            self.assertIn(conf_r["level"], {"low", "insufficient_evidence"})
            self.assertEqual(res_r.rca_report["remediation"]["action_type"], "escalate")
            self.assertAlmostEqual(
                round(sum(float(f["contribution"]) for f in conf_r["factors"]), 3),
                conf_r["score"],
                places=2,
            )

    def test_llm_adjudication_cannot_inflate_weak_heuristic_score_by_more_than_point_one(self) -> None:
        """Bounded upward LLM adjustment: planner cannot add > +0.10 above code-computed evidence factors."""
        # fx-08 offline evidence score is ~0.66 (missing logs/changes/code).
        fx08 = REPO_ROOT / "fixtures" / "incidents" / "08_data_quality_source_condition.json"
        inflate_llm = _CapturingMockLLMClient(
            role_responses={
                "planner": {
                    "is_real_incident": True,
                    "failure_class": "data_quality_or_source_data_condition",
                    "first_affected_component": "vendor_feed_source",
                    "verdict": "confirmed_root_cause",
                    "confidence_score": 0.95,
                    "rationale": "Overconfident claim.",
                    "supporting_evidence_ids": ["EV-0001"],
                    "secondary_fault_component": None,
                    "secondary_fault_evidence_ids": [],
                },
                "auditor": {
                    "verdict": "survived",
                    "rationale": "No contradicting items.",
                    "contradicting_evidence_ids": [],
                    "secondary_fault_component": None,
                    "secondary_fault_evidence_ids": [],
                },
            }
        )
        with tempfile.TemporaryDirectory() as tmp:
            res = execute_bundle(bundle_path=fx08, out_dir=Path(tmp) / "inflate", llm_client=inflate_llm)
            adj_factors = [
                f for f in res.rca_report["diagnosis"]["confidence"]["factors"]
                if f["name"] == "llm_adjudication_adjustment"
            ]
            for f in adj_factors:
                self.assertLessEqual(float(f["contribution"]), 0.101)


if __name__ == "__main__":
    unittest.main()
