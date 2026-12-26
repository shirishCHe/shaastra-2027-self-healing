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

    def __init__(self, response_json: dict, *, model_name: str = DEFAULT_GEMINI_MODEL) -> None:
        self.model_name = model_name
        self.response_json = response_json
        self.captured_prompts: list[str] = []
        self.captured_systems: list[str] = []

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
        self.captured_systems.append(system_instruction)
        self.captured_prompts.append(user_prompt)
        raw = json.dumps(self.response_json)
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
            parsed_json=self.response_json,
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

            # 4. Usage ledger declared the LLM call with payload_redacted=True and exact tokens.
            self.assertEqual(usage["totals"]["llm_call_count"], 1)
            self.assertEqual(usage["totals"]["total_tokens"], 415)
            self.assertTrue(usage["llm_calls"][0]["payload_redacted"])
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


if __name__ == "__main__":
    unittest.main()
