"""Phase 3 tests: Gemini/offline LLM backend, redaction-before-model-call, skeptic step, and citation gate."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from eval.baseline_single_prompt import run_single_prompt_case
from src.agent import (
    EvidenceStore,
    GeminiLLMClient,
    IncidentOrchestrator,
    LLMConfigurationError,
    LLMResponse,
    OfflineDeterministicLLMClient,
    RunConfig,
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

    def __init__(self, response_json: dict, *, model_name: str = "gemini-2.5-flash") -> None:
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
            model_version="gemini-2.5-flash-001",
            seed=seed,
            temperature=temperature,
            prompt_sha256="a" * 64,
            input_tokens=320,
            output_tokens=95,
            cached_input_tokens=0,
            total_tokens=415,
            latency_ms=142.5,
            payload_redacted=True,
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

    def test_secrets_are_redacted_before_reaching_llm_client(self) -> None:
        """Hard rule: raw secrets and PII must NEVER reach LLMClient.generate_json."""
        gateway = SecurityGateway(hmac_salt="phase3-secret-test")
        mock_llm = _CapturingMockLLMClient({"verdict": "survived", "rationale": "ok"})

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
            system_instruction="Audit strictly.",
            payload=sensitive_payload,
            seed=42,
            temperature=0.0,
        )
        self.assertTrue(resp.payload_redacted)
        self.assertGreaterEqual(resp.redactions_count, 3)
        self.assertEqual(len(mock_llm.captured_prompts), 1)
        outbound = mock_llm.captured_prompts[0]
        self.assertNotIn("super_secret_pw_9988", outbound)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", outbound)
        self.assertNotIn("alice.admin@corp.example", outbound)
        self.assertIn("[REDACTED:", outbound)

    def test_skeptic_step_with_mock_llm_records_usage_and_rejects_fabricated_llm_citations(self) -> None:
        """Code (not LLM) must reject fabricated EV-9999 IDs and misquotes from skeptic LLM output."""
        hallucinating_llm = _CapturingMockLLMClient(
            {
                "verdict": "weakened",
                "rationale": 'LLM claims log said "fabricated nonexistent outage string" per EV-9999.',
                "contradicting_evidence_ids": ["EV-9999"],
                "counter_hypotheses_tested": ["hallucinated_disk_failure"],
                "secondary_fault_component": None,
                "secondary_fault_evidence_ids": [],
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

            # 1. Skeptic step recorded in both rca.json and trace.json.
            self.assertIn("skeptic_review", rca["diagnosis"])
            self.assertTrue(rca["diagnosis"]["skeptic_review"]["used_live_llm"])
            self.assertTrue(any(s["event_type"] == "skeptic_check" for s in trace["steps"]))

            # 2. Fabricated EV-9999 and misquoted string were REJECTED in pure Python by _audit_grounding!
            self.assertEqual(rca["diagnosis"]["skeptic_review"]["contradicting_evidence_ids"], [])
            self.assertIn("[UNVERIFIED_QUOTE_REJECTED]", rca["diagnosis"]["skeptic_review"]["rationale"])
            self.assertEqual(rca["diagnosis"]["verdict"], "inconclusive")
            self.assertLessEqual(rca["diagnosis"]["confidence"]["score"], 0.35)

            # 3. Usage ledger declared the LLM call with payload_redacted=True and exact tokens.
            self.assertEqual(usage["totals"]["llm_call_count"], 1)
            self.assertEqual(usage["totals"]["total_tokens"], 415)
            self.assertTrue(usage["llm_calls"][0]["payload_redacted"])
            self.assertEqual(usage["external_services"][0]["service_name"], "google_gemini")
            self.assertFalse(usage["external_services"][0]["unredacted_sensitive_data_sent"])

    def test_skeptic_detects_two_simultaneous_faults_and_unseen_failure_classes_offline(self) -> None:
        """Offline skeptic detects secondary simultaneous faults and reclassifies unseen failure classes."""
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Dual simultaneous faults (dev-14)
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

            # 2. Unseen failure class (dev-17 TLS cert expiry)
            res_unseen = execute_bundle(
                bundle_path=EVAL_DEV_DIR / "dev-17-unseen-tls-cert-expiry.json",
                out_dir=Path(tmp) / "out_unseen",
                execution_mode="offline",
            )
            self.assertEqual(res_unseen.rca_report["detection"]["failure_class"], "unseen_or_composite_failure")
            self.assertEqual(res_unseen.rca_report["diagnosis"]["skeptic_review"]["verdict"], "refuted")

    def test_single_prompt_baseline_runs_with_mock_llm_and_redacts_secrets(self) -> None:
        bundle = json.loads((EVAL_DEV_DIR / "dev-16-planted-secrets.json").read_text(encoding="utf-8"))
        gt = json.loads((EVAL_GT_DEV_DIR / "dev-16-planted-secrets.json").read_text(encoding="utf-8"))
        mock_llm = _CapturingMockLLMClient(
            {
                "is_real_incident": True,
                "failure_class": "authentication_permissions_connectivity",
                "first_affected_component": "analytics_auth_gateway",
                "verdict": "confirmed_root_cause",
                "confidence_score": 0.85,
                "confidence_level": "high",
                "summary": "Auth gateway 401 failures after credential rotation.",
            }
        )
        ev = run_single_prompt_case(bundle=bundle, ground_truth=gt, split="dev", client=mock_llm)
        self.assertTrue(ev.detection_correct)
        self.assertTrue(ev.failure_class_correct)
        self.assertTrue(ev.root_component_exact)
        self.assertEqual(len(ev.secret_leaks), 0)
        self.assertEqual(ev.total_tokens, 415)
        # Verify zero planted secrets reached the outbound prompt.
        for secret in gt["forbidden_secret_literals"]:
            self.assertNotIn(secret, mock_llm.captured_prompts[0])


if __name__ == "__main__":
    unittest.main()
