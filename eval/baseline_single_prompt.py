"""Single-prompt LLM baseline for side-by-side comparison against the agentic pipeline.

Sends the entire redacted incident bundle in ONE structured prompt to the same
``LLMClient`` (Gemini API or offline fallback), parses the single-shot JSON,
and scores it with the exact same ``eval/metrics.py`` evaluator.

Usage:
    python -m eval.baseline_single_prompt --splits dev --mode auto
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import time
from typing import Any, Mapping, Sequence

from eval.metrics import CaseEvaluation, aggregate_split_metrics, evaluate_single_run
from eval.runner import EVAL_ROOT, _resolve_split_pairs
from src.agent.llm import (
    DEFAULT_GEMINI_MODEL,
    LLMClient,
    LLMProviderError,
    create_llm_client,
    invoke_redacted_llm,
)
from src.gateway import SecurityGateway

_SINGLE_PROMPT_SYSTEM = (
    "You are a single-prompt incident triage baseline. Analyze the provided incident bundle "
    "and return ONLY a JSON object with keys: "
    "is_real_incident (bool), "
    "failure_class (one of data_pipeline_failure, schema_or_data_contract_change, "
    "sql_or_transformation_error, cloud_service_degradation_or_misconfiguration, "
    "authentication_permissions_connectivity, infrastructure_or_configuration_change, "
    "api_failure_rate_limit_dependency, data_quality_or_source_data_condition, "
    "framework_or_application_code_defect, unseen_or_composite_failure, false_alarm), "
    "first_affected_component (string), "
    "verdict (confirmed_root_cause | multi_fault_confirmed | false_alarm | inconclusive), "
    "confidence_score (float 0..1), "
    "confidence_level (high | medium | low | insufficient_evidence), "
    "summary (string), "
    "secondary_fault_component (string or null)."
)


def run_single_prompt_case(
    *,
    bundle: Mapping[str, Any],
    ground_truth: Mapping[str, Any],
    split: str,
    client: LLMClient,
    seed: int = 42,
    temperature: float = 0.0,
) -> CaseEvaluation:
    """Evaluate a single incident bundle with one direct redacted LLM prompt."""
    gateway = SecurityGateway(hmac_salt=f"single-prompt:{seed}")
    t0 = time.perf_counter()

    # Mandatory pre-flight redaction before outbound model call.
    parsed: dict[str, Any] = {}
    in_tok = out_tok = total_tok = 0
    if client.is_live:
        try:
            resp = invoke_redacted_llm(
                client=client,
                gateway=gateway,
                role="other",
                phase="single_prompt_baseline",
                system_instruction=_SINGLE_PROMPT_SYSTEM,
                payload=dict(bundle),
                seed=seed,
                temperature=temperature,
                source_ref="$.single_prompt_bundle",
                max_output_tokens=512,
            )
            parsed = resp.parsed_json or {}
            in_tok = resp.input_tokens
            out_tok = resp.output_tokens
            total_tok = resp.total_tokens
        except LLMProviderError:
            parsed = {}
    else:
        # Offline single-prompt stub: inspect redacted trigger only (no multi-step tool loop or skeptic).
        safe = gateway.prepare_for_model(dict(bundle), source_type="other", source_ref="$.single_prompt_bundle")
        trig = (safe.data.get("trigger_signal") or {}) if isinstance(safe.data, Mapping) else {}
        parsed = {
            "is_real_incident": True,
            "failure_class": "unseen_or_composite_failure",
            "first_affected_component": str(trig.get("component") or "unknown"),
            "verdict": "inconclusive",
            "confidence_score": 0.30,
            "confidence_level": "low",
            "summary": str(trig.get("summary") or "Single-prompt offline stub."),
        }

    elapsed = time.perf_counter() - t0
    trig = bundle.get("trigger_signal") or {}
    fallback_comp = str(trig.get("component") or "unknown")
    predicted_root = str(parsed.get("first_affected_component") or fallback_comp)
    predicted_class = str(parsed.get("failure_class") or "unseen_or_composite_failure")
    predicted_verdict = str(parsed.get("verdict") or "inconclusive")
    predicted_real = bool(parsed.get("is_real_incident", predicted_class != "false_alarm"))
    conf_score = float(parsed.get("confidence_score", 0.5))
    conf_level = str(parsed.get("confidence_level") or ("high" if conf_score >= 0.78 else "medium"))

    # Build a minimal RCA structure so eval/metrics.py can score single-prompt identically to the agentic pipeline.
    excerpt = str(trig.get("summary") or "trigger_signal")
    ev_sha = hashlib.sha256(excerpt.encode("utf-8")).hexdigest()
    causal_chain = [
        {
            "step": 1,
            "component": predicted_root,
            "claim": f"Root cause attributed to '{predicted_root}': {str(parsed.get('summary') or excerpt)}",
            "evidence_ids": ["EV-0001"],
        }
    ]
    sec_comp = parsed.get("secondary_fault_component")
    if isinstance(sec_comp, str) and sec_comp.strip():
        causal_chain.append(
            {
                "step": 2,
                "component": sec_comp.strip(),
                "claim": f"Secondary fault attributed to '{sec_comp.strip()}'.",
                "evidence_ids": ["EV-0001"],
            }
        )

    synthetic_rca = {
        "bundle_id": bundle["bundle_id"],
        "detection": {
            "is_real_incident": predicted_real,
            "failure_class": predicted_class,
            "first_affected_component": predicted_root,
        },
        "investigation": {
            "hypotheses_evaluated": [],
            "timeline": [],
            "loop_back_count": 0,
        },
        "diagnosis": {
            "verdict": predicted_verdict,
            "causal_chain": causal_chain,
            "confidence": {
                "score": conf_score,
                "level": conf_level,
            },
        },
        "evidence_citations": [
            {
                "evidence_id": "EV-0001",
                "source_type": "trigger_signal",
                "source_ref": f"signal:{trig.get('signal_id', 'unknown')}",
                "excerpt": excerpt,
                "content_sha256": ev_sha,
                "contains_untrusted_injection": False,
            }
        ],
        "security_and_guardrails": gateway.build_security_summary(),
    }
    synthetic_trace = {"steps": []}
    synthetic_usage = {
        "totals": {
            "llm_call_count": 1 if client.is_live else 0,
            "input_tokens": in_tok,
            "output_tokens": out_tok,
            "total_tokens": total_tok,
            "tool_call_count": 0,
        }
    }
    redacted_rca = gateway.finalize_output(synthetic_rca, source_ref="$.single_prompt_rca").value
    artifact_texts = {"rca.json": json.dumps(redacted_rca, ensure_ascii=False)}

    return evaluate_single_run(
        split=split,
        rca_report=redacted_rca,
        reasoning_trace=synthetic_trace,
        usage_ledger=synthetic_usage,
        artifact_texts=artifact_texts,
        ground_truth=ground_truth,
        wall_clock_seconds=elapsed,
    )


def run_single_prompt_baseline(
    *,
    splits: Sequence[str] = ("dev",),
    execution_mode: str = "auto",
    model_name: str = DEFAULT_GEMINI_MODEL,
    client: LLMClient | None = None,
    out_dir: Path | None = None,
) -> dict[str, Any]:
    llm = client if client is not None else create_llm_client(execution_mode=execution_mode, model_name=model_name)
    splits_out: dict[str, Any] = {}
    for split in splits:
        pairs = _resolve_split_pairs(split)
        cases = [
            run_single_prompt_case(bundle=b, ground_truth=gt, split=split, client=llm)
            for b, gt, _ in pairs
        ]
        splits_out[split] = {
            "summary": aggregate_split_metrics(cases),
            "cases": [c.to_dict() for c in cases],
        }

    report = {
        "schema_version": "1.0.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "engine_mode": f"single_prompt_{llm.provider}",
        "model_name": llm.model_name,
        "splits": splits_out,
    }
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "single_prompt_baseline.json").write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
    return report


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run single-prompt LLM baseline on evaluation splits.")
    parser.add_argument("--splits", nargs="+", default=["dev"], choices=["dev", "mutated_dev", "held_out"])
    parser.add_argument("--mode", choices=["auto", "llm", "offline"], default="auto")
    parser.add_argument("--model", default=DEFAULT_GEMINI_MODEL)
    parser.add_argument("--out-dir", default=str(EVAL_ROOT / "results"))
    args = parser.parse_args(list(argv) if argv is not None else None)
    report = run_single_prompt_baseline(
        splits=args.splits,
        execution_mode=args.mode,
        model_name=args.model,
        out_dir=Path(args.out_dir),
    )
    for split_name, data in report["splits"].items():
        m = data["summary"]
        print(
            f"[single_prompt/{split_name}] cases={m['case_count']} | det={m['detection_accuracy']:.1%} | "
            f"class={m['failure_class_accuracy']:.1%} | root={m['root_component_accuracy']:.1%} | "
            f"false_conf={m['false_confidence_rate']:.1%} | tokens={m['total_tokens']}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
