# SHAASTRA 2027 — Self-Healing Platform (Level 01: Incident Detection & RCA Agent)

Autonomous, read-only **Incident Intelligence Agentic Framework** that ingests an abnormal signal and multi-source telemetry bundle, determines **what went wrong, where, why, and how confident the diagnosis is**, and halts at a mandatory human approval gate with evidence-grounded JSON and human-readable outputs.

> **Advisor, never operator:** Every read runs through a strict read-only security gateway (`src/gateway/`). No repository, configuration, database, or cloud resource is ever modified, restarted, or redeployed, and `approval_gate.changes_applied` is schema-locked to `false`.

---

## Repository Structure

```text
├── config/
│   └── run.yaml                    # Reproducibility seed, temperature, budgets, model roles
├── contracts/
│   ├── incident_bundle.schema.json # Input incident bundle JSON Schema (Draft 2020-12)
│   ├── rca_report.schema.json      # Output RCA & Approval Package schema
│   ├── reasoning_trace.schema.json # Step-by-step reasoning trace & loop-back schema
│   └── usage_ledger.schema.json    # Usage, token/tool budgets & external service schema
├── docs/
│   └── architecture.md             # State machine, loop-backs, gateway invariants & limits
├── fixtures/
│   ├── incidents/                  # 13 synthetic bundles (9 classes + edge/security cases)
│   └── target-repo/                # Read-only mock data-platform repo for file citations
├── scripts/
│   └── run_level1.ps1              # One-command deterministic batch runner
├── src/
│   ├── gateway/                    # ReadOnlyGateway, SecretAndPiiRedactor, PromptInjectionGuard, SecurityGateway
│   ├── playbooks/                  # 9 failure-class playbooks + generic_fallback + PlaybookRegistry
│   └── agent/                      # IncidentOrchestrator, Draft 2020-12 validator, deterministic CLI
└── tests/
    ├── test_read_only.py           # Read-only enforcement & tool-budget tests
    ├── test_grounding.py           # Schema validation, SHA-256 grounding, determinism, extensibility
    └── test_security.py            # Redaction idempotency, injection detection, ordering guarantees
```

---

## Prerequisites & Setup

- **Python**: `3.11+` (tested on Python `3.11.9`)
- **Dependencies**: Only `PyYAML` is required beyond the Python standard library (no external API keys or paid services are required for deterministic Level 01 verification).

```powershell
# Verify Python version
python --version

# Install minimal runtime dependency (if not already present)
python -m pip install PyYAML
```

Optional: if you prefer running the test suite with `pytest`, install it via `python -m pip install pytest`. All tests use `unittest.TestCase` and run out of the box with stdlib `unittest`.

---

## Running the Test Suite

Run all 21 tests (read-only enforcement, evidence grounding & schema contracts, redaction & prompt-injection security):

```powershell
python -m unittest discover -s tests -v
```

Expected result: `Ran 21 tests ... OK`.

---

## One-Command Level 01 Runner

Run all 13 synthetic fixtures in [fixtures/incidents/](file:///c:/Users/ASUS/Desktop/shaastra-2027-self-healing/fixtures/incidents/) deterministically with a pinned `--fixed-timestamp`:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\run_level1.ps1
# (Or simply `.\scripts\run_level1.ps1` if local script execution is enabled)
```

This single command:
1. Validates each input bundle against [contracts/incident_bundle.schema.json](file:///c:/Users/ASUS/Desktop/shaastra-2027-self-healing/contracts/incident_bundle.schema.json).
2. Runs `python -m src.agent.cli` with `--config config/run.yaml` and `--fixed-timestamp "2026-12-20T18:00:00+00:00"`.
3. Validates emitted outputs against [rca_report.schema.json](file:///c:/Users/ASUS/Desktop/shaastra-2027-self-healing/contracts/rca_report.schema.json), [reasoning_trace.schema.json](file:///c:/Users/ASUS/Desktop/shaastra-2027-self-healing/contracts/reasoning_trace.schema.json), and [usage_ledger.schema.json](file:///c:/Users/ASUS/Desktop/shaastra-2027-self-healing/contracts/usage_ledger.schema.json).
4. Writes per-incident artifacts to `artifacts/<incident_id>/`:
   - `rca.json` — machine-readable evidence-grounded RCA report
   - `summary.md` — one-screen executive summary + expandable evidence details
   - `trace.json` — step-by-step reasoning trace, hypotheses lifecycle, and loop-backs
   - `usage_summary.json` — per-incident usage & reproducibility ledger
5. Writes an aggregated batch usage ledger to `artifacts/usage_summary.json` and prints a summary table.

### Running on Any Single Incident Bundle

To run on any unseen/hidden evaluation incident bundle:

```powershell
python -m src.agent.cli `
  --bundle path\to\incident_bundle.json `
  --out artifacts\my-incident `
  --config config\run.yaml `
  --fixed-timestamp "2026-12-20T18:00:00+00:00"
```

Or via the PowerShell wrapper:

```powershell
.\scripts\run_level1.ps1 -Bundle path\to\incident_bundle.json
```

---

## Extending with a New Failure Class (Zero Agent Rewrites)

Per Rule 5, adding a new failure class requires **registration only** — no changes to `src/agent/`:

```python
from src.playbooks import (
    create_default_registry,
    InvestigationPlaybook,
    InvestigationStep,
    HypothesisTemplate,
)

registry = create_default_registry()
registry.register(
    InvestigationPlaybook(
        playbook_id="pb_custom_streaming_watermark_lag",
        failure_class="streaming_watermark_lag",
        failure_domain="stream_processing",
        title="Streaming Watermark Lag Playbook",
        description="Investigates streaming watermark lag and checkpoint stalls.",
        relevant_signal_types=frozenset({"metric_anomaly"}),
        relevant_change_types=frozenset({"feature_flag"}),
        relevant_component_types=frozenset({"service"}),
        relevant_facets=frozenset({"has_metric_deviation", "has_recent_changes"}),
        domain_concepts=frozenset({"watermark", "checkpoint", "lag", "window"}),
        steps=(
            InvestigationStep("wm_metrics", "query_metrics", "Check watermark lag vs baseline.", phase_pass=1, required_for_high_confidence=True),
            InvestigationStep("wm_changes", "query_changes", "Check checkpoint flag changes.", phase_pass=1, required_for_high_confidence=True),
        ),
        hypothesis_templates=(
            HypothesisTemplate(
                template_id="hyp_wm_lag",
                statement_template="A {change_type} update caused watermark lag on '{focus_component}'.",
                candidate_failure_class="streaming_watermark_lag",
                supporting_source_types=("metric", "change_record"),
                supporting_facets=("has_metric_deviation", "has_recent_changes"),
            ),
        ),
    )
)
```

For architectural details, state-machine loop-backs, gateway invariants, and known limits, see [docs/architecture.md](file:///c:/Users/ASUS/Desktop/shaastra-2027-self-healing/docs/architecture.md).
