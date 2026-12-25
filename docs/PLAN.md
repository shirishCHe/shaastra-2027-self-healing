# SHAASTRA 2027 Round 2 — Phased Implementation Plan

**Baseline:** Commit `4dd8440` · **Gap Analysis:** [`docs/GAP_ANALYSIS.md`](GAP_ANALYSIS.md)  
**Architecture Principle:** Extend the existing Round 1 architecture (`src/gateway/`, `src/playbooks/`, `src/agent/`, `contracts/`). No full rewrites are proposed; targeted refactoring is limited to converting `src/playbooks/builtins.py` into declarative YAML files (Phase 6) and adding a clean LLM provider interface alongside the deterministic offline engine (Phase 3).  
**Git Tracking Policy:** Keep `artifacts/` tracked in Git because approval packages and reasoning traces are required deliverables; remove `artifacts/` from `.gitignore` in Phase 6.

---

## Phase 1 — Trust & Grounding Fixes (TDD: Failing Test First)

**Objective:** Eliminate every trust-breaking bug discovered in [`docs/GAP_ANALYSIS.md`](GAP_ANALYSIS.md) before measuring baselines or wiring an LLM. Each fix starts with a failing unit test proving the bug, followed by the minimal implementation fix.

### Exact Order of Fixes
1. **Bug 4 — Prompt-injection text echoed into diagnosis (`orchestrator.py`)**
   - Defang/strip embedded directive payloads and breakout delimiters (`</untrusted_data>`, `<|system|>`, `<!-- ... -->`) before assembling `diagnosis.why`, `symptom_vs_cause`, and `causal_chain[*].claim`.
   - Ensure `query_tickets_and_prs` is run whenever tickets/PRs exist so flagged untrusted records also appear cleanly in `evidence_citations` with `contains_untrusted_injection: true`.
2. **Bug 2 — Grounding auditor must reject missing IDs, misquoted text, AND hash mismatches (`orchestrator.py`)**
   - Upgrade `_audit_grounding` so code (never the LLM) compares every `evidence_citations` entry against the immutable `EvidenceStore` record (`excerpt` exact match + `content_sha256` match) and verifies that quoted substrings in `causal_chain` / `diagnosis` appear verbatim in their cited `EvidenceStore` excerpts.
   - Remove the silent hash overwrite (`orchestrator.py:2387`); instead reject tampered citations/claims, record `grounding_auditor` / `rejected_ungrounded_claim`, and cap confidence.
   - Add file line-range provenance (`path:L1-L25`) for `workspace_mounts` and `configs_and_code` excerpts.
3. **Bug 3 — Real refuting evidence, single leading cause or `"inconclusive"`, and red-herring/dual-fault hardening (`orchestrator.py`)**
   - Populate `refuting_evidence_ids` per hypothesis (e.g., healthy runs/metrics, unchanged configs, or conflicting component evidence).
   - Resolve competing hypotheses so at most one leading root cause is `"confirmed"` unless genuine **two simultaneous independent faults** are corroborated (recording secondary fault cleanly), or return explicit diagnosis verdict `"inconclusive"` when hypotheses tie or evidence is weak.
   - Fix `_locate_first_affected_component` so an unrelated benign upstream `change_history` entry without downstream fault correlation does not steal `first_affected_component`.
4. **Confidence saturation & explicit factor breakdown (`contracts/rca_report.schema.json`, `orchestrator.py`)**
   - Replace opaque arithmetic with explicit, documented numeric factors persisted in `diagnosis.confidence.factors` (e.g., `evidence_breadth`, `root_corroboration`, `hypothesis_margin`, `refutation_penalty`, `missing_telemetry_penalty`, `grounding_penalty`).
   - Prevent `0.95` saturation when `missing_evidence` is non-empty (`fx-12`) or competing hypotheses tie (`fx-04`, `fx-06`).
   - Add explicit `diagnosis.verdict` (`"confirmed_root_cause" | "multi_fault_confirmed" | "false_alarm" | "inconclusive"`).
5. **Bug 1 — Redactor self-redacting `redaction_categories` counts (`redactor.py`, `orchestrator.py`)**
   - Exclude integer/float counter fields (and specifically `security_and_guardrails.redaction_categories`) from key-based PII masking in `SecretAndPiiRedactor.redact_data`, and run `finalize_output` *before* attaching `security_and_guardrails` counts.
   - Add explicit policy for non-human GCP service account principals (`*.gserviceaccount.com`) so they are categorized distinctly (`SERVICE_ACCOUNT` or preserved safely per config) rather than inflated as human `EMAIL`.

### Files Touched
- **Modified:** `contracts/rca_report.schema.json`, `src/gateway/redactor.py`, `src/agent/orchestrator.py`, `tests/test_security.py`, `tests/test_grounding.py`

### Acceptance Tests
- Failing tests written first for each of the 5 items, then passing under `python -m unittest discover -s tests -v`:
  - `test_injected_directives_not_echoed_in_claims_or_why`
  - `test_grounding_auditor_rejects_misquoted_excerpt_and_tampered_sha256`
  - `test_competing_hypotheses_populate_refuting_evidence_and_single_winner_or_inconclusive`
  - `test_confidence_factors_documented_and_penalize_missing_telemetry`
  - `test_finalize_output_does_not_redact_redaction_categories_counts`
- Re-run `scripts/run_level1.ps1` and verify `fx-04`/`fx-05`/`fx-13` exact redaction counts, `fx-12` defanged claims & non-saturated confidence, and `fx-11` verdict `"inconclusive"`.

### Estimated Effort
- **3–4 hours** (Must-have; **do not cut**).

---

## Phase 2 — Evaluation Harness, Isolated Ground Truth & Held-Out Set (Record Baseline Scores)

**Objective:** Build a rigorous, anti-leakage evaluation benchmark before adding LLM reasoning so we can measure real before/after deltas (and later compare against a single-prompt LLM baseline).

### Scope
1. **Benchmark Datasets (`eval/`)**:
   - `eval/dev_bundles/` (practice/dev tuning set): all 9 failure classes + false alarms (2+) + missing evidence + **misleading symptoms** (benign upstream commit red herring + wrong alert component) + **two simultaneous faults** + prompt injection + planted secrets + **1 rich unseen failure class** (e.g., TLS certificate expiry / clock skew / cache stampede not in the 9 built-ins).
   - `eval/held_out_bundles/`: separate held-out split covering all 9 classes + adversarial/edge cases — **never inspected or used while tuning** prompts, playbooks, or thresholds.
   - `eval/ground_truth/`: ground-truth JSON labels (`is_real_incident`, `expected_failure_class`, `expected_root_components`, `expected_verdict`, `forbidden_secret_literals`, `expected_injection_flagged`, `expected_remediation_action_types`) stored outside the agent's `allowed_roots` (enforced via `ReadOnlyGateway`).
2. **Mutation Generator (`eval/mutator.py`)**:
   - Generates deterministic mutated variants of dev/held-out bundles with renamed tables/datasets, renamed services/components, shifted timestamps, and paraphrased error text (proving zero reliance on hard-coded names or error strings).
3. **Evaluation Runner (`eval/runner.py`)**:
   - Executes the agent across dev, mutated, and held-out splits with `allowed_roots` strictly excluding `eval/ground_truth/`.
   - Computes and exports `eval/results/baseline_offline.json` & `eval/results/baseline_offline.md`:
     - Detection accuracy (real vs false alarm)
     - Root-cause accuracy (component + failure class, including dual-fault recall)
     - False-confidence rate (high/medium confidence on wrong or weak-evidence incidents)
     - Citation validity rate (100% ID + verbatim quote + SHA-256 verification)
     - Wall-clock latency (per incident & max vs 15-min limit)
     - Token & tool-call totals
     - 5-run consistency score (verdict/class/root agreement across 5 repeated runs)

### Files Touched
- **Created:** `eval/__init__.py`, `eval/runner.py`, `eval/mutator.py`, `eval/metrics.py`, `eval/dev_bundles/*.json`, `eval/held_out_bundles/*.json`, `eval/ground_truth/*.json`, `eval/results/baseline_offline.json`, `eval/results/baseline_offline.md`, `tests/test_eval_harness.py`

### Acceptance Tests
- `python -m unittest tests/test_eval_harness.py -v`:
  - Proves `ReadOnlyGateway` blocks any agent attempt to read `eval/ground_truth/`.
  - Proves all dev, held-out, and mutated bundles validate against `contracts/incident_bundle.schema.json`.
  - Proves `eval/runner.py` produces complete metrics including 5-run consistency and writes real recorded offline baseline scores.

### Estimated Effort
- **4–5 hours** (Must-have — evaluation is explicitly highest priority; **if time is short**, keep held-out set concise at ~8–10 high-signal bundles instead of 15+, while retaining every required scenario category and mutated variants).

---

## Phase 3 — Pluggable LLM Reasoning Backend, Skeptic Step & Single-Prompt Baseline

**Objective:** Upgrade reasoning from purely heuristic templates to a real pluggable LLM backend with a mandatory **Skeptic / Falsification step**, while keeping offline deterministic mode as a fallback and preserving strict redaction-before-model-call and code-enforced citation verification.

### Scope
1. **Pluggable LLM Provider Layer (`src/agent/llm.py`)**:
   - Clean `LLMClient` protocol supporting:
     - **Live provider adapter** (provider/model selected by you — see question below) with explicit `model_name`, `model_version`, `seed`, `temperature`, `input_tokens`, `output_tokens`, `cached_input_tokens`, `latency_ms`.
     - **Offline deterministic adapter** (`mode: "offline"`) retained as automatic zero-key fallback and CI mode.
   - Hard enforcement: every outbound LLM call routes through `SecurityGateway.prepare_for_model(...)` (redacting secrets/PII + framing untrusted data) and logs `payload_redacted: true` into `usage_summary.json` (`llm_calls[]` + `external_services[]`).
   - Update `config/run.yaml` with real versioned model identifiers + `execution_mode: auto | llm | offline`.
2. **Skeptic / Falsification Step (`orchestrator.py`, `contracts/rca_report.schema.json`, `contracts/reasoning_trace.schema.json`)**:
   - Runs in `diagnose` before finalizing: actively attempts to disprove the leading root cause by testing alternative hypotheses, checking whether an upstream change was benign/unrelated, verifying timeline causality, and looking for an unexplained second simultaneous fault.
   - Records structured `diagnosis.skeptic_review` (`challenged_claim`, `counter_hypotheses_tested`, `contradicting_evidence_ids`, `verdict: "survived" | "weakened" | "refuted"`, `rationale`) and a `skeptic_check` trace step.
   - If `"refuted"` or `"weakened"` and loop budget remains, triggers a bounded loop-back to `investigate`; otherwise adjusts confidence downward or sets verdict to `"inconclusive"`.
3. **Code-Enforced Citation Gate**:
   - Every LLM-generated claim must carry `[EV-XXXX]` citations and verbatim quotes; `_audit_grounding` (pure Python, never LLM) rejects any fabricated ID or misquoted text and triggers one repair retry or downgrades confidence.
4. **Single-Prompt LLM Baseline (`eval/baseline_single_prompt.py`)**:
   - Sends the redacted bundle in a single structured prompt to the same LLM model and evaluates it on the exact same `eval/runner.py` metrics (comparing detection accuracy, RCA accuracy, false-confidence rate, citation validity, injection resistance, tokens, time, and 5-run consistency vs our agentic pipeline).

### Files Touched
- **Created:** `src/agent/llm.py`, `eval/baseline_single_prompt.py`, `tests/test_skeptic_and_llm.py`
- **Modified:** `config/run.yaml`, `contracts/rca_report.schema.json`, `contracts/reasoning_trace.schema.json`, `src/agent/orchestrator.py`, `eval/runner.py`

### Acceptance Tests
- `python -m unittest tests/test_skeptic_and_llm.py -v`:
  - Mocked + live (when API key set) tests proving secrets are masked *before* reaching `LLMClient`, fabricated LLM citations/quotes are rejected in code, skeptic step records its verdict and weakens/refutes misleading-symptom hypotheses, and offline fallback works seamlessly when no API key is set.
- Run `eval/runner.py` comparing Agentic (LLM + offline) vs Single-Prompt Baseline and record real metrics in `eval/results/comparison.md`.

### Estimated Effort
- **5–6 hours** (**If time is short**, keep LLM reasoning scoped to Hypothesis Adjudication + Skeptic + Remediation synthesis rather than replacing every triage step, which also cuts token usage and latency while improving 5-run consistency).

---

## Phase 4 — Remediation Recommendation & Interactive Human Approval Gate

**Objective:** Complete the Round 2 pipeline (`... → Diagnose → Recommend → Approval Package`) and implement the full human-in-the-loop gate with review-driven loop-backs.

### Scope
1. **Remediation Engine (`src/agent/remediator.py`, `orchestrator.py`)**:
   - Switches default stage to `outcome_stage: "level_02_approval_package"` (validating `remediation` via the existing `allOf/if/then` rule in `contracts/rca_report.schema.json`).
   - Identifies target repository, file, or config resource from retrieved evidence (`EV-XXXX` grounded).
   - Generates minimal non-applied remediation:
     - Unified diff / config patch explicitly labelled `PROPOSED – NOT APPLIED` (both inline in JSON and exported as `proposed_fix.patch` inside `--out` ONLY).
     - Supports non-patch recommendations: `wait_and_monitor`, `escalate`, and `no_action_false_alarm` (used automatically on `false_alarm` and `"inconclusive"` incidents — never fabricating a code patch when uncertain!).
     - Populates `risks`, `impacted_components`, `validation_approach`, and `rollback_considerations`.
2. **Output-Only Patch Confinement (`src/gateway/output_writer.py`)**:
   - Enforces at the tool/gateway layer that artifacts and proposed `.patch` files can ONLY be written under the designated `--out` directory and NEVER inside `workspace_mounts`, `fixtures/target-repo/`, or any investigated system.
3. **Interactive Human Approval Gate (`src/agent/approval_gate.py`, `src/agent/cli.py`)**:
   - CLI subcommands (`review` / `--decision approve|reject|request_more_investigation --reviewer <name> --note "<text>"`):
     - `approve`: records decision, reviewer, timestamp, and note into `approval_gate` + `approval_decisions_log`; **`changes_applied` remains `false`** (hard invariant — approval only records the decision).
     - `reject`: records rejection reason and halts.
     - `request_more_investigation`: ingests `reviewer_note` as a scoped investigation directive, triggers a new recorded loop (`human_review_loop` in `trace.json` with incremented `package_revision`), re-runs targeted investigation + skeptic + remediation, and returns to `awaiting_human_decision`!

### Files Touched
- **Created:** `src/agent/remediator.py`, `src/agent/approval_gate.py`, `src/gateway/output_writer.py`, `tests/test_remediation_and_gate.py`
- **Modified:** `contracts/rca_report.schema.json`, `contracts/reasoning_trace.schema.json`, `src/agent/orchestrator.py`, `src/agent/cli.py`, `src/gateway/__init__.py`

### Acceptance Tests
- `python -m unittest tests/test_remediation_and_gate.py -v`:
  - Proves `level_02_approval_package` schema validation passes across all 9 classes + false alarm (`no_action_false_alarm`) + thin evidence (`escalate` / `wait_and_monitor`).
  - Proves every proposed `.patch` carries `PROPOSED – NOT APPLIED`, is written strictly inside `--out`, and target repo files remain untouched (verified by SHA-256 before/after).
  - Proves `approve` records decision with `changes_applied == False`, `reject` records rejection, and `request_more_investigation` with a reviewer note executes and records a new loop in `trace.json`.

### Estimated Effort
- **4–5 hours** (Must-have for Round 2; **do not cut**).

---

## Phase 5 — Generated HTML Web View from Approval Package JSON

**Objective:** Deliver an intuitive, reviewer-ready web view generated directly from the validated approval-package JSON so an on-call engineer can review an incident in minutes.

### Scope
1. **Static HTML Approval Package Generator (`src/agent/web_view.py`)**:
   - Takes ONLY the schema-validated `rca.json` (plus optional `trace.json` / `usage_summary.json`) and renders a self-contained `approval_package.html` (zero external CDN requirements for offline judging, clean accessible design):
     - **First screen (above the fold):** What broke, Where, Why, **What to change** (`PROPOSED – NOT APPLIED` banner + summary), Confidence score + explicit factor bar chart, Skeptic verdict, Severity/SLA/Blast radius, and Approval Gate decision status.
     - **Expandable detail panels (`<details>` / tabs):**
       - Causal chain with clickable `#EV-XXXX` evidence jump-links
       - Inline SVG upstream/downstream dependency & blast-radius graph
       - Competing hypotheses (evidence **for** vs **against**)
       - Chronological timeline
       - Minimal unified diff viewer (`PROPOSED – NOT APPLIED`) + Risks, Validation Plan & Rollback
       - Security & Guardrails panel (read-only audit, redaction counts, flagged prompt-injection attempts)
       - Reasoning trace & loop-back history
       - Human Approval Gate decision history + exact CLI command / local web action for `approve`, `reject`, `request_more_investigation`.
2. **Optional Lightweight Local Review Server (`python -m src.agent.cli serve --artifacts artifacts/`)**:
   - Stdlib `http.server` index page listing all generated approval packages with live buttons to submit `approve` / `reject` / `request_more_investigation` (with reviewer note) directly through `src/agent/approval_gate.py` — strictly local and read-only against investigated systems!

### Files Touched
- **Created:** `src/agent/web_view.py`, `tests/test_web_view.py`
- **Modified:** `src/agent/cli.py`

### Acceptance Tests
- `python -m unittest tests/test_web_view.py -v`:
  - Proves `approval_package.html` is generated deterministically from validated JSON for every incident, contains all first-screen elements (what broke, why, what to change, confidence), contains valid `#EV-XXXX` anchor targets for every cited evidence ID, escapes untrusted HTML/script payloads (XSS-safe!), and displays `PROPOSED – NOT APPLIED`.
  - Manual visual check in browser across `fx-02`, `fx-11`, `fx-12`, and `fx-13`.

### Estimated Effort
- **3–4 hours** (**If time is short**, cut the local `http.server` interactive review server and keep the self-contained generated `approval_package.html` + `artifacts/index.html` + CLI review subcommand — still 100% satisfies the web-view and interactive human-gate requirements).

---

## Phase 6 — Declarative Playbooks, Remaining Bugs, Licensing & Final Deliverables

**Objective:** Complete all remaining engineering hygiene, declarative framework requirements, and submission deliverables.

### Scope
1. **Declarative Playbook Files (`playbooks/`)**:
   - Create `contracts/playbook.schema.json` and 10 declarative YAML files under `playbooks/`:
     - `01_data_pipeline_failure.yaml` through `09_framework_or_application_code_defect.yaml` + `generic_fallback.yaml`.
   - Update `PlaybookRegistry` to auto-load and schema-validate all `*.yaml` files from `playbooks/` at startup (dropping a new `.yaml` file in `playbooks/` adds a new failure class with **zero Python or agent code changes**!). Keep `src/playbooks/builtins.py` as a thin backwards-compatible loader wrapper.
2. **Remaining Bugs & Repo Hygiene**:
   - **Bug 5:** Remove eager `from src.agent.cli import execute_bundle` from `src/agent/__init__.py` (use `__getattr__` lazy export) to eliminate the `runpy` `RuntimeWarning`.
   - **Bug 6:** Add `contracts/batch_usage_ledger.schema.json` and validate aggregate `artifacts/usage_summary.json` against it.
   - **`.gitignore` update:** Remove `artifacts/` from `.gitignore` so all approval packages, web views, traces, and usage ledgers stay cleanly tracked as deliverables.
   - Cross-platform batch runner (`scripts/run_round2.py` + thin `scripts/run_level1.ps1` / `scripts/run_round2.ps1` / `scripts/run_round2.sh` wrappers) and `requirements.txt`.
3. **Licensing, Documentation & Demo Script**:
   - Add `LICENSE` (MIT) and `THIRD_PARTY_LICENSES.md` attributing Python stdlib, PyYAML, and any configured LLM SDK.
   - Update `README.md` (one-command setup, running any incident bundle, human gate commands, adding a YAML playbook, eval harness usage, attribution).
   - Update `docs/architecture.md` (complete Round 2 design document strictly ≤ 4 pages covering architecture, declarative playbooks, skeptic step, remediation, guardrails, evaluation results, known limits).
   - Create `docs/DEMO_SCRIPT.md` (timed 5-minute live demo script with exact commands and talking points).
   - Regenerate and commit final `artifacts/` approval packages, HTML web views, traces, and usage declaration.

### Files Touched
- **Created:** `contracts/playbook.schema.json`, `contracts/batch_usage_ledger.schema.json`, `playbooks/*.yaml` (10 files), `scripts/run_round2.py`, `scripts/run_round2.ps1`, `scripts/run_round2.sh`, `requirements.txt`, `LICENSE`, `THIRD_PARTY_LICENSES.md`, `docs/DEMO_SCRIPT.md`
- **Modified:** `.gitignore`, `src/playbooks/registry.py`, `src/playbooks/builtins.py`, `src/agent/__init__.py`, `README.md`, `docs/architecture.md`, `tests/test_grounding.py`, `artifacts/*`

### Acceptance Tests
- Drop a temporary 11th `.yaml` playbook into a temp playbooks dir in a unit test and verify `PlaybookRegistry.from_directory(...)` loads, validates, and routes to it with zero agent code changes.
- `python -m unittest discover -s tests -v` passes 100% with zero `RuntimeWarning` on `python -m src.agent.cli --help`.
- One-command runner executes end-to-end cleanly, validates all JSON schemas (including aggregate `artifacts/usage_summary.json`), and generates HTML web views + `.patch` files for every incident.

### Estimated Effort
- **3–4 hours** (**If time is short**, skip `.sh` wrapper if running Windows-only and keep cross-platform `python scripts/run_round2.py` + `scripts/run_round2.ps1`).

---

## Summary Effort & Scope-Cut Guide

| Phase | Core Deliverable | Est. Effort | Cut / Defer Option if Time Is Short |
|---|---|---:|---|
| **1. Trust Fixes (TDD)** | Bugs 1–4 + confidence factors + `"inconclusive"` | 3–4h | **Do not cut** (core scoring trust) |
| **2. Eval Harness** | Isolated ground truth, held-out, mutations, metrics | 4–5h | Trim held-out count slightly (keep all required categories + mutations) |
| **3. LLM Backend + Skeptic** | Pluggable LLM, skeptic step, single-prompt baseline | 5–6h | Scope LLM to Hypothesis/Skeptic/Remediation (keeps tokens low & consistency high) |
| **4. Remediation + Gate** | `PROPOSED – NOT APPLIED` patches, output confinement, review loop | 4–5h | **Do not cut** (core Round 2 requirement) |
| **5. HTML Web View** | Self-contained `approval_package.html` + index | 3–4h | Defer optional local `http.server` UI; keep static HTML + CLI review gate |
| **6. Playbooks + Deliverables** | 10 YAML playbooks, Bug 5/6, `.gitignore`, docs, demo script | 3–4h | Keep Python + `.ps1` runner; skip optional Docker/bash extras |
| **Total** | **Complete Round 2 Solution** | **22–28h** | — |

---

## Decision Needed Before Phase 3 (Please Confirm)

1. **Which LLM provider & model should we configure for Phase 3 (and for the single-prompt baseline comparison)?**
   - **Option A — Google Gemini API** (`google-genai` or pure stdlib/requests REST, e.g., `gemini-2.5-flash` for executor/baseline + `gemini-2.5-pro` for planner/skeptic/remediation — aligns well with existing `config/run.yaml` Gemini roles, requires `GEMINI_API_KEY`).
   - **Option B — OpenAI API** (e.g., `gpt-4o-mini` / `gpt-4.1`, requires `OPENAI_API_KEY`).
   - **Option C — Anthropic Claude API** (e.g., `claude-sonnet-4-5`, requires `ANTHROPIC_API_KEY`).
   - **Option D — Local Ollama / OpenAI-compatible local endpoint** (zero cloud cost, 100% local privacy, requires local model running).
   - *(Note: Whichever provider you pick, our offline deterministic engine will always remain available as fallback when no key/server is configured.)*
2. **Do you approve this 6-phase plan to begin Phase 1?**
