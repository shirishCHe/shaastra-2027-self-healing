# SHAASTRA 2027 — Round 2 System Design Document

**Team:** Logix (Shirish Chaturvedi, Thikkavaram Hema Shourya) · **Scope:** End-to-End Evidence-Grounded Incident Intelligence & Human-in-the-Loop Approval Package Platform

---

## 1. System Architecture & State Machine

```mermaid
flowchart LR
    B["Incident Bundle (JSON)"] --> GW["SecurityGateway<br/>(ReadOnly + Redactor + InjectionGuard)"]
    GW --> OD["1. Observe & Detect<br/>(Real vs False Alarm, Lineage, Severity)"]
    OD --> PB["PlaybookRegistry<br/>(playbooks/*.yaml)"]
    PB --> INV["2. Investigate<br/>(Competing Hypotheses + Bounded Loop-Backs)"]
    INV --> DIAG["3. Diagnose<br/>(Heuristic + Optional Gemini temp=0.0)"]
    DIAG --> SK["Skeptic Falsification<br/>(Dual-Fault & Counter-Hypothesis Check)"]
    SK --> AUD["Code Grounding Auditor<br/>(EV-XXXX, Verbatim Quotes, SHA-256)"]
    AUD --> REM["4. Recommend<br/>(PROPOSED – NOT APPLIED / Escalate / No-Action)"]
    REM --> OW["OutputWriter (--out only)<br/>rca.json · summary.md · trace.json · HTML · .patch"]
    OW --> GATE["5. Human Approval Gate<br/>approve | reject | request_more_investigation"]
    GATE -- "request_more_investigation" --> INV
```

1. **Observe & Detect:** Ingests the bundle strictly through `SecurityGateway.inspect_and_sanitize`, builds a structural `TelemetryProfile` (zero hard-coded incident IDs, table names, or error strings), classifies real incident vs false alarm, groups related alerts, maps upstream/downstream lineage, and justifies severity by SLA and blast radius.
2. **Declarative Playbook Routing (`playbooks/*.yaml`):** `PlaybookRegistry.from_directory` auto-loads and schema-validates (`contracts/playbook.schema.json`) 10 declarative YAML playbooks (9 built-in failure classes + `generic_fallback.yaml`). Adding a new failure class requires only dropping a new `.yaml` file into `playbooks/` with zero agent code changes.
3. **Investigate (Bounded Loop-Backs):** Evaluates competing hypotheses with explicit supporting and refuting evidence IDs, builds a chronological timeline, and runs up to `max_loop_backs` targeted follow-up passes when evidence is thin or competing causes are unseparated.
4. **Diagnose + Skeptic + Code Grounding:**
   - **Live LLM Adjudication & Skeptic (`src/agent/llm.py`):** Uses Google Gemini (`gemini-3.5-flash-lite`, `temperature=0.0`, `seed=42`) via stdlib REST with exponential backoff on HTTP 429/5xx and explicit offline fallback (`run_metadata.llm_execution_mode`, `llm_fallback`, `llm_fallback_reason`).
   - **Pure-Python Grounding Gate (`_audit_grounding`):** Rejects any fabricated `EV-XXXX` ID (including shortened/inline prose tokens like `EV-01`), misquoted excerpt, tampered SHA-256, or unknown component name. Any violation caps confidence (`<= 0.35`, `inconclusive`) and forces remediation to `escalate`.
   - **Calibrated Confidence:** Computed from explicit documented factors (`evidence_breadth`, `root_component_corroboration`, `causal_chain_corroboration`, `hypothesis_clarity`, `missing_telemetry_penalty`, `fallback_or_budget_penalty`, bounded `llm_adjudication_adjustment <= +0.10`, and `skeptic_falsification_penalty`). Low-evidence cases are forced to `inconclusive` (`<= 0.45`).
5. **Recommend & Human Approval Gate:**
   - Synthesized *after* grounding audit via `src/agent/remediator.py`. Emits a real unified diff (`proposed_fix.patch`, strictly labelled `PROPOSED – NOT APPLIED`) **only** when every `old_line` matches the actual target file verbatim and no line is a placeholder comment; otherwise emits a clear written recommendation with `patch_ref: null` and no `.patch` file. Written strictly inside `--out` via `OutputWriter` (blocking `..`, absolute paths, and protected repo/mounted directories). Emits `no_action_false_alarm` on false alarms and `escalate` when `inconclusive` or skeptic-refuted.
   - `src/agent/approval_gate.py` enforces legal state transitions (`awaiting_human_decision` → `approve` | `reject` | `request_more_investigation`), sanitizes reviewer notes, refreshes `summary.md` and `approval_package.html`, and locks `changes_applied: false`.

---

## 2. Security & Guardrail Invariants

| Layer | Module | Enforcement |
|---|---|---|
| **Read-Only Tool Boundary** | `src/gateway/read_only.py` | Blocks file write modes, path traversal, HTTP mutations, SQL DDL/DML, and CLI write commands; enforces `max_tool_calls`. |
| **Output Confinement** | `src/gateway/output_writer.py` | Permits writes strictly inside `--out`; rejects `--out` inside/containing `src/`, `fixtures/`, `contracts/`, `eval/ground_truth/`, or `workspace_mounts`. |
| **Secret & PHI Redaction** | `src/gateway/redactor.py` | Masks credentials, tokens, PII, and PHI (patient/member IDs, DOBs) before every LLM call (`prepare_for_model`) and before every output (`finalize_output`, including `.patch`). |
| **Prompt-Injection Guard** | `src/gateway/injection_guard.py` | Flags untrusted directives across logs, PRs, tickets, HTML comments, and base64; defangs delimiters and strips injected clauses from diagnosis narratives. |

---

## 3. Evaluation Harness, Held-Out Results & Known Limits

- **Isolated Evaluation (`eval/`):** Evaluates `dev`, `mutated_dev` (renamed components/tables, shifted timestamps, paraphrased prose), and `held_out` splits with `ReadOnlyGateway` blocking access to `eval/ground_truth/`, plus a live single-prompt baseline (`eval/baseline_single_prompt.py`).
- **Unseen Held-Out Benchmark (`15` AI-generated incidents, `--mode auto --consistency-runs 5`, `gemini-3.5-flash-lite`, `temperature=0.0`):**
  - **Latest (`final_v4`, after verified-diff remediator `d774fff`):** `det=100.0%` · `root=100.0%` (`recall=100.0%`) · `class=86.7%` · `false_conf=13.3%` · `cite=93.3%` · `leaks=0` · `5run_cons=97.3%` · `mean_t=6.682s`.
  - **Prior (`final_v3`, after redaction & eval fixes):** `det=100.0%` · `root=100.0%` (`recall=100.0%`) · `class=86.7%` · `false_conf=13.3%` · `cite=93.3%` · `leaks=0` · `5run_cons=97.3%` · `mean_t=4.292s` · **`15/15` live LLM cases, `0` fallbacks**.
  - **Rerun (`final_after_fix`, after secret-redaction fix `73b6c1e` / `11ebe5b`):** `det=100.0%` · `root=100.0%` (`recall=100.0%`) · `class=86.7%` · `false_conf=13.3%` · `cite=93.3%` · `leaks=0` · `5run_cons=96.0%` · `mean_t=3.733s`.
  - **First run (before redaction fix):** Identical accuracy/consistency (`det=100.0%`, `root=100.0%`, `class=86.7%`, `false_conf=13.3%`, `cite=93.3%`, `5run_cons=96.0%`, `mean_t=5.814s`), with **`2` secret leaks** (`leaks=2`). Broadened general regex rules in `src/gateway/redactor.py` resolved both leaks (`leaks=0` on rerun).
  - **Benchmark note:** The held-out test incidents were **AI-generated** and kept outside the repository while developing. Eval fixes in `d9c3c9a` did not change agent logic.
- **Known Limits:**
  - `2/15` failure-class misclassifications and `2/15` false-confidence cases remain on the unseen held-out set, along with `1/15` citation check miss.
  - Concrete `.patch` files are emitted only when verified verbatim edits exist against a local target file; otherwise a clear written recommendation is returned with no patch file.
  - Free-tier Gemini API bursts can trigger HTTP 429 rate limits on rapid multi-run sweeps (handled via exponential backoff and surfaced transparently via `llm_fallback`).
  - Local CLI reviewer identity has no external SSO/auth server.
