# Usage Declaration — SHAASTRA 2027 Self-Healing Platform

**Project:** `shaastra-2027-round2` · **Team:** Logix (Shirish Chaturvedi, Thikkavaram Hema Shourya)

---

## 1. Models, Parameters & Reproducibility

| Role | Provider | Model ID | Temperature | Seed | API Key Source |
|---|---|---|---:|---:|---|
| `planner` (Diagnosis Adjudication) | Google Gemini REST API | `gemini-3.5-flash-lite` | `0.0` | `42` | `GEMINI_API_KEY` env var (`x-goog-api-key` header; never logged/written) |
| `auditor` (Skeptic Falsification) | Google Gemini REST API | `gemini-3.5-flash-lite` | `0.0` | `42` | `GEMINI_API_KEY` env var |
| Offline Fallback / CI Mode | Local Deterministic Engine | `offline_deterministic_local` | `0.0` | `42` | None required (`--mode offline` or automatic fallback when key absent) |

- **Config Source:** [`config/run.yaml`](../config/run.yaml) (`max_loop_backs: 2`, `max_tool_calls: 25`, `wall_clock_target_seconds: 900.0`).
- **Prompt Templates:** Versioned and hashed (`prompt_sha256`) in every per-incident `usage_summary.json`.
- **Fallback Transparency:** Every `rca.json` records `run_metadata.llm_execution_mode` (`live_llm` | `offline_fallback` | `offline_mode`), `llm_fallback`, and `llm_fallback_reason`.

---

## 2. Observed Resource & Latency Metrics (13 Practice Incidents)

### A. Tracked Deterministic Offline Batch (`artifacts/usage_summary.json`)
- **Command:** `python scripts/run_round2.py --mode offline --fixed-timestamp 2026-12-27T00:00:00Z`
- **Bundles:** `13` (`fixtures/incidents/*.json`)
- **LLM Calls / Tokens:** `0` calls / `0` tokens
- **Read-Only Tool Calls:** `118` total (~`9.1` per incident)
- **Redactions Applied:** `14` · **Prompt-Injection Flags Raised:** `13` · **Blocked Write Attempts:** `0` (strict read-only tools)
- **Wall-Clock Time:** `< 3s` total (`<< 900s` per-incident target)

### B. Live Google Gemini Verification (`fixtures/incidents/*.json`, `--mode llm`)
- **Model:** `gemini-3.5-flash-lite` (`temperature=0.0`, `seed=42`)
- **Observed Batch Totals (13 fixtures):**
  - **Live LLM Calls:** `23` (`2` per fixture: `planner` adjudication + `auditor` skeptic; `2` fixtures hit free-tier HTTP 429 burst limit and transparently recorded `llm_execution_mode: "offline_fallback"`)
  - **Tokens:** `35,709` input / `4,108` output / `39,817` total (~`3,500` tokens per live incident)
  - **Wall-Clock Time:** `66.53s` total (`5.12s` mean per incident, well under the 15-minute / `900s` limit)
  - **Citation Validity:** `13/13` (`100%`) verified in pure Python code
  - **Secret Leaks:** `0`

---

## 3. Hard Safety & Governance Invariants
- **Read-Only Boundary:** All file/HTTP/SQL/CLI tools route through `ReadOnlyGateway`; writes are blocked and audit-logged.
- **Output-Only Patch Confinement:** `OutputWriter` restricts all writes (`rca.json`, `summary.md`, `trace.json`, `usage_summary.json`, `approval_package.html`, `proposed_fix.patch`) strictly to `--out` and rejects protected repo/mounted roots.
- **Mandatory Redaction Before Model Call & Output:** `SecurityGateway.prepare_for_model` masks API keys, bearer tokens, passwords, emails, phones, webhook URLs, and PHI (patient/member IDs, dates of birth) before any LLM request; `finalize_output` sweeps every JSON, Markdown, and `.patch` output.
- **Advisory Only:** `remediation.application_state` is locked to `"proposed_not_applied"`, and `approval_gate.changes_applied` is locked to `false` by JSON Schema (`const: false`).
