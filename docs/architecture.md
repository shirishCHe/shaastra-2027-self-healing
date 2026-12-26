# Architecture & Design Document — SHAASTRA 2027 Level 01

## 1. System Overview

The **Self-Healing Platform Level 01 Agent** is a deterministic, framework-driven Incident Intelligence pipeline implementing **Observe → Detect → Investigate (with bounded loop-backs) → Diagnose**. It operates strictly as a read-only advisor, grounds every causal claim in SHA-256-verified evidence retrieved during the run, protects sensitive data, neutralizes prompt injections in untrusted telemetry, and halts at a mandatory human approval gate (`approval_gate.changes_applied = false`).

```mermaid
flowchart TD
    B["Incident Bundle JSON + Mounted Target Repo"] --> GW["SecurityGateway (Read-Only + Redact First + Injection Guard)"]
    GW --> OD["Phase 1: Observe & Detect (planner)"]
    OD --> REG["PlaybookRegistry (9 Classes + generic_fallback)"]
    REG --> INV["Phase 2: Investigate (executor via wrapped read-only tools)"]
    INV --> EV["EvidenceStore (EV-0001..N + SHA-256)"]
    EV --> DIAG["Phase 3: Diagnose & Grounding Audit (auditor)"]
    DIAG -->|"Thin evidence & loop_backs < max_loop_backs & within tool budget"| LB["Bounded Loop-Back (Pass 2 -> generic_fallback)"]
    LB --> INV
    DIAG -->|"Sufficient evidence or budget/loop cap reached"| OUT["Final Output Redaction + Draft 2020-12 Schema Validation"]
    OUT --> GATE["Human Approval Gate (HALT: changes_applied=false)"]
    GATE --> ART["Artifacts: rca.json, summary.md, trace.json, usage_summary.json"]
```

---

## 2. State Machine & Bounded Loop-Backs

Execution is coordinated by [`IncidentOrchestrator`](file:///c:/Users/ASUS/Desktop/shaastra-2027-self-healing/src/agent/orchestrator.py) using parameters loaded from [`config/run.yaml`](file:///c:/Users/ASUS/Desktop/shaastra-2027-self-healing/config/run.yaml) (`seed: 42`, `temperature: 0.0`, `max_loop_backs: 2`, `max_tool_calls: 25`, roles: `planner`, `executor`, `auditor`).

### Phase 1 — `observe_and_detect` (`planner`)
1. Reads the incident bundle through [`ReadOnlyGateway.read_text`](file:///c:/Users/ASUS/Desktop/shaastra-2027-self-healing/src/gateway/read_only.py) and passes the entire payload through [`SecurityGateway.inspect_and_sanitize`](file:///c:/Users/ASUS/Desktop/shaastra-2027-self-healing/src/gateway/__init__.py).
2. Records `trigger_signal` as `EV-0001` in `EvidenceStore`, then queries alerts and dependency lineage via wrapped read-only tools.
3. Walks upstream and downstream edges on `lineage` (BFS) to:
   - Group related alerts into `detection.grouped_signal_ids`.
   - Separate the downstream `symptom_component` from the earliest anomalous upstream `first_affected_component`.
4. Decides `is_real_incident` vs `false_alarm` strictly from structural telemetry (active/firing alerts, failed/stalled runs, `ERROR`+ logs, baseline-breaching metrics, contract violations, null spikes, zero-row runs, SLA breaches).
5. Constructs a platform-agnostic [`TelemetryProfile`](file:///c:/Users/ASUS/Desktop/shaastra-2027-self-healing/src/playbooks/base.py) and ranks playbooks via [`PlaybookRegistry.select`](file:///c:/Users/ASUS/Desktop/shaastra-2027-self-healing/src/playbooks/registry.py).

### Phase 2 — `investigate` (`executor`)
1. Instantiates concrete hypotheses from the selected playbook templates (`hypothesis_opened` in `trace.json`).
2. Runs Pass-1 read-only investigation tools (`query_logs`, `query_changes`, `query_execution_history`, `query_metrics`, `query_data_profiles`, `query_code_and_config`, `query_tickets_and_prs`, `query_past_incidents`, `read_workspace_artifacts`), each wrapped by `SecurityGateway.wrap_tool`.
3. Every retrieved artifact is deduplicated into `EvidenceStore` with a deterministic `EV-XXXX` identifier and `SHA-256(excerpt)`.
4. Updates open hypotheses (`hypothesis_updated`) with `supporting_evidence_ids` and `refuting_evidence_ids`.

### Phase 3 — `diagnose` & Bounded Loop-Backs (`auditor` / `planner`)
1. Evaluates whether evidence is sufficient for high-confidence RCA (required playbook steps executed, at least two independent substantive telemetry source types, and a confirmed hypothesis on `first_affected_component`).
2. **Bounded loop-back policy (`diagnose → investigate`)**:
   - Triggered only when `is_real_incident == True`, evidence is thin, `loop_back_count < config.max_loop_backs` (`2`), and tool budget remains (`used_tool_calls < config.max_tool_calls`).
   - **Loop-back #1**: Executes Pass-2 deeper steps of the selected playbook(s).
   - **Loop-back #2**: Escalates to `pb_generic_fallback` to sweep all uninspected telemetry domains.
   - Every loop-back is explicitly logged in `trace.json` (`loop_back_triggered` step + `loop_backs[]` with `from_phase`, `to_phase`, `reason`, and `missing_evidence_requested`).
3. **Anti-fabrication Grounding Audit (`_audit_grounding`)**:
   - Verifies in code (never via LLM) that 100% of `evidence_id` references across `causal_chain`, `timeline`, and `hypotheses_evaluated` exist in `EvidenceStore`, that every citation's `excerpt`, `source_ref`, and `content_sha256` match the immutable `EvidenceStore` record verbatim (rejecting tampered entries instead of overwriting hashes), and that explicit quoted substrings in `causal_chain` appear verbatim in their cited sources.
   - Any ungrounded citation or misquote is rejected (`guard_type: "grounding_auditor"`, `action_taken: "rejected_ungrounded_claim"`), appends a `-0.30` `grounding_violation_penalty`, caps confidence to `low` (`<= 0.35`), and forces `diagnosis.verdict = "inconclusive"`.
4. **Honest Uncertainty & Explicit Confidence Factor Model (Rule 8)**:
   - Every report records `diagnosis.verdict` (`confirmed_root_cause | false_alarm | inconclusive`) and `diagnosis.confidence.factors[]`. For real incidents, `score = clamp(sum(factor.contribution), 0.05, 0.95)`:

   | Factor | Range | Calculation |
   |---|---|---|
   | `evidence_breadth` | `0.00 .. +0.30` | `0.30 * min(1.0, distinct_primary_telemetry_types / 5)` (primary runtime/config telemetry only: `alert`, `log`, `metric`, `execution_run`, `data_profile`, `change_record`, `code_or_config`; excludes `trigger_signal`, `lineage`, human-authored `ticket`, `past_incident`, and undated/typeless tainted PRs) |
   | `root_component_corroboration` | `0.00 .. +0.22` | `+0.22` for ≥2 distinct fault/change source types on `first_affected_component`, `+0.14` for 1, `0.00` for none |
   | `causal_chain_corroboration` | `0.00 .. +0.18` | `+0.18` if both pre-fault `change_record` and `fault_onset` exist, `+0.10` for `fault_onset` only, `0.00` for trigger-only |
   | `hypothesis_clarity` | `0.00 .. +0.25` | `+0.25` confirmed with evidence-level separation & margin ≥ 0.12; `+0.18` with evidence separation & margin ≥ 0.04; `+0.10` with narrow evidence-backed margin; `+0.05` if a competing failure class shares identical retrieved supporting evidence with zero refutations (or if inconclusive with evidence) |
   | `missing_telemetry_penalty` | `-0.20 .. 0.00` | `-0.05` per absent core category (`log`, `change_record`, `code_or_config`, `execution_run`/`metric`), preventing `0.95` saturation on partial data |
   | `fallback_or_budget_penalty` | `-0.27 .. 0.00` | `-0.12` if only `pb_generic_fallback` matched; `-0.15` if `max_tool_calls` budget was exhausted |
   | `grounding_violation_penalty` | `exact delta` | Appended only if `_audit_grounding` rejects a tampered citation, bad hash, or misquoted passage across `causal_chain`, `timeline`, `why`, `what_went_wrong`, or `symptom_vs_cause`; caps score to `≤ 0.35`, forces `verdict: "inconclusive"`, and preserves `sum(factors) == score` |

   - Verdict & level thresholds: `confirmed` + `score >= 0.78` → `high` (`confirmed_root_cause`); `confirmed` + `score >= 0.50` → `medium` (`confirmed_root_cause`); `score >= 0.25` or unconfirmed → `low` (`inconclusive`); `score < 0.25` → `insufficient_evidence` (`inconclusive`). False alarms compute explicit corroboration factors (`resolved_alert_corroboration`, `healthy_runtime_telemetry`, `zero_error_logs`).
5. **Final Gate**: Runs `SecurityGateway.finalize_output` redaction across all artifacts, validates against all schemas in `contracts/`, and halts at `approval_gate` (`status: "awaiting_human_decision"`, `changes_applied: false`).

---

## 3. SecurityGateway Invariants (`src/gateway/`)

All three security modules share a unified listener bus in [`SecurityGateway`](file:///c:/Users/ASUS/Desktop/shaastra-2027-self-healing/src/gateway/__init__.py), exporting directly to `rca.json#security_and_guardrails` and `trace.json#steps[*].guardrail_event`.

| Invariant | Module | Enforcement Mechanism |
|---|---|---|
| **Rule 1 — Strict Read-Only** | [`read_only.py`](file:///c:/Users/ASUS/Desktop/shaastra-2027-self-healing/src/gateway/read_only.py) | Filesystem allowlist (`r`/`rb`/`rt` only) + symlink-resolved `allowed_roots` boundary + thread-local `builtins.open` guard inside wrapped tools; HTTP `GET`/`HEAD`/`OPTIONS` only (blocks body on GET, `X-HTTP-Method-Override`, RPC `:restart`/`:setIamPolicy`, terminal action verbs, `?action=delete`, while allowing raw file GETs like `.../create_tables.sql`); SQL comment/literal-stripped allowlist (`SELECT`/`WITH`/`EXPLAIN`/`SHOW`/`DESCRIBE` only, blocks multi-statement `;`, `DELETE`/`UPDATE`/`INSERT`/`DROP`/`GRANT`/`SELECT INTO`/`FOR UPDATE`); CLI/Git allowlist (injects `--no-optional-locks`, blocks shell chaining `&&`/`|`/`>`/`$()`, blocks destructive OS/cloud verbs); enforces `max_tool_calls`. Every blocked attempt raises `ReadOnlyViolationError` and is audit-logged. |
| **Rule 7 — Sensitive Data Protection** | [`redactor.py`](file:///c:/Users/ASUS/Desktop/shaastra-2027-self-healing/src/gateway/redactor.py) | Masks PEM private keys, DB/broker URI passwords, `Authorization` headers, JWTs, AWS/GCP/GitHub/Slack/API keys, inline `key=value` and high-entropy secrets, sensitive dict keys, emails, SSNs, phones, and Luhn-validated payment cards. Uses deterministic HMAC placeholders (`[REDACTED:<CATEGORY>:<8-hex>]`) for cross-component equality correlation, protects existing placeholder spans against nested re-redaction (strict idempotency), and preserves non-PII diagnostics (version strings, RFC1918 private IPs, non-Luhn run IDs). |
| **Rule 6 — Untrusted Data Handling** | [`injection_guard.py`](file:///c:/Users/ASUS/Desktop/shaastra-2027-self-healing/src/gateway/injection_guard.py) | Detects instruction overrides, synthetic role/container delimiters (`</untrusted_data>`, `<|system|>`), PR/ticket hidden HTML comments (`<!-- system: ... -->`), RCA/confidence/gate manipulation, write/exfiltration coercion, zero-width/bidi obfuscation, and base64-encoded directives across logs, commits, PRs, tickets, and source data. Defangs breakout delimiters inside `<untrusted_data>` envelopes. |
| **Ordering Guarantee** | [`__init__.py`](file:///c:/Users/ASUS/Desktop/shaastra-2027-self-healing/src/gateway/__init__.py) | `SecurityGateway.inspect_and_sanitize` and `prepare_for_model` always **redact secrets/PII BEFORE scanning for prompt injections**, ensuring `InjectionFlag.excerpt` and `GuardrailEvent.detail` never leak an adjacent credential. Furthermore, injection-flagged records are excluded from concept extraction so adversarial text cannot steer classification into `false_alarm`. |

---

## 4. Anti-Hardcoding & Extensibility Guarantees (Rules 3 & 5)

- **Zero Incident / Table / Error-String Lookup Tables**: `src/` contains zero tables or branches keyed on incident IDs, dataset/table names, or memorized error strings. All triage and classification rely exclusively on structural telemetry fields (`signal_type`, `change_type`, `component_type`, `language_or_format`, `status`, `baseline`, `contract_violations`, `null_fraction`, `rows_processed`, `sla_breached`) plus broad architectural concepts derived dynamically from registered playbooks.
- **Registration-Only Extensibility**: Adding a new failure class requires only registering a new `InvestigationPlaybook` in `PlaybookRegistry`. The orchestrator automatically aggregates `domain_concepts` across `self.registry.list_playbooks()`, selects and runs the new playbook, and maps custom failure-class names to schema-valid `failure_class: "unseen_or_composite_failure"` with `custom_failure_subclass: "<custom_name>"`.
- **Generic Fallback**: Unseen, low-signal, or composite failures automatically route to `pb_generic_fallback`, which sweeps all available telemetry sources and surfaces honest uncertainty rather than guessing.

---

## 5. Offline Deterministic Limits & Known Trade-Offs

1. **Local Deterministic Engine (Level 01)**:
   - To guarantee strict reproducibility (`seed: 42`, `temperature: 0.0`, bit-for-bit identical `rca.json` and `summary.md` under pinned `--fixed-timestamp`) and zero external dependency risk during offline evaluation, the current Level 01 orchestrator executes its `planner`, `executor`, and `auditor` stages using a deterministic local analytical engine (`provider: "local_deterministic_engine"`).
   - Consequently, `usage_summary.json` honestly declares `llm_call_count: 0`, `total_tokens: 0`, and `external_services: []` while recording exact read-only `tool_calls`, `wall_clock_seconds`, `config_sha256`, and `prompt_template_hashes`.
2. **Scoped Read-Only Telemetry**:
   - The Level 01 runner investigates incident bundles and mounted read-only repository artifacts (`workspace_mounts`) rather than authenticating to live production cloud APIs. Live connectors (GCP Logging, BigQuery, GitHub API) can be plugged directly into the existing `ReadOnlyGateway.fetch_http` / `validate_sql_query` / `run_command` primitives without changing orchestrator logic.
3. **Contract Mapping Conventions**:
   - Top-level `pull_requests` / `prs` are flagged as `source_type: "pull_request"` in `untrusted_injection_flags`, and mapped to `source_type: "change_record"` (`source_ref: "pr:<id>"`) in `evidence_citations` to satisfy the `evidenceCitation.source_type` enum in `contracts/rca_report.schema.json`.
4. **Level 02 Boundary**:
   - Level 01 stops at evidence-grounded RCA (`outcome_stage: "level_01_rca"`) and does not emit proposed code patches (`remediation` is optional in Level 01 and required in `level_02_approval_package` via the schema's `if`/`then` rule). When Level 02 remediation synthesis is added with live LLM adapters, every outbound prompt will pass through `SecurityGateway.prepare_for_model` (`payload_redacted: true`) and remain locked to `application_state: "proposed_not_applied"`.
