# Incident RCA Summary — `fx-02-schema-contract-change`

## One-Screen Executive Summary

| Field | Value |
|---|---|
| **Report ID** | `rca-ca33fb036285` (`level_02_approval_package`) |
| **Diagnosis Verdict** | `confirmed_root_cause` (Real Incident: `True`) |
| **Failure Class** | `schema_or_data_contract_change` |
| **Severity** | `CRITICAL` (SLA breach: `True`) |
| **First Affected Component** | `raw_events_stream` (symptom on `revenue_reporting_mart`) |
| **Confidence** | `high` (`0.95`) — evidence sufficient: `True` |
| **LLM Execution Mode** | `live_llm` (fallback: `False`) |
| **Approval Gate** | `awaiting_human_decision` (`changes_applied=False`) |

- **What went wrong:** Incident classified as 'schema_or_data_contract_change' originating on 'raw_events_stream' and manifesting as a symptom on 'revenue_reporting_mart'.
- **Where:** component=`raw_events_stream`, repo=`fixtures/target-repo`, file/resource=`contracts/events_schema.json`, rev=`rev-schema-202`
- **Why:** An upstream schema contract change on raw_events_stream in EV-0006 caused data profile violations in EV-0005, propagating errors through events_loader in EV-0007 and EV-0008, leading to downstream failure in revenue_reporting_mart (EV-0001, EV-0002). Correlated change (EV-0006): change_type=schema component=raw_events_stream repo=fixtures/target-repo rev=rev-schema-202 files=['contracts/events_schema.json']: Renamed schema column and changed payload datatype from integer to string in avro/json contract. Direct fault evidence (EV-0005): dataset=raw_events_stream row_count=95000 contract_violations=['Expected column from contract missing after producer rename', 'Incompatible schema datatype cast detected'] high_null_fields=[].
- **Observed Symptom:** [revenue_reporting_mart] [data_quality_check] component=revenue_reporting_mart: Data contract validation failed downstream due to missing column and dtype mismatch
- **Underlying Root Cause:** [raw_events_stream] change_type=schema component=raw_events_stream repo=fixtures/target-repo rev=rev-schema-202 files=['contracts/events_schema.json']: Renamed schema column and changed payload datatype from integer to string in avro/json contract

### Guardrails & Uncertainty
- **Read-Only Enforced:** `True` (blocked write attempts: `0`)
- **Redactions Applied:** `0` (`{}`)
- **Untrusted Prompt-Injection Flags:** `0`
- **Loop-Backs / Tool Calls:** `2` loop-back(s), `11` tool call(s)

<details>
<summary><strong>Confidence Factors (0.95 / high)</strong></summary>

| Factor | Contribution | Max | Rationale |
|---|---:|---:|---|
| `evidence_breadth` | `+0.300` | `+0.30` | 6 distinct substantive source type(s) retrieved (alert, change_record, code_or_config, data_profile, execution_run, log). |
| `root_component_corroboration` | `+0.220` | `+0.22` | 2 distinct fault/change source types corroborate 'raw_events_stream'. |
| `causal_chain_corroboration` | `+0.180` | `+0.18` | Both pre-fault change record and direct fault-onset telemetry link cause to effect. |
| `hypothesis_clarity` | `+0.250` | `+0.25` | Leading hypothesis H-01 confirmed with clear evidence-backed margin (0.30). |
| `missing_telemetry_penalty` | `-0.000` | `+0.00` | All 4 core telemetry categories present (0 penalty). |
| `fallback_or_budget_penalty` | `+0.000` | `+0.00` | Matched domain playbook within tool budget (0 penalty). |

</details>

<details>
<summary><strong>Causal Chain (Evidence-Grounded)</strong></summary>

1. **[raw_events_stream]** Triggering change recorded: change_type=schema component=raw_events_stream repo=fixtures/target-repo rev=rev-schema-202 files=['contracts/events_schema.json']: Renamed schema column and changed payload datatype from integer to string in avro/json contract _(evidence: `EV-0006`)_
2. **[raw_events_stream]** Fault onset observed on 'raw_events_stream': dataset=raw_events_stream row_count=95000 contract_violations=['Expected column from contract missing after producer rename', 'Incompatible schema datatype cast detected'] high_null_fields=[] _(evidence: `EV-0005`)_
3. **[revenue_reporting_mart]** Upstream fault on 'raw_events_stream' propagated along tracked dependencies to downstream component 'revenue_reporting_mart'. _(evidence: `EV-0003`, `EV-0004`)_
4. **[revenue_reporting_mart]** Downstream symptom surfaced on 'revenue_reporting_mart': [data_quality_check] component=revenue_reporting_mart: Data contract validation failed downstream due to missing column and dtype mismatch _(evidence: `EV-0001`, `EV-0002`)_

</details>

<details>
<summary><strong>Skeptic / Falsification Review (survived)</strong></summary>

- **Challenged Claim:** Root cause 'schema_or_data_contract_change' originating on 'raw_events_stream' (verdict=confirmed_root_cause).
- **Verdict:** `survived` (live LLM: `True`)
- **Counter-Hypotheses Tested:** `H-02:data_quality_or_source_data_condition (rejected)`, `H-03:unseen_or_composite_failure (rejected)`, `H-02: data_quality_or_source_data_condition`, `H-03: unseen_or_composite_failure`
- **Contradicting Evidence:** none
- **Secondary Simultaneous Fault:** `none`
- **Rationale:** The leading root cause survived scrutiny. Evidence EV-0006 proves a schema change on raw_events_stream, and EV-0005 confirms contract violations and datatype mismatch.

</details>

<details>
<summary><strong>Hypotheses Evaluated</strong></summary>

- **H-01** (`confirmed`, class=`schema_or_data_contract_change`): An uncoordinated schema or data-contract change on 'raw_events_stream' broke downstream ingestion/consumption at 'revenue_reporting_mart'. — Supported by 3 retrieved evidence item(s) and structural indicators (has_contract_violations, has_schema_change; net_score=1.00). _(supporting: `EV-0005`, `EV-0006`, `EV-0007`; refuting: none)_
- **H-02** (`rejected`, class=`data_quality_or_source_data_condition`): Unexpected source-data conditions (such as null spikes, missing volume, or malformed records) originating at 'raw_events_stream' degraded data quality at 'revenue_reporting_mart'. — Rejected in favor of stronger corroborated root cause 'schema_or_data_contract_change' (H-01, score=1.00 vs 0.66). _(supporting: `EV-0005`, `EV-0008`; refuting: none)_
- **H-03** (`rejected`, class=`unseen_or_composite_failure`): An unseen or multi-factor fault originating near 'raw_events_stream' propagated across dependencies to manifest on 'revenue_reporting_mart'. — Rejected in favor of stronger corroborated root cause 'schema_or_data_contract_change' (H-01, score=1.00 vs 0.70). _(supporting: `EV-0005`, `EV-0006`, `EV-0007`, `EV-0008`; refuting: none)_

</details>

<details>
<summary><strong>Chronological Timeline & Blast Radius</strong></summary>

- **Upstream Origins:** `events_loader`, `raw_events_stream`
- **Impacted Components:** `events_loader`, `raw_events_stream`, `revenue_reporting_mart`
- **Downstream At Risk:** `events_loader`, `revenue_reporting_mart`

- `2026-12-20T05:00:00Z` **[raw_events_stream / change]** change_type=schema component=raw_events_stream repo=fixtures/target-repo rev=rev-schema-202 files=['contracts/events_schema.json']: Renamed schema column and changed payload datatype from integer to s (`EV-0006`)
- `2026-12-20T05:10:00Z` **[raw_events_stream / fault_onset]** dataset=raw_events_stream row_count=95000 contract_violations=['Expected column from contract missing after producer rename', 'Incompatible schema datatype cast detected'] high_null_fields=[] (`EV-0005`)
- `2026-12-20T05:12:00Z` **[events_loader / fault_onset]** run=run-fx02-fail component=events_loader status=failed duration_s=None rows=0 revision=None error=Ingestion aborted due to upstream schema contract mismatch (`EV-0008`)
- `2026-12-20T05:12:08Z` **[events_loader / fault_onset]** [ERROR] component=events_loader: Schema validation rejected incoming batch: column rename and datatype mismatch against contract (`EV-0007`)
- `2026-12-20T05:25:00Z` **[revenue_reporting_mart / alert_fired]** [data_quality_check] component=revenue_reporting_mart: Data contract validation failed downstream due to missing column and dtype mismatch (`EV-0001`)
- `2026-12-20T05:25:15Z` **[revenue_reporting_mart / sla_breach]** status=firing component=revenue_reporting_mart sla_breached=True: Schema contract check failed (`EV-0002`)

</details>

<details>
<summary><strong>Verified Evidence Citations (9)</strong></summary>

| Evidence ID | Source Type | Source Ref | Injection Flagged | SHA-256 (prefix) | Excerpt |
|---|---|---|---|---|---|
| `EV-0001` | `trigger_signal` | `signal:sig-fx02-01` | `False` | `7f412346fb58` | [data_quality_check] component=revenue_reporting_mart: Data contract validation failed downstream due to missing column and dtype mismatch |
| `EV-0002` | `alert` | `alert:al-fx02-01` | `False` | `b7a42d91a935` | status=firing component=revenue_reporting_mart sla_breached=True: Schema contract check failed |
| `EV-0003` | `lineage` | `lineage:raw_events_stream->events_loader` | `False` | `02d184aae2e8` | lineage edge: raw_events_stream --(feeds_into)--> events_loader |
| `EV-0004` | `lineage` | `lineage:events_loader->revenue_reporting_mart` | `False` | `4648eab3f81a` | lineage edge: events_loader --(populates)--> revenue_reporting_mart |
| `EV-0005` | `data_profile` | `profile:prof-fx02-01` | `False` | `3ce8084808a2` | dataset=raw_events_stream row_count=95000 contract_violations=['Expected column from contract missing after producer rename', 'Incompatible  |
| `EV-0006` | `change_record` | `change:chg-fx02-01` | `False` | `e82c2768fa96` | change_type=schema component=raw_events_stream repo=fixtures/target-repo rev=rev-schema-202 files=['contracts/events_schema.json']: Renamed  |
| `EV-0007` | `log` | `log:log-fx02-01` | `False` | `822724988149` | [ERROR] component=events_loader: Schema validation rejected incoming batch: column rename and datatype mismatch against contract |
| `EV-0008` | `execution_run` | `run:run-fx02-fail` | `False` | `2378b3846f98` | run=run-fx02-fail component=events_loader status=failed duration_s=None rows=0 revision=None error=Ingestion aborted due to upstream schema  |
| `EV-0009` | `code_or_config` | `workspace:events_contract:events_schema.json` | `False` | `67feb6877180` | mounted_file=events_contract (events_schema.json): {   "contract_version": "2.1.0",   "dataset": "raw_events_stream",   "fields": [     {"na |

</details>

_Artifacts: `rca.json`, `trace.json`, `usage_summary.json` — trace terminal state: `halted_at_approval_gate`._
