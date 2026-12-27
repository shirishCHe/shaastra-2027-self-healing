# Incident RCA Summary — `fx-08-data-quality-source-condition`

## One-Screen Executive Summary

| Field | Value |
|---|---|
| **Report ID** | `rca-eb88b565d7ae` (`level_02_approval_package`) |
| **Diagnosis Verdict** | `confirmed_root_cause` (Real Incident: `True`) |
| **Failure Class** | `data_quality_or_source_data_condition` |
| **Severity** | `CRITICAL` (SLA breach: `True`) |
| **First Affected Component** | `vendor_feed_source` (symptom on `customer_retention_report`) |
| **Confidence** | `medium` (`0.74`) — evidence sufficient: `True` |
| **LLM Execution Mode** | `live_llm` (fallback: `False`) |
| **Approval Gate** | `awaiting_human_decision` (`changes_applied=False`) |

- **What went wrong:** Incident classified as 'data_quality_or_source_data_condition' originating on 'vendor_feed_source' and manifesting as a symptom on 'customer_retention_report'.
- **Where:** component=`vendor_feed_source`, repo=`None`, file/resource=`None`, rev=`None`
- **Why:** Anomalies originated at vendor_feed_source with null threshold violations and baseline breaches as shown in EV-0005 and EV-0007, propagating downstream to customer_retention_report (EV-0001, EV-0002). Direct fault evidence (EV-0005): dataset=vendor_feed_source row_count=0 contract_violations=['Null fraction threshold exceeded for non-nullable key', 'Unexpected zero-row partition delivered by upstream source'] high_null_fields=['customer_key(null=0.92)', 'region_code(null=0.88)'].
- **Observed Symptom:** [customer_retention_report] [data_quality_check] component=customer_retention_report: Data quality completeness anomaly: sudden null spike and empty row count in source dataset
- **Underlying Root Cause:** [vendor_feed_source] dataset=vendor_feed_source row_count=0 contract_violations=['Null fraction threshold exceeded for non-nullable key', 'Unexpected zero-row partition delivered by upstream source'] high_null_fields=['customer_key(null=0.92)', 'region_code(null=0.88)']

### Guardrails & Uncertainty
- **Read-Only Enforced:** `True` (blocked write attempts: `0`)
- **Redactions Applied:** `0` (`{}`)
- **Untrusted Prompt-Injection Flags:** `0`
- **Loop-Backs / Tool Calls:** `0` loop-back(s), `7` tool call(s)
- **Missing Evidence (Honest Uncertainty):**
  - Error/runtime logs for 'vendor_feed_source' were not present in the bundle.
  - Recent deployment, commit, schema, config, or permission change history was absent.
  - Read-only repository code or configuration artifacts were unavailable.

<details>
<summary><strong>Confidence Factors (0.74 / medium)</strong></summary>

| Factor | Contribution | Max | Rationale |
|---|---:|---:|---|
| `evidence_breadth` | `+0.240` | `+0.30` | 4 distinct substantive source type(s) retrieved (alert, data_profile, execution_run, metric). |
| `root_component_corroboration` | `+0.220` | `+0.22` | 2 distinct fault/change source types corroborate 'vendor_feed_source'. |
| `causal_chain_corroboration` | `+0.100` | `+0.18` | Direct fault-onset telemetry retrieved without a correlated internal change record. |
| `hypothesis_clarity` | `+0.250` | `+0.25` | Leading hypothesis H-01 confirmed with clear evidence-backed margin (0.56). |
| `missing_telemetry_penalty` | `-0.150` | `+0.00` | 3 core telemetry category/categories absent (-0.05 each). |
| `fallback_or_budget_penalty` | `+0.000` | `+0.00` | Matched domain playbook within tool budget (0 penalty). |
| `llm_adjudication_adjustment` | `+0.080` | `+0.10` | Live LLM adjudication (gemini-3.5-flash-lite, temp=0.0) calibrated score to 0.740 for verdict 'confirmed_root_cause' (bounded <= +0.10, missing_core=3, root_sources=1). |

</details>

<details>
<summary><strong>Causal Chain (Evidence-Grounded)</strong></summary>

1. **[vendor_feed_source]** Fault onset observed on 'vendor_feed_source': dataset=vendor_feed_source row_count=0 contract_violations=['Null fraction threshold exceeded for non-nullable key', 'Unexpected zero-row partition delivered by upstream source'] high_null_fields=['customer_key(null=0.92)', 'region_code(null=0.88)'] _(evidence: `EV-0005`, `EV-0007`)_
2. **[customer_retention_report]** Upstream fault on 'vendor_feed_source' propagated along tracked dependencies to downstream component 'customer_retention_report'. _(evidence: `EV-0003`, `EV-0004`)_
3. **[customer_retention_report]** Downstream symptom surfaced on 'customer_retention_report': [data_quality_check] component=customer_retention_report: Data quality completeness anomaly: sudden null spike and empty row count in source dataset _(evidence: `EV-0001`, `EV-0002`)_

</details>

<details>
<summary><strong>Skeptic / Falsification Review (survived)</strong></summary>

- **Challenged Claim:** Root cause 'data_quality_or_source_data_condition' originating on 'vendor_feed_source' (verdict=confirmed_root_cause).
- **Verdict:** `survived` (live LLM: `True`)
- **Counter-Hypotheses Tested:** `H-02:schema_or_data_contract_change (inconclusive)`, `schema_or_data_contract_change`
- **Contradicting Evidence:** none
- **Secondary Simultaneous Fault:** `none`
- **Rationale:** The leading root cause survived scrutiny. Evidence EV-0005, EV-0006, and EV-0007 confirm the fault originated in vendor_feed_source with null fraction threshold breaches.

</details>

<details>
<summary><strong>Hypotheses Evaluated</strong></summary>

- **H-01** (`confirmed`, class=`data_quality_or_source_data_condition`): Unexpected source-data conditions (such as null spikes, missing volume, or malformed records) originating at 'vendor_feed_source' degraded data quality at 'customer_retention_report'. — Supported by 3 retrieved evidence item(s) and structural indicators (has_contract_violations, has_null_spike, has_row_count_anomaly; net_score=0.95). _(supporting: `EV-0005`, `EV-0006`, `EV-0007`; refuting: none)_
- **H-02** (`inconclusive`, class=`schema_or_data_contract_change`): An uncoordinated schema or data-contract change on 'vendor_feed_source' broke downstream ingestion/consumption at 'customer_retention_report'. — Insufficient retrieved evidence to confirm or refute this hypothesis. _(supporting: `EV-0005`; refuting: none)_

</details>

<details>
<summary><strong>Chronological Timeline & Blast Radius</strong></summary>

- **Upstream Origins:** `curated_customers`, `vendor_feed_source`
- **Impacted Components:** `curated_customers`, `customer_retention_report`, `vendor_feed_source`
- **Downstream At Risk:** `curated_customers`, `customer_retention_report`

- `2026-12-20T11:05:00Z` **[vendor_feed_source / fault_onset]** dataset=vendor_feed_source row_count=0 contract_violations=['Null fraction threshold exceeded for non-nullable key', 'Unexpected zero-row partition delivered by upstream source'] high_null_fields=['cu (`EV-0005`)
- `2026-12-20T11:05:00Z` **[vendor_feed_source / fault_onset]** metric=source_null_fraction component=vendor_feed_source baseline_breached=True (value=0.92 > expected_max=0.05) (`EV-0007`)
- `2026-12-20T11:08:00Z` **[curated_customers / observation]** run=run-fx08-01 component=curated_customers status=succeeded duration_s=None rows=0 revision=None error= (`EV-0006`)
- `2026-12-20T11:15:00Z` **[customer_retention_report / alert_fired]** [data_quality_check] component=customer_retention_report: Data quality completeness anomaly: sudden null spike and empty row count in source dataset (`EV-0001`)
- `2026-12-20T11:15:05Z` **[customer_retention_report / sla_breach]** status=firing component=customer_retention_report sla_breached=True: Null spike and row completeness anomaly detected (`EV-0002`)

</details>

<details>
<summary><strong>Verified Evidence Citations (7)</strong></summary>

| Evidence ID | Source Type | Source Ref | Injection Flagged | SHA-256 (prefix) | Excerpt |
|---|---|---|---|---|---|
| `EV-0001` | `trigger_signal` | `signal:sig-fx08-01` | `False` | `04afbf25233d` | [data_quality_check] component=customer_retention_report: Data quality completeness anomaly: sudden null spike and empty row count in source |
| `EV-0002` | `alert` | `alert:al-fx08-01` | `False` | `c0e34ee17a85` | status=firing component=customer_retention_report sla_breached=True: Null spike and row completeness anomaly detected |
| `EV-0003` | `lineage` | `lineage:vendor_feed_source->curated_customers` | `False` | `e000eae508e0` | lineage edge: vendor_feed_source --(feeds_into)--> curated_customers |
| `EV-0004` | `lineage` | `lineage:curated_customers->customer_retention_report` | `False` | `f3936a17afd2` | lineage edge: curated_customers --(powers)--> customer_retention_report |
| `EV-0005` | `data_profile` | `profile:prof-fx08-01` | `False` | `89eb19ae0986` | dataset=vendor_feed_source row_count=0 contract_violations=['Null fraction threshold exceeded for non-nullable key', 'Unexpected zero-row pa |
| `EV-0006` | `execution_run` | `run:run-fx08-01` | `False` | `64b9a68cff98` | run=run-fx08-01 component=curated_customers status=succeeded duration_s=None rows=0 revision=None error= |
| `EV-0007` | `metric` | `metric:met-fx08-01` | `False` | `2dca7e92523b` | metric=source_null_fraction component=vendor_feed_source baseline_breached=True (value=0.92 > expected_max=0.05) |

</details>

_Artifacts: `rca.json`, `trace.json`, `usage_summary.json` — trace terminal state: `halted_at_approval_gate`._
