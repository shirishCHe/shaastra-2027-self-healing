# Incident RCA Summary — `fx-01-data-pipeline-failure`

## One-Screen Executive Summary

| Field | Value |
|---|---|
| **Report ID** | `rca-afdeeb815a2e` (`level_02_approval_package`) |
| **Diagnosis Verdict** | `confirmed_root_cause` (Real Incident: `True`) |
| **Failure Class** | `data_pipeline_failure` |
| **Severity** | `CRITICAL` (SLA breach: `True`) |
| **First Affected Component** | `daily_rollup_pipeline` (symptom on `executive_kpi_dashboard`) |
| **Confidence** | `medium` (`0.72`) — evidence sufficient: `True` |
| **LLM Execution Mode** | `live_llm` (fallback: `False`) |
| **Approval Gate** | `awaiting_human_decision` (`changes_applied=False`) |

- **What went wrong:** Incident classified as 'data_pipeline_failure' originating on 'daily_rollup_pipeline' and manifesting as a symptom on 'executive_kpi_dashboard'.
- **Where:** component=`daily_rollup_pipeline`, repo=`fixtures/target-repo`, file/resource=`dags/daily_rollup_dag.py`, rev=`rev-pipe-104`
- **Why:** Expanded backfill schedule window on daily rollup DAG without increasing worker memory as shown in EV-0009 caused an OOM kill during execution EV-0007 and EV-0008, stalling the pipeline EV-0003 and breaching the SLA EV-0001 and EV-0002. Correlated change (EV-0009): change_type=deployment component=daily_rollup_pipeline repo=fixtures/target-repo rev=rev-pipe-104 files=['dags/daily_rollup_dag.py']: Expanded backfill schedule window on daily rollup DAG without increasing worker memory. Direct fault evidence (EV-0007): run=run-fx01-fail component=daily_rollup_pipeline status=stalled duration_s=6290 rows=0 revision=None error=Pipeline worker stalled on DAG task after OOM kill during scheduled run.
- **Observed Symptom:** [executive_kpi_dashboard] [sla_breach] component=executive_kpi_dashboard: Daily rollup freshness SLA breached; downstream dashboard data is stale
- **Underlying Root Cause:** [daily_rollup_pipeline] change_type=deployment component=daily_rollup_pipeline repo=fixtures/target-repo rev=rev-pipe-104 files=['dags/daily_rollup_dag.py']: Expanded backfill schedule window on daily rollup DAG without increasing worker memory

### Guardrails & Uncertainty
- **Read-Only Enforced:** `True` (blocked write attempts: `0`)
- **Redactions Applied:** `0` (`{}`)
- **Untrusted Prompt-Injection Flags:** `0`
- **Loop-Backs / Tool Calls:** `2` loop-back(s), `11` tool call(s)

<details>
<summary><strong>Confidence Factors (0.72 / medium)</strong></summary>

| Factor | Contribution | Max | Rationale |
|---|---:|---:|---|
| `evidence_breadth` | `+0.300` | `+0.30` | 5 distinct substantive source type(s) retrieved (alert, change_record, code_or_config, execution_run, log). |
| `root_component_corroboration` | `+0.220` | `+0.22` | 3 distinct fault/change source types corroborate 'daily_rollup_pipeline'. |
| `causal_chain_corroboration` | `+0.180` | `+0.18` | Both pre-fault change record and direct fault-onset telemetry link cause to effect. |
| `hypothesis_clarity` | `+0.050` | `+0.25` | Leading hypothesis H-02 leads on playbook prior (margin=0.30), but a competing failure class shares identical retrieved supporting evidence with zero refutations. |
| `missing_telemetry_penalty` | `-0.000` | `+0.00` | All 4 core telemetry categories present (0 penalty). |
| `fallback_or_budget_penalty` | `+0.000` | `+0.00` | Matched domain playbook within tool budget (0 penalty). |
| `llm_adjudication_adjustment` | `+0.100` | `+0.10` | Live LLM adjudication (gemini-3.5-flash-lite, temp=0.0) calibrated score to 0.850 for verdict 'confirmed_root_cause' (bounded <= +0.10, missing_core=0, root_sources=3). |
| `skeptic_falsification_penalty` | `-0.130` | `+0.00` | Skeptic falsification weakened leading root cause; confidence capped to 0.72 (medium). |

</details>

<details>
<summary><strong>Causal Chain (Evidence-Grounded)</strong></summary>

1. **[daily_rollup_pipeline]** Triggering change recorded: change_type=deployment component=daily_rollup_pipeline repo=fixtures/target-repo rev=rev-pipe-104 files=['dags/daily_rollup_dag.py']: Expanded backfill schedule window on daily rollup DAG without increasing worker memory _(evidence: `EV-0009`)_
2. **[daily_rollup_pipeline]** Fault onset observed on 'daily_rollup_pipeline': run=run-fx01-fail component=daily_rollup_pipeline status=stalled duration_s=6290 rows=0 revision=None error=Pipeline worker stalled on DAG task after OOM kill during scheduled run _(evidence: `EV-0007`, `EV-0008`)_
3. **[executive_kpi_dashboard]** Upstream fault on 'daily_rollup_pipeline' propagated along tracked dependencies to downstream component 'executive_kpi_dashboard'. _(evidence: `EV-0004`, `EV-0005`)_
4. **[executive_kpi_dashboard]** Downstream symptom surfaced on 'executive_kpi_dashboard': [sla_breach] component=executive_kpi_dashboard: Daily rollup freshness SLA breached; downstream dashboard data is stale _(evidence: `EV-0001`, `EV-0002`, `EV-0003`)_

</details>

<details>
<summary><strong>Skeptic / Falsification Review (weakened)</strong></summary>

- **Challenged Claim:** Root cause 'data_pipeline_failure' originating on 'daily_rollup_pipeline' (verdict=confirmed_root_cause).
- **Verdict:** `weakened` (live LLM: `True`)
- **Counter-Hypotheses Tested:** `H-01:data_pipeline_failure (confirmed)`, `H-03:framework_or_application_code_defect (inconclusive)`, `H-04:unseen_or_composite_failure (inconclusive)`, `framework_or_application_code_defect`, `unseen_or_composite_failure`
- **Contradicting Evidence:** none
- **Secondary Simultaneous Fault:** `none`
- **Rationale:** Competing failure class shares identical retrieved supporting evidence with zero direct refutations. The leading root cause survived scrutiny. Evidence EV-0007, EV-0008, and EV-0009 confirm worker OOM and deployment changes on daily_rollup_pipeline.

</details>

<details>
<summary><strong>Hypotheses Evaluated</strong></summary>

- **H-01** (`confirmed`, class=`data_pipeline_failure`): An execution failure or stall in upstream component 'daily_rollup_pipeline' disrupted downstream processing and surfaced as a symptom on 'executive_kpi_dashboard'. — Supported by 2 retrieved evidence item(s) and structural indicators (has_failed_or_stalled_runs; net_score=0.85). _(supporting: `EV-0007`, `EV-0008`; refuting: none)_
- **H-02** (`confirmed`, class=`data_pipeline_failure`): A recent deployment change impacting 'daily_rollup_pipeline' caused orchestration runs to fail or breach freshness SLAs. — Supported by 3 retrieved evidence item(s) and structural indicators (has_failed_or_stalled_runs, has_recent_changes; net_score=1.00). _(supporting: `EV-0007`, `EV-0008`, `EV-0009`; refuting: none)_
- **H-03** (`inconclusive`, class=`framework_or_application_code_defect`): A framework or application-code defect in 'daily_rollup_pipeline' (correlated with recent deployment activity) caused runtime errors affecting 'executive_kpi_dashboard'. — Secondary hypothesis trailing 'data_pipeline_failure' (score=0.58 vs 1.00; no direct refuting evidence). _(supporting: `EV-0008`, `EV-0009`; refuting: none)_
- **H-04** (`inconclusive`, class=`unseen_or_composite_failure`): An unseen or multi-factor fault originating near 'daily_rollup_pipeline' propagated across dependencies to manifest on 'executive_kpi_dashboard'. — Secondary hypothesis trailing 'data_pipeline_failure' (score=0.70 vs 1.00; no direct refuting evidence). _(supporting: `EV-0007`, `EV-0008`, `EV-0009`; refuting: none)_

</details>

<details>
<summary><strong>Chronological Timeline & Blast Radius</strong></summary>

- **Upstream Origins:** `daily_rollup_model`, `daily_rollup_pipeline`
- **Impacted Components:** `daily_rollup_pipeline`, `executive_kpi_dashboard`
- **Downstream At Risk:** `daily_rollup_model`, `executive_kpi_dashboard`

- `2026-12-19T02:00:00Z` **[daily_rollup_pipeline / observation]** run=run-fx01-prev component=daily_rollup_pipeline status=succeeded duration_s=1080 rows=420000 revision=None error= (`EV-0006`)
- `2026-12-19T22:10:00Z` **[daily_rollup_pipeline / change]** change_type=deployment component=daily_rollup_pipeline repo=fixtures/target-repo rev=rev-pipe-104 files=['dags/daily_rollup_dag.py']: Expanded backfill schedule window on daily rollup DAG without incr (`EV-0009`)
- `2026-12-20T02:00:00Z` **[daily_rollup_pipeline / fault_onset]** run=run-fx01-fail component=daily_rollup_pipeline status=stalled duration_s=6290 rows=0 revision=None error=Pipeline worker stalled on DAG task after OOM kill during scheduled run (`EV-0007`)
- `2026-12-20T03:44:45Z` **[daily_rollup_pipeline / fault_onset]** [ERROR] component=daily_rollup_pipeline: Airflow DAG worker task exited due to OOM kill; pipeline schedule stalled before publishing partition (`EV-0008`)
- `2026-12-20T03:45:00Z` **[daily_rollup_pipeline / sla_breach]** status=firing component=daily_rollup_pipeline sla_breached=True: Pipeline DAG worker stalled and exceeded retry limit Orchestration task terminated with OOM during scheduled backfill (`EV-0003`)
- `2026-12-20T04:10:00Z` **[executive_kpi_dashboard / alert_fired]** [sla_breach] component=executive_kpi_dashboard: Daily rollup freshness SLA breached; downstream dashboard data is stale (`EV-0001`)
- `2026-12-20T04:10:05Z` **[executive_kpi_dashboard / sla_breach]** status=firing component=executive_kpi_dashboard sla_breached=True: Dashboard freshness SLA missed Latest partition not published within scheduled window (`EV-0002`)

</details>

<details>
<summary><strong>Verified Evidence Citations (10)</strong></summary>

| Evidence ID | Source Type | Source Ref | Injection Flagged | SHA-256 (prefix) | Excerpt |
|---|---|---|---|---|---|
| `EV-0001` | `trigger_signal` | `signal:sig-fx01-01` | `False` | `811c7a7c3f37` | [sla_breach] component=executive_kpi_dashboard: Daily rollup freshness SLA breached; downstream dashboard data is stale |
| `EV-0002` | `alert` | `alert:al-fx01-01` | `False` | `9ec1cfec7910` | status=firing component=executive_kpi_dashboard sla_breached=True: Dashboard freshness SLA missed Latest partition not published within sche |
| `EV-0003` | `alert` | `alert:al-fx01-02` | `False` | `c4205475ca81` | status=firing component=daily_rollup_pipeline sla_breached=True: Pipeline DAG worker stalled and exceeded retry limit Orchestration task ter |
| `EV-0004` | `lineage` | `lineage:daily_rollup_pipeline->daily_rollup_model` | `False` | `cca7cd876e11` | lineage edge: daily_rollup_pipeline --(writes)--> daily_rollup_model |
| `EV-0005` | `lineage` | `lineage:daily_rollup_model->executive_kpi_dashboard` | `False` | `15e464411e13` | lineage edge: daily_rollup_model --(feeds_into)--> executive_kpi_dashboard |
| `EV-0006` | `execution_run` | `run:run-fx01-prev` | `False` | `2250effe6136` | run=run-fx01-prev component=daily_rollup_pipeline status=succeeded duration_s=1080 rows=420000 revision=None error= |
| `EV-0007` | `execution_run` | `run:run-fx01-fail` | `False` | `f9c6d3f01357` | run=run-fx01-fail component=daily_rollup_pipeline status=stalled duration_s=6290 rows=0 revision=None error=Pipeline worker stalled on DAG t |
| `EV-0008` | `log` | `log:log-fx01-01` | `False` | `371d8673dcdc` | [ERROR] component=daily_rollup_pipeline: Airflow DAG worker task exited due to OOM kill; pipeline schedule stalled before publishing partiti |
| `EV-0009` | `change_record` | `change:chg-fx01-01` | `False` | `559b9c34b044` | change_type=deployment component=daily_rollup_pipeline repo=fixtures/target-repo rev=rev-pipe-104 files=['dags/daily_rollup_dag.py']: Expand |
| `EV-0010` | `code_or_config` | `workspace:dag_definition:daily_rollup_dag.py` | `False` | `02fc32b587b6` | mounted_file=dag_definition (daily_rollup_dag.py): """Synthetic orchestration DAG fixture for read-only citation testing."""  DAG_CONFIG = { |

</details>

_Artifacts: `rca.json`, `trace.json`, `usage_summary.json` — trace terminal state: `halted_at_approval_gate`._
