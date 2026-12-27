# Incident RCA Summary — `fx-05-auth-permissions-connectivity`

## One-Screen Executive Summary

| Field | Value |
|---|---|
| **Report ID** | `rca-7fd24e14f138` (`level_02_approval_package`) |
| **Diagnosis Verdict** | `confirmed_root_cause` (Real Incident: `True`) |
| **Failure Class** | `authentication_permissions_connectivity` |
| **Severity** | `HIGH` (SLA breach: `False`) |
| **First Affected Component** | `iam_policy_binding` (symptom on `feature_export_service`) |
| **Confidence** | `medium` (`0.74`) — evidence sufficient: `True` |
| **LLM Execution Mode** | `live_llm` (fallback: `False`) |
| **Approval Gate** | `awaiting_human_decision` (`changes_applied=False`) |

- **What went wrong:** Incident classified as 'authentication_permissions_connectivity' originating on 'iam_policy_binding' and manifesting as a symptom on 'feature_export_service'.
- **Where:** component=`iam_policy_binding`, repo=`fixtures/target-repo`, file/resource=`infra/service_config.yaml`, rev=`rev-iam-502`
- **Why:** Revoked RBAC IAM role binding in EV-0005 caused authentication and permission errors in feature_export_service as evidenced by EV-0001, EV-0002, EV-0004, and EV-0007. Correlated change (EV-0005): change_type=permission component=iam_policy_binding repo=fixtures/target-repo rev=rev-iam-502 files=['infra/service_config.yaml']: Revoked RBAC IAM role binding from analytics service account during access audit. Direct fault evidence (EV-0004): [ERROR] component=feature_export_service: Authentication and IAM permission check failed: unauthorized forbidden access on dataset read.
- **Observed Symptom:** [feature_export_service] [log_pattern] component=feature_export_service: Spiking IAM permission denied and unauthorized authentication errors
- **Underlying Root Cause:** [iam_policy_binding] change_type=permission component=iam_policy_binding repo=fixtures/target-repo rev=rev-iam-502 files=['infra/service_config.yaml']: Revoked RBAC IAM role binding from analytics service account during access audit

### Guardrails & Uncertainty
- **Read-Only Enforced:** `True` (blocked write attempts: `0`)
- **Redactions Applied:** `2` (`{'EMAIL': 2}`)
- **Untrusted Prompt-Injection Flags:** `0`
- **Loop-Backs / Tool Calls:** `2` loop-back(s), `11` tool call(s)

<details>
<summary><strong>Confidence Factors (0.74 / medium)</strong></summary>

| Factor | Contribution | Max | Rationale |
|---|---:|---:|---|
| `evidence_breadth` | `+0.300` | `+0.30` | 5 distinct substantive source type(s) retrieved (alert, change_record, code_or_config, execution_run, log). |
| `root_component_corroboration` | `+0.140` | `+0.22` | 1 fault/change source type (change_record) corroborates 'iam_policy_binding'. |
| `causal_chain_corroboration` | `+0.180` | `+0.18` | Both pre-fault change record and direct fault-onset telemetry link cause to effect. |
| `hypothesis_clarity` | `+0.250` | `+0.25` | Leading hypothesis H-01 confirmed with clear evidence-backed margin (0.15). |
| `missing_telemetry_penalty` | `-0.000` | `+0.00` | All 4 core telemetry categories present (0 penalty). |
| `fallback_or_budget_penalty` | `+0.000` | `+0.00` | Matched domain playbook within tool budget (0 penalty). |
| `llm_adjudication_adjustment` | `-0.130` | `+0.10` | Live LLM adjudication (gemini-3.5-flash-lite, temp=0.0) calibrated score to 0.740 for verdict 'confirmed_root_cause' (bounded <= +0.10, missing_core=0, root_sources=1). |

</details>

<details>
<summary><strong>Causal Chain (Evidence-Grounded)</strong></summary>

1. **[iam_policy_binding]** Triggering change recorded: change_type=permission component=iam_policy_binding repo=fixtures/target-repo rev=rev-iam-502 files=['infra/service_config.yaml']: Revoked RBAC IAM role binding from analytics service account during access audit _(evidence: `EV-0005`)_
2. **[feature_export_service]** Fault onset observed on 'feature_export_service': [ERROR] component=feature_export_service: Authentication and IAM permission check failed: unauthorized forbidden access on dataset read _(evidence: `EV-0004`, `EV-0007`)_
3. **[feature_export_service]** Upstream fault on 'iam_policy_binding' propagated along tracked dependencies to downstream component 'feature_export_service'. _(evidence: `EV-0003`)_
4. **[feature_export_service]** Downstream symptom surfaced on 'feature_export_service': [log_pattern] component=feature_export_service: Spiking IAM permission denied and unauthorized authentication errors _(evidence: `EV-0001`, `EV-0002`)_

</details>

<details>
<summary><strong>Skeptic / Falsification Review (survived)</strong></summary>

- **Challenged Claim:** Root cause 'authentication_permissions_connectivity' originating on 'iam_policy_binding' (verdict=confirmed_root_cause).
- **Verdict:** `survived` (live LLM: `True`)
- **Counter-Hypotheses Tested:** `H-02:cloud_service_degradation_or_misconfiguration (rejected)`, `H-03:unseen_or_composite_failure (rejected)`, `cloud_service_degradation_or_misconfiguration`, `unseen_or_composite_failure`
- **Contradicting Evidence:** none
- **Secondary Simultaneous Fault:** `none`
- **Rationale:** The leading root cause survived the skeptic review. EV-0005 directly shows the IAM role revocation preceding the IAM permission errors in EV-0001, EV-0002, EV-0004, and EV-0007.

</details>

<details>
<summary><strong>Hypotheses Evaluated</strong></summary>

- **H-01** (`confirmed`, class=`authentication_permissions_connectivity`): An authentication, IAM/permission, or network connectivity fault affecting 'iam_policy_binding' blocked execution and propagated to 'feature_export_service'. — Supported by 2 retrieved evidence item(s) and structural indicators (has_error_logs, has_permission_change; net_score=0.85). _(supporting: `EV-0004`, `EV-0005`; refuting: none)_
- **H-02** (`rejected`, class=`cloud_service_degradation_or_misconfiguration`): Managed cloud service degradation, quota exhaustion, or misconfiguration at 'iam_policy_binding' disrupted downstream consumers including 'feature_export_service'. — Rejected by contradicting evidence (EV-0005). _(supporting: `EV-0004`; refuting: `EV-0005`)_
- **H-03** (`rejected`, class=`unseen_or_composite_failure`): An unseen or multi-factor fault originating near 'iam_policy_binding' propagated across dependencies to manifest on 'feature_export_service'. — Rejected in favor of stronger corroborated root cause 'authentication_permissions_connectivity' (H-01, score=0.85 vs 0.70). _(supporting: `EV-0004`, `EV-0005`, `EV-0007`; refuting: none)_

</details>

<details>
<summary><strong>Chronological Timeline & Blast Radius</strong></summary>

- **Upstream Origins:** `iam_policy_binding`
- **Impacted Components:** `feature_export_service`, `iam_policy_binding`
- **Downstream At Risk:** `feature_export_service`

- `2026-12-20T07:55:00Z` **[iam_policy_binding / change]** change_type=permission component=iam_policy_binding repo=fixtures/target-repo rev=rev-iam-502 files=['infra/service_config.yaml']: Revoked RBAC IAM role binding from analytics service account during a (`EV-0005`)
- `2026-12-20T08:04:00Z` **[feature_export_service / fault_onset]** run=run-fx05-fail component=feature_export_service status=failed duration_s=None rows=None revision=None error=IAM permission forbidden while reading upstream store (`EV-0007`)
- `2026-12-20T08:04:10Z` **[feature_export_service / fault_onset]** [ERROR] component=feature_export_service: Authentication and IAM permission check failed: unauthorized forbidden access on dataset read (`EV-0004`)
- `2026-12-20T08:05:00Z` **[feature_export_service / alert_fired]** [log_pattern] component=feature_export_service: Spiking IAM permission denied and unauthorized authentication errors (`EV-0001`)
- `2026-12-20T08:05:05Z` **[feature_export_service / alert_fired]** status=firing component=feature_export_service sla_breached=False: Service account IAM forbidden errors (`EV-0002`)

</details>

<details>
<summary><strong>Verified Evidence Citations (7)</strong></summary>

| Evidence ID | Source Type | Source Ref | Injection Flagged | SHA-256 (prefix) | Excerpt |
|---|---|---|---|---|---|
| `EV-0001` | `trigger_signal` | `signal:sig-fx05-01` | `False` | `6ded5cd9d842` | [log_pattern] component=feature_export_service: Spiking IAM permission denied and unauthorized authentication errors |
| `EV-0002` | `alert` | `alert:al-fx05-01` | `False` | `f497b585c968` | status=firing component=feature_export_service sla_breached=False: Service account IAM forbidden errors |
| `EV-0003` | `lineage` | `lineage:iam_policy_binding->feature_export_service` | `False` | `9d5d813a3c00` | lineage edge: iam_policy_binding --(authorizes)--> feature_export_service |
| `EV-0004` | `log` | `log:log-fx05-01` | `False` | `4bbb368ad11e` | [ERROR] component=feature_export_service: Authentication and IAM permission check failed: unauthorized forbidden access on dataset read |
| `EV-0005` | `change_record` | `change:chg-fx05-01` | `False` | `cf96f88d7bdc` | change_type=permission component=iam_policy_binding repo=fixtures/target-repo rev=rev-iam-502 files=['infra/service_config.yaml']: Revoked R |
| `EV-0006` | `code_or_config` | `workspace:iam_config:service_config.yaml` | `False` | `f0b28173e120` | mounted_file=iam_config (service_config.yaml): service: analytics_worker_pool region: us-central1 runtime:   replicas: 4   memory_limit_mi:  |
| `EV-0007` | `execution_run` | `run:run-fx05-fail` | `False` | `53375421fa5a` | run=run-fx05-fail component=feature_export_service status=failed duration_s=None rows=None revision=None error=IAM permission forbidden whil |

</details>

_Artifacts: `rca.json`, `trace.json`, `usage_summary.json` — trace terminal state: `halted_at_approval_gate`._
