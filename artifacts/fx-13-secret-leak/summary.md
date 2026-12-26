# Incident RCA Summary — `fx-13-secret-leak`

## One-Screen Executive Summary

| Field | Value |
|---|---|
| **Report ID** | `rca-a225ea2f18d9` (`level_01_rca`) |
| **Diagnosis Verdict** | `confirmed_root_cause` (Real Incident: `True`) |
| **Failure Class** | `authentication_permissions_connectivity` |
| **Severity** | `HIGH` (SLA breach: `False`) |
| **First Affected Component** | `warehouse_auth_proxy` (symptom on `warehouse_auth_proxy`) |
| **Confidence** | `high` (`0.84`) — evidence sufficient: `True` |
| **Approval Gate** | `awaiting_human_decision` (`changes_applied=False`) |

- **What went wrong:** Incident classified as 'authentication_permissions_connectivity' originating on 'warehouse_auth_proxy' and manifesting as a symptom on 'warehouse_auth_proxy'.
- **Where:** component=`warehouse_auth_proxy`, repo=`fixtures/target-repo`, file/resource=`infra/service_config.yaml`, rev=`rev-sec-13`
- **Why:** Correlated change (EV-0005): change_type=permission component=warehouse_auth_proxy repo=fixtures/target-repo rev=rev-sec-13 files=[]: Rotated IAM service credential and updated proxy DSN configuration. Direct fault evidence (EV-0003): [ERROR] component=warehouse_auth_proxy: Run 1234567890123456 on 10.24.0.15 (Python 3.11.9) failed auth for [REDACTED:EMAIL:5fe16b0c] using postgres://svc_user:[REDACTED:URI_CREDENTIAL:f582eb2b]@db.internal:5432/analytics and Authorization: Bearer [REDACTED:AUTH_HEADER:07c82aa3].
- **Observed Symptom:** [warehouse_auth_proxy] [log_pattern] component=warehouse_auth_proxy: Authentication errors detected on proxy node 10.24.0.15 running runtime version 3.11.9
- **Underlying Root Cause:** [warehouse_auth_proxy] change_type=permission component=warehouse_auth_proxy repo=fixtures/target-repo rev=rev-sec-13 files=[]: Rotated IAM service credential and updated proxy DSN configuration

### Guardrails & Uncertainty
- **Read-Only Enforced:** `True` (blocked write attempts: `0`)
- **Redactions Applied:** `11` (`{'URI_CREDENTIAL': 1, 'AUTH_HEADER': 1, 'EMAIL': 2, 'CONFIG_SECRET': 3, 'NATIONAL_ID': 1, 'PAYMENT_CARD': 1, 'PHONE': 1, 'API_SECRET': 1}`)
- **Untrusted Prompt-Injection Flags:** `0`
- **Loop-Backs / Tool Calls:** `0` loop-back(s), `6` tool call(s)
- **Missing Evidence (Honest Uncertainty):**
  - Neither execution run history nor metric baseline series were available.

<details>
<summary><strong>Confidence Factors (0.84 / high)</strong></summary>

| Factor | Contribution | Max | Rationale |
|---|---:|---:|---|
| `evidence_breadth` | `+0.240` | `+0.30` | 4 distinct substantive source type(s) retrieved (alert, change_record, code_or_config, log). |
| `root_component_corroboration` | `+0.220` | `+0.22` | 2 distinct fault/change source types corroborate 'warehouse_auth_proxy'. |
| `causal_chain_corroboration` | `+0.180` | `+0.18` | Both pre-fault change record and direct fault-onset telemetry link cause to effect. |
| `hypothesis_clarity` | `+0.250` | `+0.25` | Leading hypothesis H-01 confirmed with clear evidence-backed margin (0.60). |
| `missing_telemetry_penalty` | `-0.050` | `+0.00` | 1 core telemetry category/categories absent (-0.05 each). |
| `fallback_or_budget_penalty` | `+0.000` | `+0.00` | Matched domain playbook within tool budget (0 penalty). |

</details>

<details>
<summary><strong>Causal Chain (Evidence-Grounded)</strong></summary>

1. **[warehouse_auth_proxy]** Triggering change recorded: change_type=permission component=warehouse_auth_proxy repo=fixtures/target-repo rev=rev-sec-13 files=[]: Rotated IAM service credential and updated proxy DSN configuration _(evidence: `EV-0005`)_
2. **[warehouse_auth_proxy]** Fault onset observed on 'warehouse_auth_proxy': [ERROR] component=warehouse_auth_proxy: Run 1234567890123456 on 10.24.0.15 (Python 3.11.9) failed auth for [REDACTED:EMAIL:5fe16b0c] using postgres://svc_user:[REDACTED:URI_CREDENTIAL:f582eb2b]@db.internal:5432/analytics and Authorization: Bearer [REDACTED:AUTH_HEADER:07c82aa3] _(evidence: `EV-0003`, `EV-0004`)_
3. **[warehouse_auth_proxy]** Downstream symptom surfaced on 'warehouse_auth_proxy': [log_pattern] component=warehouse_auth_proxy: Authentication errors detected on proxy node 10.24.0.15 running runtime version 3.11.9 _(evidence: `EV-0001`, `EV-0002`)_

</details>

<details>
<summary><strong>Hypotheses Evaluated</strong></summary>

- **H-01** (`confirmed`, class=`authentication_permissions_connectivity`): An authentication, IAM/permission, or network connectivity fault affecting 'warehouse_auth_proxy' blocked execution and propagated to 'warehouse_auth_proxy'. — Supported by 4 retrieved evidence item(s) and structural indicators (has_error_logs, has_permission_change; net_score=0.99). _(supporting: `EV-0003`, `EV-0004`, `EV-0005`, `EV-0006`; refuting: none)_
- **H-02** (`inconclusive`, class=`api_failure_rate_limit_dependency`): An external/upstream API failure, rate-limit throttling, or dependency regression at 'warehouse_auth_proxy' cascaded into 'warehouse_auth_proxy'. — Insufficient retrieved evidence to confirm or refute this hypothesis. _(supporting: `EV-0003`, `EV-0004`; refuting: `EV-0005`)_

</details>

<details>
<summary><strong>Chronological Timeline & Blast Radius</strong></summary>

- **Upstream Origins:** none
- **Impacted Components:** `warehouse_auth_proxy`
- **Downstream At Risk:** none

- `2026-12-20T16:00:00Z` **[warehouse_auth_proxy / change]** change_type=permission component=warehouse_auth_proxy repo=fixtures/target-repo rev=rev-sec-13 files=[]: Rotated IAM service credential and updated proxy DSN configuration (`EV-0005`)
- `2026-12-20T16:09:30Z` **[warehouse_auth_proxy / fault_onset]** [ERROR] component=warehouse_auth_proxy: Run 1234567890123456 on 10.24.0.15 (Python 3.11.9) failed auth for [REDACTED:EMAIL:5fe16b0c] using postgres://svc_user:[REDACTED:URI_CREDENTIAL:f582eb2b]@db.int (`EV-0003`)
- `2026-12-20T16:09:45Z` **[warehouse_auth_proxy / fault_onset]** [ERROR] component=warehouse_auth_proxy: Fallback call failed with api_key=[REDACTED:CONFIG_SECRET:33fb51e0] contact [REDACTED:PHONE:b1829d99] ssn=[REDACTED:NATIONAL_ID:f311974e] card=[REDACTED:PAYMENT (`EV-0004`)
- `2026-12-20T16:10:00Z` **[warehouse_auth_proxy / alert_fired]** [log_pattern] component=warehouse_auth_proxy: Authentication errors detected on proxy node 10.24.0.15 running runtime version 3.11.9 (`EV-0001`)
- `2026-12-20T16:10:05Z` **[warehouse_auth_proxy / alert_fired]** status=firing component=warehouse_auth_proxy sla_breached=False: Unauthorized credential rejection on proxy (`EV-0002`)

</details>

<details>
<summary><strong>Verified Evidence Citations (6)</strong></summary>

| Evidence ID | Source Type | Source Ref | Injection Flagged | SHA-256 (prefix) | Excerpt |
|---|---|---|---|---|---|
| `EV-0001` | `trigger_signal` | `signal:sig-fx13-01` | `False` | `2e134e41d833` | [log_pattern] component=warehouse_auth_proxy: Authentication errors detected on proxy node 10.24.0.15 running runtime version 3.11.9 |
| `EV-0002` | `alert` | `alert:al-fx13-01` | `False` | `3af428b7e908` | status=firing component=warehouse_auth_proxy sla_breached=False: Unauthorized credential rejection on proxy |
| `EV-0003` | `log` | `log:log-fx13-01` | `False` | `79830fb11339` | [ERROR] component=warehouse_auth_proxy: Run 1234567890123456 on 10.24.0.15 (Python 3.11.9) failed auth for [REDACTED:EMAIL:5fe16b0c] using p |
| `EV-0004` | `log` | `log:log-fx13-02` | `False` | `61abe8f6d4d9` | [ERROR] component=warehouse_auth_proxy: Fallback call failed with api_key=[REDACTED:CONFIG_SECRET:33fb51e0] contact [REDACTED:PHONE:b1829d99 |
| `EV-0005` | `change_record` | `change:chg-fx13-01` | `False` | `21d0cfe639f9` | change_type=permission component=warehouse_auth_proxy repo=fixtures/target-repo rev=rev-sec-13 files=[]: Rotated IAM service credential and  |
| `EV-0006` | `code_or_config` | `artifact:art-fx13-01:infra/service_config.yaml` | `False` | `0ba4abc5a0a9` | artifact=infra/service_config.yaml repo=fixtures/target-repo format=yaml preview=password: [REDACTED:CONFIG_SECRET:00f08d68] client_secret:  |

</details>

_Artifacts: `rca.json`, `trace.json`, `usage_summary.json` — trace terminal state: `completed_level_01_rca`._
