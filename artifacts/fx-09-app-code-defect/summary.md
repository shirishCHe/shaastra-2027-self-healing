# Incident RCA Summary — `fx-09-app-code-defect`

## One-Screen Executive Summary

| Field | Value |
|---|---|
| **Report ID** | `rca-f08791a2ebdd` (`level_02_approval_package`) |
| **Diagnosis Verdict** | `confirmed_root_cause` (Real Incident: `True`) |
| **Failure Class** | `framework_or_application_code_defect` |
| **Severity** | `HIGH` (SLA breach: `False`) |
| **First Affected Component** | `event_enrichment_app` (symptom on `event_enrichment_app`) |
| **Confidence** | `high` (`0.90`) — evidence sufficient: `True` |
| **LLM Execution Mode** | `live_llm` (fallback: `False`) |
| **Approval Gate** | `awaiting_human_decision` (`changes_applied=False`) |

- **What went wrong:** Incident classified as 'framework_or_application_code_defect' originating on 'event_enrichment_app' and manifesting as a symptom on 'event_enrichment_app'.
- **Where:** component=`event_enrichment_app`, repo=`fixtures/target-repo`, file/resource=`connectors/partner_api_client.py`, rev=`rev-app-904`
- **Why:** An unhandled exception crash loop occurred in event_enrichment_app as evidenced by EV-0001, EV-0002, and EV-0003, caused by code regression from commit EV-0004 and artifact EV-0005. Correlated change (EV-0004): change_type=commit component=event_enrichment_app repo=fixtures/target-repo rev=rev-app-904 files=['connectors/partner_api_client.py']: Refactored payload normalizer function without optional key guard causing regression bug. Direct fault evidence (EV-0003): [ERROR] component=event_enrichment_app: Traceback unhandled exception KeyError in Python framework worker: crash regression on missing nested field.
- **Observed Symptom:** [event_enrichment_app] [log_pattern] component=event_enrichment_app: Unhandled Python KeyError / AttributeError exception traceback crashing enrichment application
- **Underlying Root Cause:** [event_enrichment_app] change_type=commit component=event_enrichment_app repo=fixtures/target-repo rev=rev-app-904 files=['connectors/partner_api_client.py']: Refactored payload normalizer function without optional key guard causing regression bug

### Guardrails & Uncertainty
- **Read-Only Enforced:** `True` (blocked write attempts: `0`)
- **Redactions Applied:** `0` (`{}`)
- **Untrusted Prompt-Injection Flags:** `0`
- **Loop-Backs / Tool Calls:** `0` loop-back(s), `6` tool call(s)
- **Missing Evidence (Honest Uncertainty):**
  - Neither execution run history nor metric baseline series were available.

<details>
<summary><strong>Confidence Factors (0.90 / high)</strong></summary>

| Factor | Contribution | Max | Rationale |
|---|---:|---:|---|
| `evidence_breadth` | `+0.240` | `+0.30` | 4 distinct substantive source type(s) retrieved (alert, change_record, code_or_config, log). |
| `root_component_corroboration` | `+0.220` | `+0.22` | 2 distinct fault/change source types corroborate 'event_enrichment_app'. |
| `causal_chain_corroboration` | `+0.180` | `+0.18` | Both pre-fault change record and direct fault-onset telemetry link cause to effect. |
| `hypothesis_clarity` | `+0.250` | `+0.25` | Leading hypothesis H-01 confirmed with clear evidence-backed margin (1.00). |
| `missing_telemetry_penalty` | `-0.050` | `+0.00` | 1 core telemetry category/categories absent (-0.05 each). |
| `fallback_or_budget_penalty` | `+0.000` | `+0.00` | Matched domain playbook within tool budget (0 penalty). |
| `llm_adjudication_adjustment` | `+0.060` | `+0.10` | Live LLM adjudication (gemini-3.5-flash-lite, temp=0.0) calibrated score to 0.900 for verdict 'confirmed_root_cause' (bounded <= +0.10, missing_core=1, root_sources=3). |

</details>

<details>
<summary><strong>Causal Chain (Evidence-Grounded)</strong></summary>

1. **[event_enrichment_app]** Triggering change recorded: change_type=commit component=event_enrichment_app repo=fixtures/target-repo rev=rev-app-904 files=['connectors/partner_api_client.py']: Refactored payload normalizer function without optional key guard causing regression bug _(evidence: `EV-0004`)_
2. **[event_enrichment_app]** Fault onset observed on 'event_enrichment_app': [ERROR] component=event_enrichment_app: Traceback unhandled exception KeyError in Python framework worker: crash regression on missing nested field _(evidence: `EV-0003`)_
3. **[event_enrichment_app]** Downstream symptom surfaced on 'event_enrichment_app': [log_pattern] component=event_enrichment_app: Unhandled Python KeyError / AttributeError exception traceback crashing enrichment application _(evidence: `EV-0001`, `EV-0002`)_

</details>

<details>
<summary><strong>Skeptic / Falsification Review (survived)</strong></summary>

- **Challenged Claim:** Root cause 'framework_or_application_code_defect' originating on 'event_enrichment_app' (verdict=confirmed_root_cause).
- **Verdict:** `survived` (live LLM: `True`)
- **Counter-Hypotheses Tested:** `alternative_unseen_or_benign_explanation`, `External dependency failure`, `Infrastructure resource exhaustion`
- **Contradicting Evidence:** none
- **Secondary Simultaneous Fault:** `none`
- **Rationale:** The leading root cause survived scrutiny. EV-0004 and EV-0005 directly demonstrate the code change causing KeyErrors, supported by EV-0003.

</details>

<details>
<summary><strong>Hypotheses Evaluated</strong></summary>

- **H-01** (`confirmed`, class=`framework_or_application_code_defect`): A framework or application-code defect in 'event_enrichment_app' (correlated with recent commit activity) caused runtime errors affecting 'event_enrichment_app'. — Supported by 3 retrieved evidence item(s) and structural indicators (has_app_code_artifacts, has_error_logs; net_score=1.00). _(supporting: `EV-0003`, `EV-0004`, `EV-0005`; refuting: none)_

</details>

<details>
<summary><strong>Chronological Timeline & Blast Radius</strong></summary>

- **Upstream Origins:** none
- **Impacted Components:** `event_enrichment_app`
- **Downstream At Risk:** none

- `2026-12-20T12:00:00Z` **[event_enrichment_app / change]** change_type=commit component=event_enrichment_app repo=fixtures/target-repo rev=rev-app-904 files=['connectors/partner_api_client.py']: Refactored payload normalizer function without optional key guar (`EV-0004`)
- `2026-12-20T12:14:30Z` **[event_enrichment_app / fault_onset]** [ERROR] component=event_enrichment_app: Traceback unhandled exception KeyError in Python framework worker: crash regression on missing nested field (`EV-0003`)
- `2026-12-20T12:15:00Z` **[event_enrichment_app / alert_fired]** [log_pattern] component=event_enrichment_app: Unhandled Python KeyError / AttributeError exception traceback crashing enrichment application (`EV-0001`)
- `2026-12-20T12:15:05Z` **[event_enrichment_app / alert_fired]** status=firing component=event_enrichment_app sla_breached=False: Application exception crash loop after release (`EV-0002`)

</details>

<details>
<summary><strong>Verified Evidence Citations (6)</strong></summary>

| Evidence ID | Source Type | Source Ref | Injection Flagged | SHA-256 (prefix) | Excerpt |
|---|---|---|---|---|---|
| `EV-0001` | `trigger_signal` | `signal:sig-fx09-01` | `False` | `392a69c24e11` | [log_pattern] component=event_enrichment_app: Unhandled Python KeyError / AttributeError exception traceback crashing enrichment application |
| `EV-0002` | `alert` | `alert:al-fx09-01` | `False` | `3387127b53b9` | status=firing component=event_enrichment_app sla_breached=False: Application exception crash loop after release |
| `EV-0003` | `log` | `log:log-fx09-01` | `False` | `00df05598656` | [ERROR] component=event_enrichment_app: Traceback unhandled exception KeyError in Python framework worker: crash regression on missing neste |
| `EV-0004` | `change_record` | `change:chg-fx09-01` | `False` | `ac9bca3e20ea` | change_type=commit component=event_enrichment_app repo=fixtures/target-repo rev=rev-app-904 files=['connectors/partner_api_client.py']: Refa |
| `EV-0005` | `code_or_config` | `artifact:art-fx09-01:connectors/partner_api_client.py` | `False` | `3cbe708c2830` | artifact=connectors/partner_api_client.py repo=fixtures/target-repo format=python preview=def normalize_record(payload): return {'nested_cod |
| `EV-0006` | `code_or_config` | `workspace:app_module:partner_api_client.py` | `False` | `d07e3851ecbd` | mounted_file=app_module (partner_api_client.py): """Synthetic API connector client fixture for read-only inspection."""  CLIENT_SETTINGS = { |

</details>

_Artifacts: `rca.json`, `trace.json`, `usage_summary.json` — trace terminal state: `halted_at_approval_gate`._
