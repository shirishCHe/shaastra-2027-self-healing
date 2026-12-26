"""Minimal, non-applied remediation recommendation engine (Level 02 Approval Package).

Generates schema-valid ``remediation`` sections and optional unified-diff ``proposed_fix.patch``
artifacts explicitly labelled ``PROPOSED – NOT APPLIED``. Never modifies target repositories.
"""

from __future__ import annotations

from typing import Any, Mapping, Sequence

from src.gateway.output_writer import PROPOSED_NOT_APPLIED_BANNER


_CLASS_TO_ACTION: Mapping[str, str] = {
    "data_pipeline_failure": "code_change",
    "schema_or_data_contract_change": "code_change",
    "sql_or_transformation_error": "code_change",
    "framework_or_application_code_defect": "code_change",
    "cloud_service_degradation_or_misconfiguration": "infrastructure_change",
    "infrastructure_or_configuration_change": "configuration_change",
    "authentication_permissions_connectivity": "permission_change",
    "api_failure_rate_limit_dependency": "configuration_change",
    "data_quality_or_source_data_condition": "data_correction",
}


def _select_action_type(
    *,
    is_real_incident: bool,
    verdict: str,
    failure_class: str,
    confidence_level: str,
    skeptic_verdict: str | None = None,
) -> str:
    if not is_real_incident or verdict == "false_alarm" or failure_class == "false_alarm":
        return "no_action_false_alarm"
    if skeptic_verdict == "refuted":
        return "escalate"
    if verdict == "inconclusive" or confidence_level in {"insufficient_evidence", "low"}:
        return "escalate"
    if failure_class == "unseen_or_composite_failure":
        return "escalate"
    return _CLASS_TO_ACTION.get(failure_class, "escalate")


def _build_proposed_patch(
    *,
    action_type: str,
    component: str,
    repository: str | None,
    file_or_resource: str | None,
    failure_class: str,
    why: str,
    supporting_ids: Sequence[str],
    secondary_fault_component: str | None = None,
    target_context_lines: Sequence[str] = (),
) -> tuple[str, str | None]:
    """Return ``(proposed_change_spec, optional_patch_file_content)``."""
    cite_label = ", ".join(supporting_ids[:4]) if supporting_ids else "none"
    target_path = file_or_resource or f"{component}/config_or_handler.yaml"
    repo_label = repository or "target-repo"

    if action_type == "no_action_false_alarm":
        return (
            f"{PROPOSED_NOT_APPLIED_BANNER}: No remediation change required. "
            f"Verify alert auto-recovery and optionally tune alert threshold/suppression window "
            f"on '{component}' (citations: {cite_label}).",
            None,
        )

    if action_type == "wait_and_monitor":
        return (
            f"{PROPOSED_NOT_PLIED_BANNER}: Hold automated changes and monitor '{component}' "
            f"for one additional execution cycle while collecting missing telemetry (citations: {cite_label}).".replace(
                "NOT_PLIED", "NOT APPLIED"
            ),
            None,
        )

    if action_type == "escalate":
        return (
            f"{PROPOSED_NOT_APPLIED_BANNER}: Evidence is insufficient or unclassifiable to propose "
            f"a safe code/config change. Escalate '{component}' to the owning service team to collect "
            f"missing runtime logs, change diffs, and dependency metrics (citations: {cite_label}).",
            None,
        )

    summary_line = " ".join(why.strip().split())[:180]
    sec_note = (
        f"# Secondary Fault Component: {secondary_fault_component}"
        if secondary_fault_component
        else None
    )
    patch_lines = [
        f"# {PROPOSED_NOT_APPLIED_BANNER}",
        f"# Component: {component} ({repo_label})",
        f"# Failure Class: {failure_class}",
        f"# Evidence Citations: {cite_label}",
        *([sec_note] if sec_note else []),
        f"# Rationale: {summary_line}",
        f"--- a/{target_path}",
        f"+++ b/{target_path}",
    ]
    if target_context_lines:
        ctx = list(target_context_lines[:3])
        patch_lines.append(f"@@ -1,{len(ctx)} +1,{len(ctx) + 1} @@")
        for line in ctx:
            patch_lines.append(f" {line}")
        patch_lines.append(
            f"+# PROPOSED FIX ({PROPOSED_NOT_APPLIED_BANNER}): Minimal change for '{failure_class}' citing {cite_label} (requires human review)."
        )
    else:
        patch_lines.extend(
            [
                "@@ -1,1 +1,2 @@",
                f" # Review target resource '{target_path}' for '{failure_class}'",
                f"+# PROPOSED FIX ({PROPOSED_NOT_APPLIED_BANNER}): Apply minimal fix addressing cited root cause ({cite_label}) after human review.",
            ]
        )
    patch_lines.append("")
    patch_text = "\n".join(patch_lines)
    return patch_text.strip(), patch_text


def build_remediation_plan(
    *,
    is_real_incident: bool,
    verdict: str,
    failure_class: str,
    confidence_level: str,
    where_block: Mapping[str, Any],
    why_text: str,
    impacted_components: Sequence[str],
    supporting_evidence_ids: Sequence[str],
    skeptic_verdict: str | None = None,
    secondary_fault_component: str | None = None,
    target_context_lines: Sequence[str] = (),
) -> tuple[dict[str, Any], str | None]:
    """Synthesize a schema-valid Level 02 ``remediation`` dict and optional patch artifact."""
    component = str(where_block.get("component") or "unknown_component")
    repository = where_block.get("repository")
    file_or_resource = where_block.get("file_or_resource")

    action_type = _select_action_type(
        is_real_incident=is_real_incident,
        verdict=verdict,
        failure_class=failure_class,
        confidence_level=confidence_level,
        skeptic_verdict=skeptic_verdict,
    )

    proposed_change, patch_text = _build_proposed_patch(
        action_type=action_type,
        component=component,
        repository=repository if isinstance(repository, str) else None,
        file_or_resource=file_or_resource if isinstance(file_or_resource, str) else None,
        failure_class=failure_class,
        why=why_text,
        supporting_ids=supporting_evidence_ids,
        secondary_fault_component=secondary_fault_component,
        target_context_lines=target_context_lines,
    )
    patch_ref = "proposed_fix.patch" if patch_text is not None else None

    if action_type == "no_action_false_alarm":
        summary = f"No remediation required on '{component}'; confirmed false alarm."
        risks = ["Tuning alert thresholds too aggressively could delay detection of a future real incident."]
        validation = [
            f"Confirm next scheduled run of '{component}' remains healthy with zero SLA breaches.",
            "Record false-alarm closure in the incident tracking queue.",
        ]
        rollback = "Restore previous alert threshold/routing configuration if future alerts are missed."
    elif action_type == "escalate":
        summary = f"Escalate '{component}' for manual investigation before proposing any change."
        risks = [
            "Applying a speculative fix without corroborating root-cause evidence risks masking the true fault or introducing regressions."
        ]
        validation = [
            f"Collect missing logs, metrics, and recent change history for '{component}'.",
            "Re-run the incident agent once missing telemetry is attached.",
        ]
        rollback = "No system changes are proposed; no rollback is required."
    elif action_type == "wait_and_monitor":
        summary = f"Wait and monitor '{component}' while gathering additional telemetry."
        risks = ["Extended observation could delay mitigation if the condition escalates into an SLA breach."]
        validation = [f"Monitor error rate and latency on '{component}' over the next polling interval."]
        rollback = "No system changes are proposed; escalate immediately if SLA breaches recur."
    else:
        target_label = file_or_resource or component
        summary = (
            f"{PROPOSED_NOT_APPLIED_BANNER}: Minimal {action_type.replace('_', ' ')} targeting "
            f"'{target_label}' to resolve '{failure_class}'."
        )
        risks = [
            f"Modifying '{target_label}' may affect downstream consumers listed in impacted_components.",
            "Validate compatibility in staging before any manual production rollout.",
        ]
        validation = [
            f"Execute unit/contract checks covering '{target_label}' in staging.",
            f"Verify error logs and SLA metrics on '{component}' return to baseline after manual deployment.",
            "Confirm zero regressions across downstream dependent components.",
        ]
        rollback = (
            f"Revert the manual {action_type.replace('_', ' ')} on '{target_label}' to the prior known-good revision "
            f"and re-run validation checks if errors persist."
        )

    extra_impacted = {component}
    if secondary_fault_component:
        extra_impacted.add(secondary_fault_component)
    remediation: dict[str, Any] = {
        "application_state": "proposed_not_applied",
        "action_type": action_type,
        "target": {
            "component": component,
            "repository": repository if isinstance(repository, str) else None,
            "file_or_resource": file_or_resource if isinstance(file_or_resource, str) else None,
        },
        "summary": summary,
        "proposed_change": proposed_change,
        "risks": risks,
        "impacted_components": sorted(set(impacted_components) | extra_impacted),
        "validation_approach": validation,
        "rollback_considerations": rollback,
        "patch_ref": patch_ref,
    }
    return remediation, patch_text
