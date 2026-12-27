"""Evidence-grounded, non-applied remediation recommendation engine (Level 02 Approval Package).

Generates schema-valid ``remediation`` sections explicitly labelled ``PROPOSED – NOT APPLIED``.
Never emits comment-only placeholder patches and never invents code or values:
- A ``proposed_fix.patch`` unified diff is emitted ONLY when verified minimal edits apply
  verbatim to the actual target file contents (checked in pure Python via ``difflib.unified_diff``).
- Whenever a verified minimal diff cannot be constructed, emits a clear, evidence-grounded
  written recommendation in ``proposed_change`` with ``patch_ref=None`` and no ``.patch`` file.
"""

from __future__ import annotations

import difflib
import re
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

_PLACEHOLDER_COMMENT_RE = re.compile(
    r"^\s*(?:#|--|//|/\*)\s*(?:PROPOSED\s+FIX|TODO|FIXME|PLACEHOLDER|REVIEW\s+TARGET)",
    re.IGNORECASE,
)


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


def _is_placeholder_line(line: str) -> bool:
    stripped = line.strip()
    if not stripped:
        return True
    if _PLACEHOLDER_COMMENT_RE.match(stripped):
        return True
    if PROPOSED_NOT_APPLIED_BANNER in stripped and stripped.startswith(("#", "--", "//")):
        return True
    return False


def build_verified_unified_diff(
    *,
    target_path: str,
    target_file_text: str,
    edits: Sequence[Mapping[str, Any]],
    component: str,
    repository: str | None,
    failure_class: str,
    supporting_ids: Sequence[str],
    rationale: str,
    secondary_fault_component: str | None = None,
) -> str | None:
    """Apply verified verbatim ``old_line -> new_line`` edits to ``target_file_text`` in memory.

    Returns a real unified diff prefixed with ``# PROPOSED – NOT APPLIED``, or ``None`` if any
    edit is missing verbatim from ``target_file_text``, is a no-op, or is a placeholder comment.
    """
    if not target_file_text or not edits:
        return None

    original_lines = target_file_text.splitlines()
    updated_lines = list(original_lines)
    applied_any = False

    for edit in edits:
        if not isinstance(edit, Mapping):
            return None
        old_line = edit.get("old_line")
        new_line = edit.get("new_line")
        if not isinstance(old_line, str) or not isinstance(new_line, str):
            return None
        if "\n" in old_line or "\n" in new_line:
            return None
        if old_line == new_line:
            return None
        if _is_placeholder_line(new_line):
            return None
        # Require exact verbatim match in the actual target file (unique or first exact occurrence).
        try:
            idx = updated_lines.index(old_line)
        except ValueError:
            return None
        updated_lines[idx] = new_line
        applied_any = True

    if not applied_any:
        return None

    diff_body = list(
        difflib.unified_diff(
            original_lines,
            updated_lines,
            fromfile=f"a/{target_path}",
            tofile=f"b/{target_path}",
            lineterm="",
            n=2,
        )
    )
    if not diff_body:
        return None

    cite_label = ", ".join(supporting_ids[:4]) if supporting_ids else "none"
    repo_label = repository or "target-repo"
    header = [
        f"# {PROPOSED_NOT_APPLIED_BANNER}",
        f"# Component: {component} ({repo_label})",
        f"# Failure Class: {failure_class}",
        f"# Evidence Citations: {cite_label}",
    ]
    if secondary_fault_component:
        header.append(f"# Secondary Fault Component: {secondary_fault_component}")
    if rationale.strip():
        header.append(f"# Rationale: {' '.join(rationale.strip().split())[:220]}")
    return "\n".join(header + diff_body) + "\n"


def _build_written_recommendation(
    *,
    action_type: str,
    component: str,
    file_or_resource: str | None,
    failure_class: str,
    why: str,
    supporting_ids: Sequence[str],
    secondary_fault_component: str | None = None,
    llm_recommendation: str | None = None,
) -> str:
    """Build a clear, evidence-grounded written recommendation (no placeholder patch)."""
    cite_label = ", ".join(supporting_ids[:4]) if supporting_ids else "none"
    target_label = file_or_resource or component
    cause_summary = " ".join(why.strip().split())[:320]

    if action_type == "no_action_false_alarm":
        return (
            f"{PROPOSED_NOT_APPLIED_BANNER}: No remediation change required. "
            f"Verify alert auto-recovery and optionally review alert threshold/suppression settings "
            f"on '{component}' (citations: {cite_label})."
        )
    if action_type == "wait_and_monitor":
        return (
            f"{PROPOSED_NOT_APPLIED_BANNER}: Hold automated changes and monitor '{component}' "
            f"for one additional execution cycle while collecting missing telemetry (citations: {cite_label})."
        )
    if action_type == "escalate":
        return (
            f"{PROPOSED_NOT_APPLIED_BANNER}: Evidence is insufficient or unclassifiable to propose "
            f"a safe code/config change. Escalate '{component}' to the owning service team to collect "
            f"missing runtime logs, change diffs, and dependency metrics (citations: {cite_label})."
        )

    if llm_recommendation and llm_recommendation.strip():
        clean = " ".join(llm_recommendation.strip().split())
        if not clean.startswith(PROPOSED_NOT_APPLIED_BANNER):
            clean = f"{PROPOSED_NOT_APPLIED_BANNER}: {clean}"
        return clean

    sec_clause = (
        f" Also inspect independent secondary fault component '{secondary_fault_component}'."
        if secondary_fault_component
        else ""
    )
    return (
        f"{PROPOSED_NOT_APPLIED_BANNER}: Manual {action_type.replace('_', ' ')} recommended — "
        f"no automated unified diff emitted because exact target-line edits could not be verified "
        f"from available local file contents and cited evidence alone. "
        f"Inspect '{target_label}' on component '{component}' for '{failure_class}' "
        f"(citations: {cite_label}). Observed cause: {cause_summary}.{sec_clause}"
    )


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
    target_file_text: str | None = None,
    proposed_edits: Sequence[Mapping[str, Any]] = (),
    llm_recommendation: str | None = None,
    llm_rationale: str | None = None,
) -> tuple[dict[str, Any], str | None]:
    """Synthesize a schema-valid Level 02 ``remediation`` dict and optional verified patch artifact."""
    component = str(where_block.get("component") or "unknown_component")
    repository = where_block.get("repository")
    file_or_resource = where_block.get("file_or_resource")
    repo_str = repository if isinstance(repository, str) else None
    file_str = file_or_resource if isinstance(file_or_resource, str) else None

    action_type = _select_action_type(
        is_real_incident=is_real_incident,
        verdict=verdict,
        failure_class=failure_class,
        confidence_level=confidence_level,
        skeptic_verdict=skeptic_verdict,
    )

    patch_text: str | None = None
    if (
        action_type not in {"no_action_false_alarm", "wait_and_monitor", "escalate"}
        and target_file_text
        and file_str
        and proposed_edits
    ):
        patch_text = build_verified_unified_diff(
            target_path=file_str.split(":", 1)[0],
            target_file_text=target_file_text,
            edits=proposed_edits,
            component=component,
            repository=repo_str,
            failure_class=failure_class,
            supporting_ids=supporting_evidence_ids,
            rationale=llm_rationale or why_text,
            secondary_fault_component=secondary_fault_component,
        )

    if patch_text is not None:
        proposed_change = patch_text.strip()
        patch_ref: str | None = "proposed_fix.patch"
    else:
        proposed_change = _build_written_recommendation(
            action_type=action_type,
            component=component,
            file_or_resource=file_str,
            failure_class=failure_class,
            why=why_text,
            supporting_ids=supporting_evidence_ids,
            secondary_fault_component=secondary_fault_component,
            llm_recommendation=llm_recommendation,
        )
        patch_ref = None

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
    elif patch_ref is not None:
        target_label = file_str or component
        summary = (
            f"{PROPOSED_NOT_APPLIED_BANNER}: Verified minimal {action_type.replace('_', ' ')} diff "
            f"for '{target_label}' addressing '{failure_class}'."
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
    else:
        target_label = file_str or component
        summary = (
            f"{PROPOSED_NOT_APPLIED_BANNER}: Written {action_type.replace('_', ' ')} recommendation "
            f"for '{target_label}' (no patch file generated)."
        )
        risks = [
            f"Applying an unverified change to '{target_label}' may affect downstream consumers listed in impacted_components.",
            "Confirm exact target revision and values in staging before making any manual change.",
        ]
        validation = [
            f"Review cited evidence and target resource '{target_label}' with the owning team.",
            f"Verify error logs and SLA metrics on '{component}' return to baseline after manual remediation.",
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
            "repository": repo_str,
            "file_or_resource": file_str,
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
