"""Deterministic incident bundle mutator for anti-hardcoding generalization testing.

Renames every service/component/table/dataset to opaque synthetic identifiers,
shifts all ISO-8601 timestamps by a constant offset preserving causal order, and
paraphrases error text without altering underlying failure semantics.
"""

from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import hashlib
import re
from typing import Any, Mapping


_ISO_TS_RE = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})"
)

# Generic prose paraphrases preserving technical semantics while breaking exact-string matching.
_PARAPHRASE_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bfailed\b", re.IGNORECASE), "terminated abnormally"),
    (re.compile(r"\btimeout\b", re.IGNORECASE), "response deadline exceeded"),
    (re.compile(r"\btimed out\b", re.IGNORECASE), "exceeded deadline"),
    (re.compile(r"\brate limit(?:ed)?\b", re.IGNORECASE), "request throttling cap"),
    (re.compile(r"\bpermission denied\b", re.IGNORECASE), "authorization access refused"),
    (re.compile(r"\bunauthorized\b", re.IGNORECASE), "access rejected"),
    (re.compile(r"\bforbidden\b", re.IGNORECASE), "access blocked"),
    (re.compile(r"\bmissing column\b", re.IGNORECASE), "absent field in schema"),
    (re.compile(r"\bcolumn not found\b", re.IGNORECASE), "field absent in relation"),
    (re.compile(r"\bout of memory\b", re.IGNORECASE), "memory allocation limit hit"),
    (re.compile(r"\bOOMKilled\b"), "memory_limit_evicted"),
    (re.compile(r"\bslot\b", re.IGNORECASE), "compute quota unit"),
    (re.compile(r"\bstalled\b", re.IGNORECASE), "halted progress"),
    (re.compile(r"\bKeyError\b"), "missing_key_lookup_exception"),
    (re.compile(r"\bdivision by zero\b", re.IGNORECASE), "zero denominator arithmetic fault"),
    (re.compile(r"\bbreached\b", re.IGNORECASE), "exceeded threshold"),
)


def _shift_iso_timestamp(ts: str, delta: timedelta) -> str:
    raw = ts.strip()
    z_suffix = raw.endswith("Z")
    parsed_str = raw[:-1] + "+00:00" if z_suffix else raw
    try:
        dt = datetime.fromisoformat(parsed_str)
    except ValueError:
        return ts
    shifted = dt + delta
    if z_suffix:
        return shifted.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return shifted.isoformat()


def _collect_components(bundle: Mapping[str, Any], ground_truth: Mapping[str, Any]) -> list[str]:
    names: set[str] = set()

    def _add(val: Any) -> None:
        if isinstance(val, str) and val.strip():
            names.add(val.strip())

    trig = bundle.get("trigger_signal") or {}
    _add(trig.get("component"))

    lineage = bundle.get("lineage") or {}
    for node in lineage.get("nodes") or []:
        _add(node.get("component_id"))
    for edge in lineage.get("edges") or []:
        _add(edge.get("upstream"))
        _add(edge.get("downstream"))

    for key in ("alerts", "logs", "metrics", "execution_history", "change_history", "source_data_profiles"):
        for item in bundle.get(key) or []:
            if isinstance(item, Mapping):
                _add(item.get("component"))
                _add(item.get("dataset"))

    for comp in ground_truth.get("expected_root_components") or []:
        _add(comp)

    return sorted(names, key=lambda s: (-len(s), s))


def _build_rename_map(components: list[str], *, bundle_id: str, seed: int) -> dict[str, str]:
    rename_map: dict[str, str] = {}
    for idx, comp in enumerate(components, start=1):
        digest = hashlib.sha256(f"{seed}:{bundle_id}:{comp}".encode("utf-8")).hexdigest()[:6]
        rename_map[comp] = f"mut_comp_{idx:02d}_{digest}"
    return rename_map


def _paraphrase_text(text: str, rename_map: Mapping[str, str], delta: timedelta) -> str:
    out = text
    # Rename component/table references first (longest first to avoid partial overlaps).
    for old_name, new_name in rename_map.items():
        if old_name in out:
            out = re.sub(rf"(?<![A-Za-z0-9_]){re.escape(old_name)}(?![A-Za-z0-9_])", new_name, out)
    # Shift any inline ISO timestamps.
    out = _ISO_TS_RE.sub(lambda m: _shift_iso_timestamp(m.group(0), delta), out)
    # Paraphrase error prose.
    for pat, repl in _PARAPHRASE_RULES:
        out = pat.sub(repl, out)
    return out


def _mutate_node(
    obj: Any,
    *,
    rename_map: Mapping[str, str],
    delta: timedelta,
    parent_key: str | None = None,
    paraphrase_prose: bool = True,
) -> Any:
    if isinstance(obj, dict):
        result: dict[str, Any] = {}
        for k, v in obj.items():
            # Preserve schema-constrained enum/status/type fields verbatim.
            if k in {
                "schema_version",
                "signal_type",
                "component_type",
                "relationship",
                "change_type",
                "level",
                "status",
                "severity",
                "language_or_format",
                "environment",
                "failure_class",
                "workspace_mounts",
            }:
                result[k] = copy.deepcopy(v)
            elif k in {"component", "component_id", "upstream", "downstream", "dataset"} and isinstance(v, str):
                result[k] = rename_map.get(v, v)
            elif k in {"timestamp", "captured_at", "started_at", "completed_at", "created_at", "merged_at", "occurred_at"} and isinstance(v, str):
                result[k] = _shift_iso_timestamp(v, delta)
            elif k in {"affected_components"} and isinstance(v, list):
                result[k] = [rename_map.get(item, item) if isinstance(item, str) else item for item in v]
            else:
                should_paraphrase = paraphrase_prose and k in {
                    "summary",
                    "message",
                    "title",
                    "body",
                    "description",
                    "error_message",
                    "details",
                }
                result[k] = _mutate_node(
                    v,
                    rename_map=rename_map,
                    delta=delta,
                    parent_key=k,
                    paraphrase_prose=should_paraphrase,
                )
        return result
    if isinstance(obj, list):
        return [
            _mutate_node(
                item,
                rename_map=rename_map,
                delta=delta,
                parent_key=parent_key,
                paraphrase_prose=paraphrase_prose,
            )
            for item in obj
        ]
    if isinstance(obj, str):
        if paraphrase_prose:
            return _paraphrase_text(obj, rename_map, delta)
        if parent_key in {"contract_violations", "files_changed"}:
            out = obj
            for old_name, new_name in rename_map.items():
                if old_name in out:
                    out = re.sub(rf"(?<![A-Za-z0-9_]){re.escape(old_name)}(?![A-Za-z0-9_])", new_name, out)
            return out
        return obj
    return obj


def mutate_bundle_and_ground_truth(
    bundle: Mapping[str, Any],
    ground_truth: Mapping[str, Any],
    *,
    seed: int = 101,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, str]]:
    """Return ``(mutated_bundle, mutated_ground_truth, rename_map)`` deterministically."""
    orig_id = str(bundle["bundle_id"])
    components = _collect_components(bundle, ground_truth)
    rename_map = _build_rename_map(components, bundle_id=orig_id, seed=seed)
    # Deterministic time shift (+11 days, +4h, +17m) scaled slightly by seed.
    delta = timedelta(days=11 + (seed % 7), hours=4, minutes=17)

    mutated_bundle = _mutate_node(
        copy.deepcopy(dict(bundle)),
        rename_map=rename_map,
        delta=delta,
        paraphrase_prose=False,
    )
    mutated_id = f"{orig_id}__mut{seed}"
    mutated_bundle["bundle_id"] = mutated_id
    if "trigger_signal" in mutated_bundle and isinstance(mutated_bundle["trigger_signal"], dict):
        tsig = mutated_bundle["trigger_signal"]
        tsig["signal_id"] = f"{tsig.get('signal_id', 'sig')}__mut{seed}"

    mutated_gt = copy.deepcopy(dict(ground_truth))
    mutated_gt["bundle_id"] = mutated_id
    mutated_gt["split"] = f"mutated_{ground_truth.get('split', 'dev')}"
    mutated_gt["expected_root_components"] = [
        rename_map.get(c, c) for c in (ground_truth.get("expected_root_components") or [])
    ]

    return mutated_bundle, mutated_gt, rename_map
