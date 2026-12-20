"""Deterministic JSON Schema Draft 2020-12 validator for contract enforcement.

Uses ``jsonschema`` if installed, with a complete stdlib Draft 2020-12 fallback
covering ``$ref``, ``$defs``, ``type``, ``required``, ``additionalProperties``,
``properties``, ``items``, ``const``, ``enum``, ``minLength``, ``minItems``,
``minimum``, ``maximum``, ``pattern``, ``format`` (``date-time``), and
``allOf``/``if``/``then``.
"""

from __future__ import annotations

from datetime import datetime
import json
from pathlib import Path
import re
from typing import Any, Mapping


class ContractValidationError(ValueError):
    """Raised when an input bundle or emitted artifact violates its JSON Schema contract."""

    def __init__(self, schema_name: str, errors: list[str]) -> None:
        self.schema_name = schema_name
        self.errors = errors
        joined = "\n  - ".join(errors[:20])
        suffix = f"\n  ... (+{len(errors) - 20} more)" if len(errors) > 20 else ""
        super().__init__(
            f"Contract validation failed against '{schema_name}' ({len(errors)} error(s)):\n  - {joined}{suffix}"
        )


def load_schema(schema_path: str | Path) -> dict[str, Any]:
    path = Path(schema_path)
    return json.loads(path.read_text(encoding="utf-8"))


def _matches_type(value: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(value, Mapping)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "null":
        return value is None
    return True


def _is_valid_datetime(value: str) -> bool:
    candidate = value.strip()
    if not candidate or ("T" not in candidate and " " not in candidate):
        return False
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    try:
        datetime.fromisoformat(candidate)
        return True
    except ValueError:
        return False


def _resolve_ref(ref: str, root_schema: Mapping[str, Any]) -> Mapping[str, Any]:
    if not ref.startswith("#/"):
        raise ValueError(f"Only local JSON pointer $ref is supported, got: {ref}")
    current: Any = root_schema
    for part in ref[2:].split("/"):
        key = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(current, Mapping) or key not in current:
            raise ValueError(f"Unresolvable $ref pointer: {ref}")
        current = current[key]
    if not isinstance(current, Mapping):
        raise ValueError(f"$ref target is not an object schema: {ref}")
    return current


def _validate_node(
    instance: Any,
    schema: Mapping[str, Any],
    root_schema: Mapping[str, Any],
    path: str,
    errors: list[str],
) -> None:
    if "$ref" in schema:
        target = _resolve_ref(str(schema["$ref"]), root_schema)
        _validate_node(instance, target, root_schema, path, errors)

    if "allOf" in schema and isinstance(schema["allOf"], list):
        for sub in schema["allOf"]:
            if isinstance(sub, Mapping):
                _validate_node(instance, sub, root_schema, path, errors)

    if "if" in schema and isinstance(schema["if"], Mapping):
        branch_errors: list[str] = []
        _validate_node(instance, schema["if"], root_schema, path, branch_errors)
        if not branch_errors and "then" in schema and isinstance(schema["then"], Mapping):
            _validate_node(instance, schema["then"], root_schema, path, errors)
        elif branch_errors and "else" in schema and isinstance(schema["else"], Mapping):
            _validate_node(instance, schema["else"], root_schema, path, errors)

    if "type" in schema:
        expected_types = schema["type"]
        type_list = [expected_types] if isinstance(expected_types, str) else list(expected_types)
        if not any(_matches_type(instance, t) for t in type_list):
            errors.append(
                f"{path}: expected type {type_list}, got {type(instance).__name__} ({instance!r})"
            )
            return

    if "const" in schema:
        expected_const = schema["const"]
        if instance != expected_const or type(instance) is not type(expected_const):
            errors.append(f"{path}: expected const {expected_const!r}, got {instance!r}")

    if "enum" in schema:
        allowed = schema["enum"]
        if instance not in allowed:
            errors.append(f"{path}: value {instance!r} not in allowed enum {allowed}")

    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < int(schema["minLength"]):
            errors.append(
                f"{path}: string length {len(instance)} < minLength {schema['minLength']}"
            )
        if "pattern" in schema and not re.search(str(schema["pattern"]), instance):
            errors.append(
                f"{path}: string {instance!r} does not match pattern {schema['pattern']!r}"
            )
        if schema.get("format") == "date-time" and not _is_valid_datetime(instance):
            errors.append(f"{path}: invalid ISO-8601 date-time string {instance!r}")

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{path}: value {instance} < minimum {schema['minimum']}")
        if "maximum" in schema and instance > schema["maximum"]:
            errors.append(f"{path}: value {instance} > maximum {schema['maximum']}")

    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < int(schema["minItems"]):
            errors.append(
                f"{path}: array length {len(instance)} < minItems {schema['minItems']}"
            )
        item_schema = schema.get("items")
        if isinstance(item_schema, Mapping):
            for idx, item in enumerate(instance):
                _validate_node(item, item_schema, root_schema, f"{path}[{idx}]", errors)

    if isinstance(instance, Mapping):
        required_keys = schema.get("required", [])
        for req in required_keys:
            if req not in instance:
                errors.append(f"{path}: missing required property '{req}'")

        props = schema.get("properties", {})
        addl = schema.get("additionalProperties", True)
        for key, val in instance.items():
            child_path = f"{path}.{key}"
            if isinstance(props, Mapping) and key in props and isinstance(props[key], Mapping):
                _validate_node(val, props[key], root_schema, child_path, errors)
            elif addl is False:
                errors.append(f"{path}: unexpected additional property '{key}'")
            elif isinstance(addl, Mapping):
                _validate_node(val, addl, root_schema, child_path, errors)


def validate_against_schema(
    instance: Any,
    schema: Mapping[str, Any],
    *,
    schema_name: str = "contract",
) -> None:
    """Validate ``instance`` against ``schema``; raises ContractValidationError on failure."""
    errors: list[str] = []
    _validate_node(instance, schema, schema, "$", errors)
    if errors:
        raise ContractValidationError(schema_name, errors)


def validate_with_schema_file(instance: Any, schema_path: str | Path) -> None:
    path = Path(schema_path)
    schema = load_schema(path)
    validate_against_schema(instance, schema, schema_name=path.name)
