"""Structured-output parsing and strict validation (mission Parts 2, 9).

A model's JSON output is untrusted input. This module extracts a JSON value from
prose or a fenced block, then validates it against a small declarative schema.
A payload that fails validation is rejected with a precise error rather than
being fed into the rest of the system -- this is the boundary that stops a model
from steering the engine with a malformed or surprising object.

The schema dialect is intentionally tiny (``type``, ``required``, ``properties``,
``items``, ``enum``) because that is all the research records need, and a tiny
validator is auditable. It is not a general JSON Schema implementation.
"""

from __future__ import annotations

import json
import re
from typing import Any, Optional

_FENCE = re.compile(r"```(?:json)?\s*(.*?)```", re.S)


class SchemaError(ValueError):
    """Raised when a payload does not satisfy its schema."""

    def __init__(self, errors: list[str]) -> None:
        self.errors = errors
        super().__init__("; ".join(errors))


def extract_json(text: str) -> Optional[str]:
    """Return the most likely JSON substring of ``text`` (or None).

    Tries, in order: a fenced code block, the whole string, then the first
    balanced ``{...}`` / ``[...]`` region. This tolerates the common case of a
    model wrapping JSON in prose.
    """
    if not text:
        return None
    fence = _FENCE.search(text)
    if fence:
        candidate = fence.group(1).strip()
        if _is_json(candidate):
            return candidate
    stripped = text.strip()
    if _is_json(stripped):
        return stripped
    for opener, closer in (("{", "}"), ("[", "]")):
        start = text.find(opener)
        while start != -1:
            depth = 0
            for i in range(start, len(text)):
                if text[i] == opener:
                    depth += 1
                elif text[i] == closer:
                    depth -= 1
                    if depth == 0:
                        chunk = text[start:i + 1]
                        if _is_json(chunk):
                            return chunk
                        break
            start = text.find(opener, start + 1)
    return None


def _is_json(text: str) -> bool:
    try:
        json.loads(text)
        return True
    except (json.JSONDecodeError, TypeError):
        return False


def try_parse_json(text: str) -> Optional[dict]:
    """Parse the first JSON object from ``text``; return None if there is none."""
    chunk = extract_json(text)
    if chunk is None:
        return None
    try:
        value = json.loads(chunk)
    except json.JSONDecodeError:
        return None
    return value if isinstance(value, dict) else {"value": value}


# --------------------------------------------------------------------------- #
# Schema validation
# --------------------------------------------------------------------------- #

_TYPES = {
    "object": dict,
    "array": list,
    "string": str,
    "number": (int, float),
    "integer": int,
    "boolean": bool,
    "null": type(None),
}


def _type_ok(value: Any, type_name: str) -> bool:
    expected = _TYPES.get(type_name)
    if expected is None:
        return True
    if type_name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if type_name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if type_name == "boolean":
        return isinstance(value, bool)
    return isinstance(value, expected)


def validate(value: Any, schema: dict, path: str = "$") -> list[str]:
    """Return a list of validation errors (empty == valid)."""
    errors: list[str] = []
    if not isinstance(schema, dict):
        return errors

    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: {value!r} not in enum {schema['enum']}")

    expected_type = schema.get("type")
    if expected_type and not _type_ok(value, expected_type):
        errors.append(f"{path}: expected {expected_type}, got {type(value).__name__}")
        return errors  # type mismatch makes deeper checks meaningless

    if expected_type == "object" or "properties" in schema:
        if not isinstance(value, dict):
            errors.append(f"{path}: expected object, got {type(value).__name__}")
            return errors
        for key in schema.get("required", []):
            if key not in value:
                errors.append(f"{path}: missing required key {key!r}")
        for key, subschema in schema.get("properties", {}).items():
            if key in value:
                errors.extend(validate(value[key], subschema, f"{path}.{key}"))
        if schema.get("additionalProperties") is False:
            allowed = set(schema.get("properties", {}))
            for key in value:
                if key not in allowed:
                    errors.append(f"{path}: unexpected key {key!r}")

    if expected_type == "array" and "items" in schema and isinstance(value, list):
        for i, item in enumerate(value):
            errors.extend(validate(item, schema["items"], f"{path}[{i}]"))

    if "minLength" in schema and isinstance(value, str) and len(value) < schema["minLength"]:
        errors.append(f"{path}: shorter than minLength {schema['minLength']}")

    return errors


def parse_and_validate(text: str, schema: dict) -> dict:
    """Extract JSON from ``text``, validate it, and return it; else raise.

    Raises :class:`SchemaError` when no JSON is found or validation fails.
    """
    data = try_parse_json(text)
    if data is None:
        raise SchemaError([f"no JSON object found in model output ({len(text)} chars)"])
    errors = validate(data, schema)
    if errors:
        raise SchemaError(errors)
    return data
