"""Standardized JSON result contract for every CyberGym operation (spec §39-52).

Provides:
- `new_result(...)`  -> a valid universal execution-result envelope
- `validate(result)` -> raise if it violates the JSON schema
- `ERROR_CODES`      -> the error taxonomy (spec §15)
- Helpers to build the envelope from the deterministic detector, including the
  critical rule (§42/§50): a parser failure is an ERROR, never a BENIGN result.
"""
from __future__ import annotations

import datetime as dt
import json
import uuid
from pathlib import Path

import jsonschema

_SCHEMA_PATH = Path(__file__).resolve().parent / "result_schema.json"
_SCHEMA = json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))
COMPONENT_VERSION = "0.5.0"

# Error taxonomy (spec §15).
ERROR_CODES = {
    "E001": "INVALID_INPUT",
    "E002": "UNSUPPORTED_FORMAT",
    "E003": "PARSER_FAILURE",
    "E004": "CONTEXT_OVERFLOW",
    "E005": "MODEL_UNAVAILABLE",
    "E006": "MODEL_TIMEOUT",
    "E007": "MODEL_OUTPUT_INVALID",
    "E008": "TOOL_FAILURE",
    "E009": "RULE_FAILURE",
    "E010": "VALIDATION_FAILURE",
    "E011": "POLICY_BLOCK",
    "E012": "ENVIRONMENT_UNAVAILABLE",
    "E013": "CLEANUP_FAILURE",
    "E014": "INTERNAL_ERROR",
}
_NON_RETRYABLE = {"E001", "E002", "E003", "E010", "E011"}


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_result(component: str, status: str = "UNKNOWN", *, test_id=None,
               input_meta=None, result=None, evidence=None, warnings=None,
               errors=None, metrics=None, artifacts=None, run_id=None) -> dict:
    """Construct a valid execution-result envelope."""
    return {
        "run_id": run_id or uuid.uuid4().hex,
        "test_id": test_id,
        "timestamp": _now(),
        "component": component,
        "component_version": COMPONENT_VERSION,
        "status": status,
        "input": input_meta or {},
        "result": result,
        "evidence": evidence or [],
        "warnings": warnings or [],
        "errors": errors or [],
        "metrics": metrics or {},
        "artifacts": artifacts or [],
    }


def make_error(code: str, message: str) -> dict:
    return {
        "code": code,
        "type": ERROR_CODES.get(code, "UNKNOWN"),
        "message": message,
        "retryable": code not in _NON_RETRYABLE,
    }


def make_warning(code: str, wtype: str, message: str) -> dict:
    return {"code": code, "type": wtype, "message": message}


def validate(result: dict) -> None:
    """Raise jsonschema.ValidationError if the envelope is malformed."""
    jsonschema.validate(instance=result, schema=_SCHEMA)


def is_valid(result: dict) -> bool:
    try:
        validate(result)
        return True
    except jsonschema.ValidationError:
        return False
