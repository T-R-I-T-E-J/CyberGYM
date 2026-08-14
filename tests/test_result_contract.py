"""Unit tests for the JSON result contract (spec §40-42, §50)."""
import sys

from conftest import REPO, DCSYNC  # type: ignore
sys.path.insert(0, str(REPO))

from contracts.result import new_result, make_error, validate, is_valid  # noqa: E402
from evaluation.detector import detect                                    # noqa: E402
import jsonschema                                                         # noqa: E402


def test_envelope_shape_is_valid():
    r = new_result("detector", "PASS", input_meta={"type": "evtx"})
    validate(r)  # must not raise
    assert set(["run_id", "component", "status", "result", "errors"]).issubset(r)


def test_invalid_status_rejected():
    r = new_result("detector", "PASS")
    r["status"] = "TOTALLY_MADE_UP"
    assert not is_valid(r)


def test_error_taxonomy_marks_retryable():
    e = make_error("E003", "boom")
    assert e["type"] == "PARSER_FAILURE" and e["retryable"] is False
    e2 = make_error("E006", "timeout")
    assert e2["type"] == "MODEL_TIMEOUT" and e2["retryable"] is True


def test_detector_output_is_schema_valid():
    if not DCSYNC.exists():
        return
    assert is_valid(detect(DCSYNC))
