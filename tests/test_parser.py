"""Parser robustness (spec §8, §42, §50): malformed input must produce a
structured ERROR, never a BENIGN verdict, and must never crash the process."""
import sys

from conftest import REPO  # type: ignore
sys.path.insert(0, str(REPO))

from evaluation.detector import detect  # noqa: E402

MAL = REPO / "evaluation" / "fixtures" / "malformed"


def test_corrupt_evtx_is_error_not_benign():
    r = detect(MAL / "corrupt.evtx")
    assert r["status"] == "ERROR"
    assert r["result"] is None
    assert r["errors"][0]["code"] == "E003"


def test_empty_json_is_error_not_benign():
    r = detect(MAL / "empty.json")
    assert r["status"] == "ERROR"
    assert (r["result"] or {}).get("verdict") != "BENIGN"


def test_unsupported_extension_is_e002():
    r = detect(MAL / "unsupported.txt")
    assert r["status"] == "ERROR" and r["errors"][0]["code"] == "E002"


def test_missing_eventid_parses_to_benign():
    r = detect(MAL / "missing_eventid.jsonl")
    assert r["status"] == "PASS"
    assert r["result"]["verdict"] == "BENIGN"


def test_parser_never_raises_to_caller():
    # None of these should throw; all must return an envelope.
    for name in ("corrupt.evtx", "empty.json", "not_json.json", "unsupported.txt"):
        r = detect(MAL / name)
        assert isinstance(r, dict) and "status" in r
