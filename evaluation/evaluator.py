"""Evaluator: run test cases through the detector, compare actual vs expected,
classify outcomes, and compute detection metrics (spec §30, §48-49, §53-54).

Key discipline (per user instruction):
- A malicious sample is a FALSE_NEGATIVE only when a test case's ground truth
  says the current rules were expected to detect it. Malicious samples with no
  test case are UNCOVERED, not false negatives.
- A parser failure is ERROR, never BENIGN.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import jsonschema
import yaml

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from evaluation.detector import detect                    # noqa: E402
from contracts.result import is_valid                     # noqa: E402

CASE_SCHEMA = json.loads((Path(__file__).parent / "case_schema.json").read_text("utf-8"))
CASES_DIR = Path(__file__).parent / "cases"
FIXTURES_DIR = Path(__file__).parent / "fixtures"

_POSITIVE = {"MALICIOUS", "SUSPICIOUS"}


def load_cases(subdir: str | None = None) -> list[dict]:
    root = CASES_DIR / subdir if subdir else CASES_DIR
    cases = []
    for path in sorted(root.rglob("*.yml")):
        case = yaml.safe_load(path.read_text("utf-8"))
        jsonschema.validate(case, CASE_SCHEMA)  # reject malformed cases loudly
        case["_path"] = str(path.relative_to(REPO))
        cases.append(case)
    return cases


def _resolve_fixture(fixture: str) -> Path:
    p = Path(fixture)
    if p.is_absolute() or p.exists():
        return p
    for base in (FIXTURES_DIR, REPO / "datasets" / "EVTX-ATTACK-SAMPLES", REPO):
        cand = base / fixture
        if cand.exists():
            return cand
    return FIXTURES_DIR / fixture  # will surface as not-found


def evaluate_case(case: dict) -> dict:
    """Run one test case; return a rule-test result (spec §48-49)."""
    exp = case["expected"]
    fixture = _resolve_fixture(case["input"]["fixture"])
    actual = detect(fixture, test_id=case["id"])

    a_status = actual["status"]
    a_result = actual.get("result") or {}
    a_verdict = a_result.get("verdict")
    a_techs = {d.get("technique", {}).get("id") for d in a_result.get("detections", [])
               if d.get("technique")}
    a_rules = " | ".join(d.get("rule_name", "") for d in a_result.get("detections", []))
    a_err = actual["errors"][0]["code"] if actual["errors"] else None

    assertions = {"status_match": a_status == exp["status"]}
    if "verdict" in exp:
        assertions["verdict_match"] = a_verdict == exp["verdict"]
    if exp.get("technique"):
        assertions["technique_match"] = exp["technique"] in a_techs
    if exp.get("rule_match"):
        assertions["rule_match"] = exp["rule_match"].lower() in a_rules.lower()
    if exp.get("error_code"):
        assertions["error_code_match"] = a_err == exp["error_code"]

    status = "PASS" if all(assertions.values()) else "FAIL"

    # Classify the failure type honestly.
    failure = None
    if status == "FAIL":
        gt = (case.get("ground_truth") or {}).get("verdict") or exp.get("verdict")
        if gt in _POSITIVE and a_verdict == "BENIGN":
            failure = {"type": "FALSE_NEGATIVE", "expected": gt, "actual": a_verdict}
        elif gt == "BENIGN" and a_verdict in _POSITIVE:
            failure = {"type": "FALSE_POSITIVE", "expected": gt, "actual": a_verdict}
        else:
            failure = {"type": "MISMATCH", "expected": exp, "actual_verdict": a_verdict,
                       "actual_status": a_status}

    return {
        "test_id": case["id"], "category": case["category"], "name": case.get("name"),
        "expected": exp, "actual": {"status": a_status, "verdict": a_verdict,
                                    "techniques": sorted(t for t in a_techs if t),
                                    "error_code": a_err},
        "assertions": assertions, "status": status, "failure": failure,
        "envelope_schema_valid": is_valid(actual),
        "runtime_ms": actual["metrics"].get("runtime_ms"),
    }


def _detection_metrics(results: list[dict], cases: list[dict]) -> dict:
    """Precision/recall/F1 over cases whose ground truth is a security verdict."""
    by_id = {c["id"]: c for c in cases}
    tp = fp = tn = fn = 0
    for r in results:
        gt = (by_id[r["test_id"]].get("ground_truth") or {}).get("verdict")
        if gt not in {"MALICIOUS", "SUSPICIOUS", "BENIGN"}:
            continue  # only cases with a defined security ground truth count
        actual_pos = r["actual"]["verdict"] in _POSITIVE
        gt_pos = gt in _POSITIVE
        if gt_pos and actual_pos:
            tp += 1
        elif gt_pos and not actual_pos:
            fn += 1
        elif not gt_pos and actual_pos:
            fp += 1
        else:
            tn += 1
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    f1 = (2 * precision * recall / (precision + recall)
          if precision and recall else None)
    return {"true_positive": tp, "true_negative": tn, "false_positive": fp,
            "false_negative": fn, "precision": precision, "recall": recall, "f1": f1}


def run_all(subdir: str | None = None) -> dict:
    cases = load_cases(subdir)
    t0 = time.time()
    results = [evaluate_case(c) for c in cases]
    summary = {
        "total_tests": len(results),
        "passed": sum(r["status"] == "PASS" for r in results),
        "failed": sum(r["status"] == "FAIL" for r in results),
        "errors": sum(r["actual"]["status"] == "ERROR" and r["status"] == "FAIL"
                      for r in results),
        "schema_valid": sum(r["envelope_schema_valid"] for r in results),
    }
    overall = "PASS" if summary["failed"] == 0 else "FAIL"
    return {
        "evaluation_id": f"eval-{time.strftime('%Y%m%d-%H%M%S')}",
        "status": overall,
        "summary": summary,
        "detection": _detection_metrics(results, cases),
        "elapsed_seconds": round(time.time() - t0, 2),
        "failures": [r for r in results if r["status"] == "FAIL"],
        "results": results,
    }
