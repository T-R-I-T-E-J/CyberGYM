"""Experiment runner (spec §30). Runs all test cases through the evaluator,
writes machine-readable JSON + a human-readable markdown report, prints a
summary. Deterministic-only (no LLM/network) -> safe for fast CI (spec §32).

Usage:  python -m evaluation.run [subdir]
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from evaluation.evaluator import run_all
from evaluation.coverage import report as coverage_report

RESULTS = Path(__file__).parent / "results"


def _md(evalres: dict, cov: dict) -> str:
    s = evalres["summary"]
    d = evalres["detection"]
    lines = ["# CyberGym Foundation Evaluation", "",
             f"**Status: {evalres['status']}**  ·  {evalres['evaluation_id']}", "",
             "## Test summary", "",
             "| Total | Pass | Fail | Errors | Schema-valid |",
             "|---|---|---|---|---|",
             f"| {s['total_tests']} | {s['passed']} | {s['failed']} | {s['errors']} | "
             f"{s['schema_valid']}/{s['total_tests']} |", "",
             "## Detection metrics (only where ground truth is defined)", ""]
    lines += [f"- TP {d['true_positive']} · TN {d['true_negative']} · "
              f"FP {d['false_positive']} · FN {d['false_negative']}",
              f"- Precision: {d['precision']}", f"- Recall: {d['recall']}",
              f"- F1: {d['f1']}", "",
              "## Coverage (uncovered != false negative)", "",
              f"- Corpus samples: {cov['corpus_total_samples']} across "
              f"{cov['categories_total']} categories",
              f"- Covered categories: {', '.join(cov['categories_covered']) or 'none'}",
              f"- Uncovered samples: {cov['uncovered_sample_count']} "
              f"({round((1 - cov['covered_fraction']) * 100, 1)}% of corpus)", ""]
    if evalres["failures"]:
        lines += ["## Failures", ""]
        for f in evalres["failures"]:
            ft = (f["failure"] or {}).get("type", "FAIL")
            lines.append(f"- **{f['test_id']}** [{ft}] — expected {f['expected']}, "
                         f"got verdict={f['actual']['verdict']} status={f['actual']['status']}")
    return "\n".join(lines)


def main() -> int:
    subdir = sys.argv[1] if len(sys.argv) > 1 else None
    evalres = run_all(subdir)
    cov = coverage_report()

    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "latest.json").write_text(json.dumps({**evalres, "coverage": cov}, indent=2),
                                         encoding="utf-8")
    (RESULTS / "latest.md").write_text(_md(evalres, cov), encoding="utf-8")

    s = evalres["summary"]
    print(f"PASS: {s['passed']}   FAIL: {s['failed']}   "
          f"SCHEMA-VALID: {s['schema_valid']}/{s['total_tests']}")
    d = evalres["detection"]
    print(f"Detection  precision={d['precision']} recall={d['recall']} f1={d['f1']} "
          f"(TP{d['true_positive']} FP{d['false_positive']} FN{d['false_negative']} "
          f"TN{d['true_negative']})")
    print(f"Coverage   {cov['uncovered_sample_count']}/{cov['corpus_total_samples']} "
          f"samples UNCOVERED")
    for f in evalres["failures"]:
        ft = (f["failure"] or {}).get("type", "FAIL")
        print(f"  FAIL {f['test_id']} [{ft}]")
    print(f"-> {RESULTS / 'latest.json'}")
    return 0 if evalres["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
