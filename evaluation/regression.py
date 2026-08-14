"""Regression runner (spec §31): runs the mandatory golden/regression suite.
Future development is not 'done' unless this passes.

Usage:  python -m evaluation.regression
"""
from __future__ import annotations

from evaluation.evaluator import run_all


def main() -> int:
    # The golden regression suite = regression + detection + false_positive cases.
    total = {"passed": 0, "failed": 0, "total": 0}
    all_failures = []
    for subdir in ("regression", "detection", "false_positive", "parser"):
        res = run_all(subdir)
        s = res["summary"]
        total["passed"] += s["passed"]
        total["failed"] += s["failed"]
        total["total"] += s["total_tests"]
        all_failures += res["failures"]
        print(f"[{subdir:15}] pass {s['passed']}/{s['total_tests']}  fail {s['failed']}")

    print(f"\nREGRESSION {'PASS' if total['failed'] == 0 else 'FAIL'}: "
          f"{total['passed']}/{total['total']} passed")
    for f in all_failures:
        ft = (f["failure"] or {}).get("type", "FAIL")
        print(f"  FAIL {f['test_id']} [{ft}]")
    return 0 if total["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
