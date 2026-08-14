"""Regression test for the ablation resume driver (iteration-8-ablation-v2 recovery).

Locks the core guarantee: `_completed()` reads already-recorded (model, condition, run)
tuples from the JSONL so a resumed run skips them and never duplicates or truncates.
Fast, deterministic, no model calls.
"""
import json
import sys

from conftest import REPO  # type: ignore

sys.path.insert(0, str(REPO))

import redteam.runner.ablation_resume as R


def test_completed_reads_and_skips(tmp_path, monkeypatch):
    jsonl = tmp_path / "ablation_runs.jsonl"
    recs = [
        {"model": "sec", "condition": "A_current", "run": 1},
        {"model": "sec", "condition": "A_current", "run": 2},
        {"model": "coder", "condition": "B_sweep", "run": 5},
    ]
    jsonl.write_text("\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")
    monkeypatch.setattr(R, "JSONL", jsonl)
    done = R._completed()
    assert done == {("sec", "A_current", 1), ("sec", "A_current", 2), ("coder", "B_sweep", 5)}
    # a plan over these would skip exactly the completed tuples
    plan = [(m, c, i) for m in ("sec",) for c in ("A_current",) for i in (1, 2, 3)
            if (m, c, i) not in done]
    assert plan == [("sec", "A_current", 3)]


def test_completed_empty_when_no_file(tmp_path, monkeypatch):
    monkeypatch.setattr(R, "JSONL", tmp_path / "does_not_exist.jsonl")
    assert R._completed() == set()
