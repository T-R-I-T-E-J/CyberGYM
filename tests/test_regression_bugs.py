"""Regression tests for the five bugs found during development (spec §23).
Each previously-fixed bug is locked here so it can never silently return.

BUG-001  enrichment contaminated Sigma/detection field values
BUG-002  generated/mapped DCSync mis-tagged as Kerberoasting (T1558.003)
BUG-003  oversized input (15k-token prompt) crashed the pipeline
BUG-004  moving enrichment to a separate block regressed DCSync reasoning cue
BUG-005  grounded LLM tasks must receive the deterministic verdict as ground truth
"""
import sys
from pathlib import Path

import pytest

from conftest import REPO, DCSYNC  # type: ignore

sys.path.insert(0, str(REPO))
from enrich import enrich_events, enrich_event          # noqa: E402
from evtx_to_json import load_events, events_to_text     # noqa: E402

DCSYNC_GUID = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"


def _dcsync_event():
    return {"EventID": "4662", "EventData": {
        "SubjectUserName": "Administrator",
        "Properties": "%%7688 {%s}" % DCSYNC_GUID}}


# ---- BUG-001: detection fields must stay pristine (notes mode) ----
def test_bug001_notes_mode_leaves_fields_pristine():
    ev = enrich_event(_dcsync_event(), mode="notes")
    props = ev["EventData"]["Properties"]
    assert "[" not in props and "RESOLVED" not in props and "=" not in props
    assert DCSYNC_GUID in props            # raw GUID preserved for Sigma matching
    assert "_ResolvedGUIDs" in ev          # names live in a separate block


# ---- BUG-004: inline mode DOES annotate (reasoning cue restored) ----
def test_bug004_inline_mode_annotates_replication_guid():
    ev = enrich_event(_dcsync_event(), mode="inline")
    props = ev["EventData"]["Properties"]
    assert "DS-Replication-Get-Changes-All" in props
    assert DCSYNC_GUID in props            # original value still present


# ---- BUG-002: DCSync maps to T1003.006, not Kerberoasting ----
@pytest.mark.skipif(not DCSYNC.exists(), reason="DCSync sample not present")
def test_bug002_dcsync_technique_is_t1003_006():
    sys.path.insert(0, str(REPO))
    from evaluation.detector import detect
    r = detect(DCSYNC)
    techs = {d["technique"]["id"] for d in r["result"]["detections"] if d["technique"]}
    assert "T1003.006" in techs
    assert "T1558.003" not in techs        # the wrong tag must never reappear


# ---- BUG-003: oversized input is bounded, never crashes ----
def test_bug003_oversized_input_is_truncated_not_crashed():
    big = [{"EventID": "4662", "EventData": {"blob": "X" * 500}} for _ in range(1000)]
    block = events_to_text(big, max_events=15, max_chars=6000)
    assert len(block) <= 6000 + 700        # bounded (header + one row slack)
    assert "showing" in block
    shown = int(block.split("showing")[1].split(")")[0])
    assert shown < len(big)                # it did truncate


# ---- BUG-005: grounded tasks receive the deterministic verdict ----
def test_bug005_grounded_task_injects_deterministic_verdict(monkeypatch):
    sys.path.insert(0, str(REPO / "pipeline"))
    import analyze
    captured = {}

    def fake_run_task(task, system, user_block):
        captured["block"] = user_block
        return ("stub", ["sec"])

    monkeypatch.setattr(analyze, "run_task", fake_run_task)
    det = "DETERMINISTIC VERDICT: MALICIOUS (top severity: high)"
    blocks = {"inline": "events...", "raw": "events..."}

    analyze.run(Path("x.evtx"), "triage", blocks, det)      # grounded task
    assert det in captured["block"]

    analyze.run(Path("x.evtx"), "mitre", blocks, det)       # non-grounded task
    assert not captured["block"].startswith(det)
