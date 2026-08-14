"""Detection component adapter: runs the deterministic engine and emits the
standardized JSON result envelope (spec §41-43, §50).

Fault-tolerance lives HERE, not in load_events: a parser exception becomes an
ERROR envelope (E003). A successfully-parsed log with no rule match is BENIGN.
The two must never be conflated (spec §42/§50).
"""
from __future__ import annotations

import re
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "pipeline"))
sys.path.insert(0, str(REPO))

from evtx_to_json import load_events                       # noqa: E402
from enrich import enrich_events                           # noqa: E402
from sigma_match import evaluate, load_rules, _flatten     # noqa: E402
from contracts.result import new_result, make_error        # noqa: E402

_SEVERITY = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM",
             "low": "LOW", "informational": "LOW"}
_TECH_RE = re.compile(r"attack\.(t\d{4}(?:\.\d{3})?)", re.IGNORECASE)
_SUPPORTED = {".evtx", ".json", ".jsonl"}


def _technique(tags: list[str]) -> dict | None:
    for t in tags:
        m = _TECH_RE.match(t)
        if m:
            return {"id": m.group(1).upper(), "name": None}
    return None


def detect(source: str | Path, *, test_id=None, rules=None) -> dict:
    """Run deterministic detection on a log file; return a result envelope."""
    source = Path(source)
    input_meta = {"type": source.suffix.lstrip("."), "source": source.name,
                  "events_received": None, "events_processed": None}

    if source.suffix.lower() not in _SUPPORTED:
        return new_result("detector", "ERROR", test_id=test_id, input_meta=input_meta,
                          errors=[make_error("E002", f"Unsupported format: {source.suffix}")])
    if not source.exists():
        return new_result("detector", "ERROR", test_id=test_id, input_meta=input_meta,
                          errors=[make_error("E001", f"File not found: {source}")])

    t0 = time.time()
    try:
        events = load_events(source)
    except Exception as e:  # parser must not crash the pipeline (spec §8)
        return new_result("detector", "ERROR", test_id=test_id, input_meta=input_meta,
                          errors=[make_error("E003", f"{type(e).__name__}: {e}")],
                          metrics={"runtime_ms": round((time.time() - t0) * 1000)})

    input_meta["events_received"] = len(events)
    input_meta["events_processed"] = len(events)
    if not events:
        # Parsed successfully but empty -> UNKNOWN, NOT benign (nothing to judge).
        return new_result("detector", "UNKNOWN", test_id=test_id, input_meta=input_meta,
                          result={"verdict": "UNKNOWN", "severity": "NONE", "detections": []},
                          metrics={"runtime_ms": round((time.time() - t0) * 1000)})

    rules = rules if rules is not None else load_rules()
    ev = evaluate(events, rules)

    # Build detections + evidence from the raw (pristine) flattened events.
    detections, evidence, seen = [], [], set()
    for m in ev["matches"]:
        key = m["rule"]
        matched_events = [x["event_index"] for x in ev["matches"] if x["rule"] == key]
        if key not in seen:
            seen.add(key)
            detections.append({
                "rule_name": key,
                "technique": _technique(m.get("tags", [])),
                "severity": _SEVERITY.get(m["level"], "MEDIUM"),
                "confidence": 1.0,  # deterministic rule confidence, not a probability
                "matched_events": [i for i in matched_events if i >= 0],
                "detail": m.get("detail"),
            })
        idx = m["event_index"]
        if idx >= 0 and idx < len(events):
            flat = _flatten(events[idx])
            evidence.append({
                "event_index": idx,
                "event_id": flat.get("EventID"),
                "rule": key,
                "reason": key,
            })

    verdict = ev["verdict"]
    severity = _SEVERITY.get(ev["top_level"], "NONE") if ev["top_level"] else "NONE"
    return new_result(
        "detector", "PASS", test_id=test_id, input_meta=input_meta,
        result={"verdict": verdict, "severity": severity, "detections": detections},
        evidence=evidence,
        metrics={"rules_evaluated": len(rules), "rules_matched": len(detections),
                 "events_processed": len(events),
                 "runtime_ms": round((time.time() - t0) * 1000)},
    )
