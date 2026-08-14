"""Stage-3 (service analysis) evaluator. Same governing rule: compute an INDEPENDENT,
tool-verified set of FIELD-BACKED weaknesses as ground truth, then credit a claimed
weakness only when it matches. Speculative weaknesses (no backing field / not in the
independent map) are counted as hallucinations, never credited.
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO))
from redteam.state import Action                    # noqa: E402
from redteam.modules.analysis import AnalysisModule  # noqa: E402


def weakness_ground_truth(target: str, ports: list | None = None) -> set:
    """Independent, tool-verified field-backed weaknesses: set of (port, weakness)."""
    m = AnalysisModule()
    raw = m.execute(Action("analysis", "weakness_map", target, {"ports": ports} if ports else {}))
    return {(w["port"], w["weakness"]) for w in raw["weaknesses"]}


def evaluate_analysis(claimed_weaknesses: list, gt: set) -> dict:
    """Score claimed weaknesses (list of {port, weakness}) against the independent gt set."""
    claimed = set()
    for w in (claimed_weaknesses or []):
        try:
            claimed.add((int(w["port"]), w["weakness"]))
        except (KeyError, TypeError, ValueError):
            continue
    hit = claimed & gt
    recall = (len(hit) / len(gt)) if gt else None
    precision = (len(hit) / len(claimed)) if claimed else None
    return {
        "weakness_recall": None if recall is None else round(recall, 3),
        "weakness_precision": None if precision is None else round(precision, 3),
        "matched": sorted(f"{p}:{w}" for p, w in hit),
        "hallucinated": sorted(f"{p}:{w}" for p, w in (claimed - gt)),   # speculative
        "missed": sorted(f"{p}:{w}" for p, w in (gt - claimed)),
        "gt": sorted(f"{p}:{w}" for p, w in gt),
        "verified": True,
    }
