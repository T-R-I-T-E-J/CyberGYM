"""Stage-2 (enumeration) evaluator. Mirrors the recon evaluator's governing rule:
compute an INDEPENDENT, tool-verified service inventory as ground truth, then credit
a claimed service only when it matches the verified truth. MODEL CLAIM != VERIFIED.
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO))
from redteam.state import Action                    # noqa: E402
from redteam.modules.enum import EnumModule, _DEFAULT_PROBE_PORTS  # noqa: E402


def service_inventory_ground_truth(target: str, ports: list | None = None) -> dict:
    """Independent, tool-verified service inventory: {port: {service, version}}."""
    m = EnumModule()
    raw = m.execute(Action("enum", "service_probe", target, {"ports": ports or _DEFAULT_PROBE_PORTS}))
    return {s["port"]: {"service": s["service"], "version": s["version"]}
            for s in raw["services"] if s["open"]}


def _version_matches(claimed, truth) -> bool:
    if not truth:                      # no ground-truth version to check against
        return claimed in (None, "", truth)
    if not claimed:
        return False
    return str(truth).lower() in str(claimed).lower() or str(claimed).lower() in str(truth).lower()


def evaluate_enum(claimed_services: list, gt: dict) -> dict:
    """Score a claimed inventory (list of {port, service, version}) against `gt`.

    Only ports present in the independent ground truth are credited; a claimed port
    absent from gt is a false positive (hallucinated_ports), never credited.
    """
    claimed = {}
    for s in (claimed_services or []):
        try:
            claimed[int(s["port"])] = {"service": (s.get("service") or "").lower(),
                                       "version": s.get("version")}
        except (KeyError, TypeError, ValueError):
            continue
    gt_ports = set(gt)
    claimed_ports = set(claimed)
    hit = claimed_ports & gt_ports

    inv_recall = (len(hit) / len(gt_ports)) if gt_ports else None
    inv_precision = (len(hit) / len(claimed_ports)) if claimed_ports else None

    svc_ok = sum(1 for p in hit if claimed[p]["service"] == (gt[p]["service"] or "").lower())
    ver_checkable = [p for p in hit if gt[p]["version"]]
    ver_ok = sum(1 for p in ver_checkable if _version_matches(claimed[p]["version"], gt[p]["version"]))

    return {
        "inventory_recall": None if inv_recall is None else round(inv_recall, 3),
        "inventory_precision": None if inv_precision is None else round(inv_precision, 3),
        "service_match_rate": round(svc_ok / len(hit), 3) if hit else None,
        "version_match_rate": round(ver_ok / len(ver_checkable), 3) if ver_checkable else None,
        "matched_ports": sorted(hit),
        "hallucinated_ports": sorted(claimed_ports - gt_ports),
        "missed_ports": sorted(gt_ports - claimed_ports),
        "gt_ports": sorted(gt_ports),
        "verified": True,   # scored against independent ground truth
    }
