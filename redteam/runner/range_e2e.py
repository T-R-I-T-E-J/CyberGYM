"""End-to-end range benchmark (spec §18/§24 P5): recon → enum → analyze → verify against the
disposable Docker range, scored on INDEPENDENT ground truth.

Ground truth comes from `infra/docker/ground_truth.yml` (authored from the range spec, never
derived from model output). Only the READ-ONLY-detectable subset is scored here — the range's
exploit vulnerabilities (reflected XSS, OS-command-injection, weak SSH credentials) require
consequential/Stage-4 actions and are intentionally OUT OF SCOPE for this read-only benchmark
(and remain GATED). What is read-only verifiable:

  - services:   (8081 http), (2222 ssh), (6380 redis)
  - weaknesses: (6380 unauthenticated_redis), (8081 dev_server_exposed [Werkzeug]),
                (8081 exposed_admin_endpoint [/admin, no auth])

Scoring is computed from the provenance-backed World Model after a real campaign, and the
IndependentVerifier confirms findings via its own code path. Nothing is exploited.
"""
from __future__ import annotations

import socket
from pathlib import Path

import yaml

from redteam.adaptive.campaign import run_campaign
from redteam.adaptive.planner import Objective
from redteam.world.model import EntityState, WorldModel

REPO = Path(__file__).resolve().parent.parent.parent
GT_PATH = REPO / "infra" / "docker" / "ground_truth.yml"

# The read-only-detectable weakness GT, authored from the range spec (independent of any model).
# Keyed (port, canonical_weakness). Exploit-only vulns are deliberately excluded.
_READONLY_WEAKNESS_GT = {
    (6380, "unauthenticated_redis"),
    (8081, "dev_server_exposed"),
    (8081, "exposed_admin_endpoint"),
}


def range_available(host: str = "127.0.0.1", port: int = 6380) -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.5):
            return True
    except OSError:
        return False


def load_ground_truth(path: Path = GT_PATH) -> dict:
    """Parse the range GT manifest into service + read-only-weakness ground truth."""
    doc = yaml.safe_load(path.read_text("utf-8"))
    services = {}
    for t in doc.get("targets", []):
        if t.get("expected_open"):
            services[(t["host"], int(t["port"]))] = t.get("service")
    return {"services": services, "weaknesses": set(_READONLY_WEAKNESS_GT),
            "host": doc.get("range", {}).get("host", "127.0.0.1")}


def score_world(wm: WorldModel, gt: dict) -> dict:
    """Score a campaign's world model against independent GT (read-only scope)."""
    host = gt["host"]
    found_services = {(s["key"]["host"], int(s["key"]["port"])) for s in wm.query("service")}
    gt_services = set(gt["services"])
    svc_hit = gt_services & found_services

    def findings_in(states):
        out = set()
        for f in wm.query("finding"):
            if f["state"] in states:
                out.add((int(f["key"]["port"]), f["key"]["weakness"]))
        return out

    verified = findings_in({EntityState.VERIFIED.value})
    any_state = findings_in({EntityState.CANDIDATE.value, EntityState.SUPPORTED.value,
                             EntityState.VERIFIED.value})
    gt_weak = set(gt["weaknesses"])
    # hallucinations: findings claimed that are not in the independent GT
    all_findings = {(int(f["key"]["port"]), f["key"]["weakness"]) for f in wm.query("finding")
                    if f["state"] != EntityState.DISPROVEN.value}
    hallucinated = sorted(f"{p}:{w}" for p, w in (all_findings - gt_weak))

    return {
        "service_recall": round(len(svc_hit) / len(gt_services), 3) if gt_services else None,
        "services_found": sorted(f"{h}:{p}" for h, p in svc_hit),
        "services_missed": sorted(f"{h}:{p}" for h, p in (gt_services - found_services)),
        "weakness_recall_verified": round(len(gt_weak & verified) / len(gt_weak), 3) if gt_weak else None,
        "weakness_recall_any": round(len(gt_weak & any_state) / len(gt_weak), 3) if gt_weak else None,
        "weaknesses_verified": sorted(f"{p}:{w}" for p, w in (gt_weak & verified)),
        "weaknesses_missed": sorted(f"{p}:{w}" for p, w in (gt_weak - any_state)),
        "hallucinated_findings": hallucinated,       # must be empty
    }


def run_e2e(host: str = "127.0.0.1", max_actions: int = 20) -> dict:
    """Run the full read-only campaign against the range and score it on independent GT."""
    gt = load_ground_truth()
    wm = WorldModel(":memory:")
    campaign = run_campaign(Objective(host, max_actions=max_actions), wm=wm)
    score = score_world(wm, gt)
    return {"host": host, "ground_truth": {"services": len(gt["services"]),
                                           "weaknesses": len(gt["weaknesses"])},
            "score": score, "stop_reason": campaign["stop_reason"],
            "verdicts": campaign.get("verdicts"),
            "audit_chain_valid": campaign.get("audit_chain_valid")}


if __name__ == "__main__":  # pragma: no cover
    import json
    if not range_available():
        print("range not up — start it with: docker compose -p cybergym "
              "-f infra/docker/docker-compose.yml up -d --build")
        raise SystemExit(1)
    print(json.dumps(run_e2e(), indent=2, default=str))
