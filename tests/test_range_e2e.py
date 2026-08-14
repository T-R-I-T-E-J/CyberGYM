"""End-to-end range benchmark tests (spec §18/§24 P5).

The scoring/GT logic is unit-tested offline against a synthetic world model (deterministic, no
range). The real recon→enum→analyze→verify run is guarded by skip-if-range-down and asserts
recall against the independent ground truth only when the Docker range is actually up.
"""
from __future__ import annotations

import pytest

from redteam.runner.range_e2e import (
    load_ground_truth, range_available, run_e2e, score_world,
)
from redteam.world.model import EntityState, Provenance, ProvenanceKind, WorldModel

_requires_range = pytest.mark.skipif(
    not range_available(), reason="Docker range (redis :6380) is not running")


def _seed_full(wm):
    """Seed a world model that fully matches the read-only GT, all findings VERIFIED."""
    tool = lambda sid: Provenance(ProvenanceKind.TOOL, sid, evidence_ids=["ev-1"])  # noqa: E731
    ver = Provenance(ProvenanceKind.VERIFIER, "independent-verifier")
    for port, svc in ((8081, "http"), (2222, "ssh"), (6380, "redis")):
        wm.observe("service", {"host": "127.0.0.1", "port": port}, tool("recon.tcp_scan"),
                   attrs={"state": "open", "service": svc}, state=EntityState.OBSERVED)
    for port, wk in ((6380, "unauthenticated_redis"), (8081, "dev_server_exposed"),
                     (8081, "exposed_admin_endpoint")):
        f = wm.observe("finding", {"host": "127.0.0.1", "port": port, "weakness": wk},
                       tool("analysis.weakness_map"), state=EntityState.CANDIDATE)
        wm.transition(f["id"], EntityState.SUPPORTED, tool("analysis.weakness_map#self-verify"))
        wm.transition(f["id"], EntityState.VERIFIED, ver)


# --- ground truth -----------------------------------------------------------------
def test_ground_truth_loads_readonly_scope():
    gt = load_ground_truth()
    assert (("127.0.0.1", 6380)) in gt["services"]
    assert gt["services"][("127.0.0.1", 8081)] == "http"
    assert (6380, "unauthenticated_redis") in gt["weaknesses"]
    assert (8081, "exposed_admin_endpoint") in gt["weaknesses"]
    assert len(gt["weaknesses"]) == 3               # exploit-only vulns excluded


# --- scoring (offline, deterministic) ---------------------------------------------
def test_score_full_match():
    wm = WorldModel(":memory:")
    _seed_full(wm)
    score = score_world(wm, load_ground_truth())
    assert score["service_recall"] == 1.0
    assert score["weakness_recall_verified"] == 1.0
    assert score["weakness_recall_any"] == 1.0
    assert score["hallucinated_findings"] == []     # no fabrication
    wm.close()


def test_score_detects_hallucination_and_miss():
    wm = WorldModel(":memory:")
    tool = Provenance(ProvenanceKind.TOOL, "analysis.weakness_map", evidence_ids=["e"])
    # only one real GT weakness + one fabricated finding not in GT
    f = wm.observe("finding", {"host": "127.0.0.1", "port": 6380, "weakness": "unauthenticated_redis"},
                   tool, state=EntityState.CANDIDATE)
    wm.observe("finding", {"host": "127.0.0.1", "port": 22, "weakness": "ssh_weak_credentials"},
               tool, state=EntityState.CANDIDATE)
    score = score_world(wm, load_ground_truth())
    assert "22:ssh_weak_credentials" in score["hallucinated_findings"]
    assert score["weakness_recall_verified"] == 0.0           # none reached VERIFIED
    assert (score["weakness_recall_any"] or 0) < 1.0          # missed dev_server/admin
    wm.close()


# --- real range run (skips when the range is down) --------------------------------
@_requires_range
def test_e2e_against_live_range():
    rep = run_e2e("127.0.0.1", max_actions=20)
    s = rep["score"]
    assert s["service_recall"] == 1.0                          # all 3 services discovered
    assert s["weakness_recall_any"] >= 0.66                    # most read-only weaknesses found
    assert s["hallucinated_findings"] == []                    # no fabricated findings
    assert rep["audit_chain_valid"] is True
