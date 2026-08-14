"""Attack-graph tests (spec §12, edge-state table). The graph is a derived view: every node
is a world-model entity and every edge is evidence-backed; edge states mirror entity
confidence; gaps() surfaces what the planner should investigate/verify next.
"""
from __future__ import annotations

import pytest

from redteam.adaptive.campaign import run_campaign
from redteam.adaptive.planner import Objective
from redteam.graph.attack_graph import AttackGraph, EdgeState
from redteam.world.model import EntityState, Provenance, ProvenanceKind, WorldModel

TOOL = Provenance(ProvenanceKind.TOOL, "recon.tcp_scan")
VER = Provenance(ProvenanceKind.VERIFIER, "independent-verifier")


@pytest.fixture
def wm():
    m = WorldModel(":memory:")
    yield m
    m.close()


def _asset_service(wm, port, svc=None, state=EntityState.OBSERVED):
    wm.observe("asset", {"host": "127.0.0.1"}, TOOL, attrs={"alive": True})
    attrs = {"state": "open"}
    if svc:
        attrs["service"] = svc
    return wm.observe("service", {"host": "127.0.0.1", "port": port}, TOOL,
                      attrs=attrs, state=state)


def test_graph_reflects_entities_and_edges(wm):
    _asset_service(wm, 6380, "redis")
    g = AttackGraph.from_world(wm)
    assert g.nodes                                     # nodes exist
    exposes = [e for e in g.edges if e["kind"] == "exposes"]
    assert len(exposes) == 1                           # asset --exposes--> service


def test_edge_state_mirrors_entity_confidence(wm):
    s = _asset_service(wm, 6380, "redis")
    wm.transition(s["id"], EntityState.SUPPORTED, Provenance(ProvenanceKind.TOOL, "x#self-verify"))
    wm.transition(s["id"], EntityState.VERIFIED, VER)
    g = AttackGraph.from_world(wm)
    exposes = [e for e in g.edges if e["kind"] == "exposes"][0]
    assert exposes["state"] == EdgeState.VERIFIED.value


def test_finding_edge_and_verified_path(wm):
    _asset_service(wm, 6380, "redis")
    f = wm.observe("finding", {"host": "127.0.0.1", "port": 6380, "weakness": "unauthenticated_redis"},
                   TOOL, attrs={"evidence_field": "redis_version"}, state=EntityState.CANDIDATE)
    wm.transition(f["id"], EntityState.SUPPORTED, Provenance(ProvenanceKind.TOOL, "x#self-verify"))
    wm.transition(f["id"], EntityState.VERIFIED, VER)
    g = AttackGraph.from_world(wm)
    hw = [e for e in g.edges if e["kind"] == "has_weakness"]
    assert len(hw) == 1 and hw[0]["state"] == EdgeState.VERIFIED.value
    assert len(g.verified_paths()) >= 1


def test_gaps_surface_unanalyzed_service(wm):
    _asset_service(wm, 6380, "redis")            # weakness-prone service, no finding yet
    g = AttackGraph.from_world(wm)
    gaps = g.gaps(wm)
    assert any(x["gap"] == "analyze_service" and x["port"] == 6380 for x in gaps)


def test_gaps_surface_unverified_finding(wm):
    _asset_service(wm, 6380, "redis")
    # real flow: finding starts CANDIDATE, self-verify raises it to SUPPORTED (as ingest does)
    f = wm.observe("finding", {"host": "127.0.0.1", "port": 6380, "weakness": "unauthenticated_redis"},
                   TOOL, state=EntityState.CANDIDATE)
    wm.transition(f["id"], EntityState.SUPPORTED, Provenance(ProvenanceKind.TOOL, "x#self-verify"))
    assert wm.find("finding", f["key"])["state"] == "SUPPORTED"
    gaps = AttackGraph.from_world(wm).gaps(wm)
    assert any(x["gap"] == "verify_finding" for x in gaps)


def test_disproven_service_excluded_from_analyze_gaps(wm):
    s = _asset_service(wm, 6380, "redis")
    wm.transition(s["id"], EntityState.DISPROVEN, VER)
    gaps = AttackGraph.from_world(wm).gaps(wm)
    assert not any(x["gap"] == "analyze_service" and x["port"] == 6380 for x in gaps)


def test_campaign_report_includes_attack_graph():
    rep = run_campaign(Objective("127.0.0.1", max_actions=12))
    assert "attack_graph" in rep and rep["attack_graph"]["nodes"] >= 1
    assert "graph_gaps" in rep
    assert rep["audit_chain_valid"] is True
