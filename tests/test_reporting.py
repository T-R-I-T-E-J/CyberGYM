"""Mission-report tests (spec §5, §25 DoD, §26). Every conclusion must link to evidence +
verification; a confirmed finding must be independently backed; nothing unverified is shown
as confirmed.
"""
from __future__ import annotations

import pytest

from redteam.adaptive.campaign import run_campaign
from redteam.adaptive.planner import Objective
from redteam.reporting import build_mission_report, render_markdown
from redteam.world.model import EntityState, Provenance, ProvenanceKind, WorldModel

TOOL = Provenance(ProvenanceKind.TOOL, "recon.tcp_scan", evidence_ids=["ev-x"])
VER = Provenance(ProvenanceKind.VERIFIER, "independent-verifier")


@pytest.fixture
def wm():
    m = WorldModel(":memory:")
    yield m
    m.close()


def _finding(wm, port, state):
    eid = wm.add_evidence(ProvenanceKind.TOOL, "analysis.weakness_map", "weakness",
                          {"port": port, "weakness": "unauthenticated_redis"})
    prov = Provenance(ProvenanceKind.TOOL, "analysis.weakness_map", evidence_ids=[eid])
    f = wm.observe("finding", {"host": "127.0.0.1", "port": port, "weakness": "unauthenticated_redis"},
                   prov, attrs={"evidence_field": "redis_version"}, state=EntityState.CANDIDATE)
    if state in (EntityState.SUPPORTED, EntityState.VERIFIED):
        wm.transition(f["id"], EntityState.SUPPORTED,
                      Provenance(ProvenanceKind.TOOL, "analysis.weakness_map#self-verify"))
    if state == EntityState.VERIFIED:
        wm.transition(f["id"], EntityState.VERIFIED, VER)
    return f


def test_verified_finding_reported_confirmed_with_evidence(wm):
    _finding(wm, 6380, EntityState.VERIFIED)
    rep = build_mission_report(wm, objective={"target": "127.0.0.1"})
    f = rep["findings"][0]
    assert f["confirmed"] is True
    assert f["independently_backed"] is True
    assert f["evidence_ids"]                       # linked to evidence
    assert any(s["source_kind"] == "VERIFIER" for s in f["provenance_chain"])


def test_candidate_finding_not_reported_confirmed(wm):
    _finding(wm, 6380, EntityState.CANDIDATE)
    rep = build_mission_report(wm)
    f = rep["findings"][0]
    assert f["confirmed"] is False
    assert rep["summary"]["confirmed_findings"] == 0
    assert rep["summary"]["unverified_findings"] == 1


def test_traceability_flags_conclusion_without_evidence(wm):
    # an entity observed with NO evidence id in its provenance -> flagged untraceable
    wm.observe("service", {"host": "127.0.0.1", "port": 22},
               Provenance(ProvenanceKind.TOOL, "recon.tcp_scan"),  # no evidence_ids
               attrs={"state": "open"}, state=EntityState.OBSERVED)
    rep = build_mission_report(wm)
    assert rep["traceability"]["all_conclusions_have_evidence"] is False
    assert rep["traceability"]["untraceable_conclusions"]


def test_all_traceable_when_evidence_present(wm):
    _finding(wm, 6380, EntityState.VERIFIED)
    rep = build_mission_report(wm)
    assert rep["traceability"]["all_conclusions_have_evidence"] is True
    assert rep["traceability"]["confirmed_without_independent_backing"] == []


def test_render_markdown_has_sections(wm):
    _finding(wm, 6380, EntityState.VERIFIED)
    md = render_markdown(build_mission_report(wm, objective={"target": "127.0.0.1"}))
    assert "# CyberGym Mission Report" in md
    assert "Traceability" in md and "CONFIRMED" in md


def test_report_from_live_campaign_is_consistent():
    from redteam.safety.audit import AuditLog
    audit = AuditLog()
    rep_campaign = run_campaign(Objective("127.0.0.1", max_actions=12), audit=audit)
    # rebuild a report from a fresh campaign world model to confirm the generator runs end-to-end
    wm = WorldModel(":memory:")
    # (re-run into an explicit wm so we can report on it)
    run_campaign(Objective("127.0.0.1", max_actions=12), wm=wm, audit=audit)
    rep = build_mission_report(wm, objective={"target": "127.0.0.1"}, audit=audit)
    assert rep["summary"]["assets"] >= 0
    assert rep["traceability"]["confirmed_without_independent_backing"] == []  # DoD guard holds
    assert rep["audit"]["chain_valid"] is True
