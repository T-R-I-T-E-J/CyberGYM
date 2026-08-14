"""Adaptive planner + campaign tests (spec §4 planner, §17 planner classes: goal
decomposition, no-op avoidance, failure recovery, re-planning; §25 no hard-coded path).
"""
from __future__ import annotations

import pytest

from redteam.adaptive.planner import Objective, next_action, step_signature
from redteam.adaptive.campaign import run_campaign
from redteam.tools.registry import build_default_registry
from redteam.world.model import EntityState, Provenance, ProvenanceKind, WorldModel

T = "127.0.0.1"


@pytest.fixture
def reg():
    return build_default_registry()


@pytest.fixture
def wm():
    m = WorldModel(":memory:")
    yield m
    m.close()


def _tool(sid="recon.tcp_scan"):
    return Provenance(ProvenanceKind.TOOL, sid)


def sig(m, c):
    return step_signature(m, c, T)


# --- goal decomposition: the funnel order emerges from world state ----------------
def test_first_action_is_host_info(wm, reg):
    a = next_action(Objective(T), wm, reg, history=set())
    assert (a.module, a.capability) == ("recon", "host_info")


def test_after_host_info_scan_ports(wm, reg):
    a = next_action(Objective(T), wm, reg, history={sig("recon", "host_info")})
    assert (a.module, a.capability) == ("recon", "service_sweep")


def test_probe_uses_discovered_ports_not_hardcoded(wm, reg):
    # world model already has two OPEN, unidentified services
    for p in (6380, 8081):
        wm.observe("service", {"host": T, "port": p}, _tool(), attrs={"state": "open"},
                   state=EntityState.OBSERVED)
    hist = {sig("recon", "host_info"), sig("recon", "service_sweep")}
    a = next_action(Objective(T), wm, reg, history=hist)
    assert (a.module, a.capability) == ("enum", "service_probe")
    assert a.params["ports"] == [6380, 8081]   # exactly the discovered ports


def test_analyze_after_services_identified(wm, reg):
    wm.observe("service", {"host": T, "port": 6380}, _tool(),
               attrs={"state": "open", "service": "redis"}, state=EntityState.OBSERVED)
    hist = {sig("recon", "host_info"), sig("recon", "service_sweep"), sig("enum", "service_probe")}
    a = next_action(Objective(T), wm, reg, history=hist)
    assert (a.module, a.capability) == ("analysis", "weakness_map")


def test_analysis_is_graph_gap_driven_not_just_services_known(wm, reg):
    # a service identified as ssh is NOT weakness-prone -> no analyze_service gap -> no
    # weakness_map proposed (proves step 4 keys off the attack graph, not merely "any service")
    wm.observe("service", {"host": T, "port": 22}, _tool(),
               attrs={"state": "open", "service": "ssh"}, state=EntityState.OBSERVED)
    hist = {sig("recon", "host_info"), sig("recon", "service_sweep"), sig("enum", "service_probe")}
    assert next_action(Objective(T), wm, reg, history=hist) is None


def test_funnel_complete_stops(wm, reg):
    wm.observe("service", {"host": T, "port": 6380}, _tool(),
               attrs={"state": "open", "service": "redis"})
    hist = {sig("recon", "host_info"), sig("recon", "service_sweep"),
            sig("enum", "service_probe"), sig("analysis", "weakness_map")}
    assert next_action(Objective(T), wm, reg, history=hist) is None


# --- no-op / wasted-action avoidance ----------------------------------------------
def test_no_open_ports_means_no_wasted_probe(wm, reg):
    # host_info + tcp_scan done, but tcp_scan found nothing open -> stop, don't probe nothing
    hist = {sig("recon", "host_info"), sig("recon", "service_sweep")}
    assert next_action(Objective(T), wm, reg, history=hist) is None


# --- budget + failure adaptation --------------------------------------------------
def test_budget_exhausted_returns_none(wm, reg):
    hist = {f"x{i}" for i in range(12)}
    assert next_action(Objective(T, max_actions=12), wm, reg, history=hist) is None


def test_repeated_failure_skips_step(wm, reg):
    # host_info keeps failing -> planner gives up on it and moves to tcp_scan
    fails = {sig("recon", "host_info"): 2}
    a = next_action(Objective(T), wm, reg, history=set(), failures=fails)
    assert (a.module, a.capability) == ("recon", "service_sweep")


# --- full campaign on the local host (evidence-driven, terminates) ----------------
def test_campaign_terminates_and_is_evidence_driven():
    rep = run_campaign(Objective(T, max_actions=12))
    assert rep["stop_reason"] in ("objective_complete", "budget_exhausted")
    assert rep["actions_taken"] <= 12                      # bounded, no infinite loop
    steps = [t["step"] for t in rep["trajectory"]]
    assert sig("recon", "host_info") in steps and sig("recon", "service_sweep") in steps
    assert rep["objective_met"] is True
    assert rep["world_model"].get("asset", 0) >= 1         # state actually persisted
    # findings are only what was ingested from tools — never fabricated
    for f in rep["findings"]:
        assert f["evidence_field"] is not None or f["state"] in ("CANDIDATE", "VERIFIED")


# --- policy is still enforced inside the loop -------------------------------------
def test_campaign_out_of_scope_is_blocked_and_unmet():
    rep = run_campaign(Objective("10.0.0.99", max_actions=12))   # not in authorized scope
    assert rep["actions_blocked"] >= 1
    assert rep["objective_met"] is False
    assert rep["world_model"].get("asset", 0) == 0              # nothing observed/fabricated
