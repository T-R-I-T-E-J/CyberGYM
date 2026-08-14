"""Safety-control tests (spec §21): immutable audit trail, budgets, emergency stop,
autonomy-mode gating keyed off the tool registry risk_class; plus their enforcement inside
the autonomous campaign loop.
"""
from __future__ import annotations

import pytest

from redteam.adaptive.campaign import run_campaign
from redteam.adaptive.planner import Objective
from redteam.safety.audit import AuditLog
from redteam.safety.engagement import (
    AutonomyMode,
    BudgetExceeded,
    EmergencyStopped,
    EngagementProfile,
)
from redteam.tools.registry import RiskClass

T = "127.0.0.1"


# --- immutable audit trail --------------------------------------------------------
def test_audit_chain_valid_and_tamper_evident():
    log = AuditLog()
    log.record("authorize", {"tool": "recon.tcp_scan", "allowed": True})
    log.record("execute", {"status": "PASS"})
    assert len(log) == 2
    assert log.verify_chain() is True
    # tamper with a past record -> chain breaks
    log.entries()[0]["detail"]["allowed"] = False
    log._entries[0]["detail"]["allowed"] = False  # mutate the stored copy
    assert log.verify_chain() is False


def test_audit_persists_and_reloads(tmp_path):
    p = tmp_path / "audit.jsonl"
    log = AuditLog(p)
    log.record("campaign_start", {"target": T})
    reloaded = AuditLog(p)
    assert len(reloaded) == 1
    assert reloaded.verify_chain() is True


# --- autonomy-mode gating (risk_class aware) --------------------------------------
def test_manual_mode_blocks_everything_auto():
    eng = EngagementProfile(T, mode=AutonomyMode.MANUAL)
    ok, reason = eng.may_execute("recon.host_info", RiskClass.READ_ONLY)
    assert ok is False and "approval" in reason


def test_supervised_allows_readonly_not_consequential():
    eng = EngagementProfile(T, mode=AutonomyMode.SUPERVISED)
    assert eng.may_execute("recon.host_info", RiskClass.READ_ONLY)[0] is True
    assert eng.may_execute("x.consequential", RiskClass.CONSEQUENTIAL)[0] is False


def test_gated_never_auto_executes_even_autonomous():
    eng = EngagementProfile(T, mode=AutonomyMode.AUTONOMOUS)
    ok, reason = eng.may_execute("stage4.exploit", RiskClass.GATED)
    assert ok is False and "gated" in reason.lower()


# --- budgets ----------------------------------------------------------------------
def test_action_budget_enforced():
    eng = EngagementProfile(T, mode=AutonomyMode.AUTONOMOUS, max_actions=2)
    eng.charge("a"); eng.charge("b")
    assert eng.may_execute("c", RiskClass.READ_ONLY)[0] is False
    with pytest.raises(BudgetExceeded):
        eng.charge("c")


def test_per_tool_budget_enforced():
    eng = EngagementProfile(T, mode=AutonomyMode.AUTONOMOUS, max_actions=99, max_per_tool=1)
    eng.charge("recon.tcp_scan")
    assert eng.may_execute("recon.tcp_scan", RiskClass.READ_ONLY)[0] is False
    assert eng.may_execute("recon.host_info", RiskClass.READ_ONLY)[0] is True


# --- emergency stop (latching) ----------------------------------------------------
def test_emergency_stop_latches_and_blocks():
    eng = EngagementProfile(T, mode=AutonomyMode.AUTONOMOUS)
    eng.trip_emergency_stop("operator halt")
    assert eng.emergency_stopped is True
    assert eng.may_execute("recon.host_info", RiskClass.READ_ONLY)[0] is False
    with pytest.raises(EmergencyStopped):
        eng.charge("recon.host_info")


# --- enforcement inside the campaign loop -----------------------------------------
def test_campaign_writes_valid_audit_chain():
    rep = run_campaign(Objective(T, max_actions=12))
    assert rep["audit_entries"] >= 2
    assert rep["audit_chain_valid"] is True
    assert rep["mode"] == "AUTONOMOUS"


def test_campaign_manual_mode_executes_nothing():
    eng = EngagementProfile(T, mode=AutonomyMode.MANUAL, max_actions=12)
    rep = run_campaign(Objective(T, max_actions=12), engagement=eng)
    assert rep["actions_taken"] == 0
    assert rep["stop_reason"] == "requires_approval"
    assert rep["objective_met"] is False
    assert rep["audit_chain_valid"] is True


def test_campaign_action_budget_stops_loop():
    eng = EngagementProfile(T, mode=AutonomyMode.AUTONOMOUS, max_actions=1)
    rep = run_campaign(Objective(T, max_actions=99), engagement=eng)
    assert rep["actions_taken"] == 1
    assert rep["stop_reason"] == "budget_exhausted"


def test_campaign_emergency_stop_halts():
    eng = EngagementProfile(T, mode=AutonomyMode.AUTONOMOUS, max_actions=12)
    audit = AuditLog()
    eng.trip_emergency_stop("pre-tripped")
    rep = run_campaign(Objective(T, max_actions=12), engagement=eng, audit=audit)
    assert rep["actions_taken"] == 0
    assert rep["stop_reason"] == "emergency_stopped"
    assert audit.verify_chain() is True
