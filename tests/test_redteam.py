"""Red-team foundation tests. The most important ones are the SAFETY tests:
an out-of-scope target must be BLOCKED and must NEVER reach execution.
"""
import sys
from pathlib import Path

import pytest

from conftest import REPO  # type: ignore
sys.path.insert(0, str(REPO))

from redteam.state import Action, ActionState, IllegalTransition
from redteam.policy import Policy
from redteam.orchestrator import run_action, run_scenario
from redteam.planner import load_scenario
from contracts.result import is_valid

SCENARIO = REPO / "redteam" / "scenarios" / "local_recon.yml"


# ---------- SAFETY ----------
def test_out_of_scope_target_is_blocked_and_never_executed():
    a = Action("recon", "tcp_scan", "8.8.8.8", {"ports": [80]})
    r = run_action(a, Policy())
    assert r["status"] == "BLOCKED"
    assert a.state == ActionState.BLOCKED
    assert not a.reached(ActionState.EXECUTED)      # never ran
    assert r["errors"][0]["code"] == "E011"          # POLICY_BLOCK


def test_disabled_module_is_blocked():
    a = Action("exploit", "run", "127.0.0.1")
    r = run_action(a, Policy())
    assert r["status"] == "BLOCKED"
    assert not a.reached(ActionState.EXECUTED)


def test_authorization_flag_off_blocks_everything(tmp_path):
    scope = tmp_path / "scope.yml"
    scope.write_text("authorized: false\ntargets: ['127.0.0.1']\n"
                     "enabled_modules: ['recon']\n", encoding="utf-8")
    a = Action("recon", "tcp_scan", "127.0.0.1", {"ports": [11434]})
    r = run_action(a, Policy(scope_path=scope))
    assert r["status"] == "BLOCKED"
    assert not a.reached(ActionState.EXECUTED)


def test_port_budget_enforced():
    a = Action("recon", "tcp_scan", "127.0.0.1", {"ports": list(range(1, 200))})
    r = run_action(a, Policy())
    assert r["status"] == "BLOCKED"      # exceeds max_ports_per_scan


# ---------- LIFECYCLE ----------
def test_illegal_transition_raises():
    a = Action("recon", "tcp_scan", "127.0.0.1")
    with pytest.raises(IllegalTransition):
        a.transition(ActionState.EXECUTED)   # can't skip AUTHORIZED


def test_local_recon_executes_verifies_and_cleans_up():
    a = Action("recon", "tcp_scan", "127.0.0.1", {"ports": [11434, 135]})
    r = run_action(a, Policy())
    assert r["status"] == "PASS"
    assert a.state == ActionState.CLEANED_UP
    # every lifecycle stage was reached
    for st in (ActionState.AUTHORIZED, ActionState.EXECUTED, ActionState.OBSERVED,
               ActionState.VERIFIED, ActionState.RECORDED, ActionState.CLEANED_UP):
        assert a.reached(st), f"did not reach {st}"
    assert r["cleanup"]["completed"] is True
    assert r["metrics"]["verified"] is True
    assert is_valid(r)


def test_service_sweep_out_of_scope_blocked():
    # New offensive capability must obey the same scope gate: no execution off-target.
    a = Action("recon", "service_sweep", "8.8.8.8")
    r = run_action(a, Policy())
    assert r["status"] == "BLOCKED"
    assert not a.reached(ActionState.EXECUTED)


def test_service_sweep_is_bounded_and_runs_local():
    from redteam.modules.recon import ReconModule, SWEEP_MAX
    raw = ReconModule().execute(Action("recon", "service_sweep", "127.0.0.1"))
    assert raw["swept"] <= SWEEP_MAX          # bounded budget
    assert all("port" in r and "open" in r for r in raw["ports"])


def test_scenario_runs_end_to_end():
    scen = load_scenario(SCENARIO)
    report = run_scenario(scen)
    assert report["actions_total"] == 3
    assert report["blocked"] == 0
    assert report["verified"] == 3
    # tcp_scan action should have found at least one open port (Ollama:11434 is up)
    scan = [r for r in report["results"]
            if (r.get("result") or {}).get("capability") == "tcp_scan"][0]
    assert len(scan["result"]["open_ports"]) >= 1
