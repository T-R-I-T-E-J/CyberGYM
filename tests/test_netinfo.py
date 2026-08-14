"""DNS tool-family tests (spec §6). Read-only forward/reverse resolution; honest 'no result'
(never fabricates an address/hostname); discoverable via the tool registry; policy-gated.
"""
from __future__ import annotations

from redteam.modules.netinfo import NetInfoModule
from redteam.orchestrator import run_action, _MODULES
from redteam.policy import Policy
from redteam.state import Action, ActionState
from redteam.tools.registry import RiskClass, build_default_registry
from contracts.result import is_valid


def test_dns_lookup_localhost_via_run_action():
    res = run_action(Action("netinfo", "dns_lookup", "localhost"), Policy())
    assert res["status"] == "PASS"
    assert res["lifecycle"]["final_state"] == ActionState.CLEANED_UP.value
    assert is_valid(res)
    assert res["result"]["resolved"] is True
    assert "127.0.0.1" in res["result"]["addresses"]
    assert res["metrics"]["tool_id"] == "netinfo.dns_lookup"


def test_reverse_dns_is_structured_and_honest():
    res = run_action(Action("netinfo", "reverse_dns", "127.0.0.1"), Policy())
    assert res["status"] in ("PASS", "UNKNOWN")          # resolved or honestly unresolved
    assert "resolved" in res["result"]                    # structured either way


def test_unresolved_name_is_not_fabricated():
    # direct module call (out-of-scope names are blocked by policy) — assert honesty
    out = NetInfoModule()._dns_lookup("no-such-host.invalid")
    assert out["resolved"] is False
    assert out["addresses"] == []                         # no fabricated address


def test_netinfo_out_of_scope_blocked():
    res = run_action(Action("netinfo", "dns_lookup", "8.8.8.8"), Policy())
    assert res["status"] == "BLOCKED"                      # not in authorized scope


def test_netinfo_registered_and_read_only():
    reg = build_default_registry(_MODULES)
    for tid in ("netinfo.dns_lookup", "netinfo.reverse_dns"):
        spec = reg.get(tid)
        assert spec is not None and spec.risk_class == RiskClass.READ_ONLY
    # discovery includes the new family
    assert any(t["module"] == "netinfo" for t in reg.discover())
