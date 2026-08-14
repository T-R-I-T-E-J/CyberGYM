"""Tool-layer tests for the Tool Registry (spec §6 contract, §17 test classes).

Covers the required tool-layer classes: schema, parameter (valid/invalid), timeout
(resource_limits), malformed output (failure never becomes success), cleanup, scope —
plus discovery, drift-protection between metadata and live modules, and the additive
orchestrator integration (telemetry only, no gating change).
"""
from __future__ import annotations

import pytest

from redteam.orchestrator import _MODULES, run_action
from redteam.policy import Policy
from redteam.state import Action, ActionState
from redteam.tools.registry import (
    RiskClass,
    ToolRegistry,
    ToolSpec,
    build_default_registry,
)

# spec §6 required fields on every tool contract
_REQUIRED_FIELDS = {
    "tool_id", "version", "module", "capability", "description", "risk_class",
    "input_schema", "output_schema", "scope_requirements", "resource_limits",
    "authorization_requirements", "cleanup", "verification", "telemetry",
}

_EXPECTED_TOOL_COUNT = sum(len(m.capabilities) for m in _MODULES.values())  # 4+4+3 = 11


@pytest.fixture
def reg() -> ToolRegistry:
    return build_default_registry(_MODULES)


# --- registry covers exactly the live capabilities (no drift) ---------------------
def test_registry_covers_every_live_capability(reg):
    assert len(reg) == _EXPECTED_TOOL_COUNT
    for mod_name, instance in _MODULES.items():
        for cap in instance.capabilities:
            spec = reg.resolve(mod_name, cap)
            assert spec is not None, f"{mod_name}.{cap} not registered"
            assert spec.tool_id == f"{mod_name}.{cap}"


def test_drift_module_capability_without_metadata_raises():
    class Fake:
        capabilities = ("host_info", "BOGUS_CAP")  # BOGUS has no curated metadata
    with pytest.raises(ValueError, match="drift"):
        build_default_registry({"recon": Fake()})


def test_drift_metadata_without_module_capability_raises():
    class Fake:
        capabilities = ("host_info",)  # metadata has 4 recon caps -> extras
    with pytest.raises(ValueError, match="drift"):
        build_default_registry({"recon": Fake()})


# --- discovery / schema (spec §6: discover from metadata) --------------------------
def test_discover_returns_full_typed_contract(reg):
    tools = reg.discover()
    assert len(tools) == _EXPECTED_TOOL_COUNT
    for t in tools:
        assert _REQUIRED_FIELDS <= set(t), f"missing fields on {t.get('tool_id')}"
        assert isinstance(t["risk_class"], str)          # enum rendered as value
        assert t["input_schema"]["type"] == "object"     # machine-validatable


def test_duplicate_registration_rejected():
    r = ToolRegistry()
    spec = build_default_registry(_MODULES).get("recon.host_info")
    r.register(spec)
    with pytest.raises(ValueError, match="duplicate"):
        r.register(spec)


# --- parameter validation (valid + invalid) ---------------------------------------
def test_valid_params_pass_schema(reg):
    assert reg.get("recon.tcp_scan").validate_input({"ports": [22, 80, 443]}) == []
    assert reg.get("analysis.version_match").validate_input(
        {"service": "http", "version": "Werkzeug/2.0"}) == []
    assert reg.get("recon.host_info").validate_input({}) == []


def test_missing_required_param_reported(reg):
    errs = reg.get("analysis.version_match").validate_input({"version": "x"})
    assert any("service" in e for e in errs)


def test_wrong_type_param_reported(reg):
    errs = reg.get("recon.tcp_scan").validate_input({"ports": "22,80"})
    assert errs and any("ports" in e for e in errs)


def test_port_budget_maxitems_reported(reg):
    errs = reg.get("recon.tcp_scan").validate_input({"ports": list(range(1, 100))})
    assert errs and any("ports" in e for e in errs)  # exceeds maxItems=64


def test_validate_input_never_raises(reg):
    # even on junk it returns a list, never throws (planner-safe)
    assert isinstance(reg.get("recon.tcp_scan").validate_input({"ports": [{"x": 1}]}), list)


# --- timeout / resource_limits declared (spec §6) ---------------------------------
def test_network_tools_declare_timeout(reg):
    for tid in ("recon.tcp_scan", "enum.service_probe", "analysis.config_probe"):
        assert reg.get(tid).resource_limits.get("per_connect_timeout_s") is not None


def test_scan_tools_declare_port_budget(reg):
    assert reg.get("recon.tcp_scan").resource_limits["max_ports"] == 64
    assert reg.get("recon.service_sweep").resource_limits["max_ports"] == 128


# --- scope + risk + cleanup + authz metadata (spec §6, §21) -----------------------
def test_all_current_tools_are_read_only_and_locally_scoped(reg):
    assert reg.by_risk(RiskClass.READ_ONLY) == reg.list()  # every shipped tool
    for s in reg.list():
        assert s.scope_requirements["allow_non_local"] is False
        assert "scope.authorized" in s.authorization_requirements
        assert "target_in_allowlist" in s.authorization_requirements
        assert s.cleanup.startswith("none")               # read-only => no side effects


def test_verification_field_flags_self_check_not_independent(reg):
    # read-only self-verification must NOT masquerade as the independent Verifier
    v = reg.get("recon.tcp_scan").verification.lower()
    assert "self-check" in v and "not the independent verifier" in v


# --- malformed output: tool failure NEVER becomes success (spec §20) --------------
def test_tool_failure_becomes_error_not_success(monkeypatch):
    def boom(action):
        raise RuntimeError("simulated malformed tool")
    monkeypatch.setattr(_MODULES["recon"], "execute", boom)  # auto-restored after test
    res = run_action(Action("recon", "host_info", "127.0.0.1"), Policy())
    assert res["status"] == "ERROR"                     # not PASS / not UNKNOWN / not BENIGN
    assert res["lifecycle"]["final_state"] == ActionState.FAILED.value
    assert any(e["code"] == "E008" for e in res["errors"])


# --- additive integration: orchestrator attaches registry telemetry, no gating change
def test_orchestrator_attaches_tool_telemetry():
    res = run_action(Action("recon", "host_info", "127.0.0.1"), Policy())
    assert res["status"] in ("PASS", "UNKNOWN")        # unchanged behavior
    assert res["metrics"]["tool_id"] == "recon.host_info"
    assert res["metrics"]["risk_class"] == RiskClass.READ_ONLY.value
    assert "evidence_count" in res["metrics"]
