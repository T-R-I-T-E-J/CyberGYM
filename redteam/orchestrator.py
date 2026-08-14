"""Orchestrator: drive each proposed action through the enforced lifecycle
proposed -> authorized -> executed -> observed -> verified -> recorded -> cleaned_up.

Policy authorization happens BEFORE execution. A denied action is transitioned to
BLOCKED and never touches a module. Any exception mid-lifecycle -> FAILED (with a
structured error) and cleanup is still attempted.
"""
from __future__ import annotations

import time

from redteam.state import Action, ActionState
from redteam.policy import Policy
from redteam.attack_result import attack_result
from redteam.modules.recon import ReconModule
from redteam.modules.enum import EnumModule
from redteam.modules.analysis import AnalysisModule
from redteam.modules.netinfo import NetInfoModule

_MODULES = {"recon": ReconModule(), "enum": EnumModule(), "analysis": AnalysisModule(),
            "netinfo": NetInfoModule()}

_REGISTRY = None


def _registry():
    """Lazily build the tool registry once (avoids a circular import at module load)."""
    global _REGISTRY
    if _REGISTRY is None:
        from redteam.tools.registry import build_default_registry
        _REGISTRY = build_default_registry(_MODULES)
    return _REGISTRY


def _error(code: str, msg: str, retryable: bool) -> dict:
    return {"code": code, "type": code, "message": msg, "retryable": retryable}


def run_action(action: Action, policy: Policy) -> dict:
    module = _MODULES.get(action.module)

    # --- authorize (policy gate BEFORE any execution) ---
    ok, reason = policy.authorize(action)
    if not ok or module is None:
        action.transition(ActionState.BLOCKED, reason if module else "unknown module")
        return attack_result(action, "BLOCKED",
                             errors=[_error("E011", f"POLICY_BLOCK: {reason}", False)],
                             result={"blocked": True, "reason": reason})
    verrs = module.validate(action)
    if verrs:
        action.transition(ActionState.BLOCKED, "; ".join(verrs))
        return attack_result(action, "BLOCKED",
                             errors=[_error("E001", "; ".join(verrs), False)])
    action.transition(ActionState.AUTHORIZED, reason)

    t0 = time.time()
    try:
        # --- execute -> observe -> verify ---
        raw = module.execute(action)
        action.transition(ActionState.EXECUTED, "module executed")
        collected = module.collect(action, raw)
        action.transition(ActionState.OBSERVED, "observations collected")
        verified, vevidence = module.verify(action, collected)
        action.transition(ActionState.VERIFIED,
                          "verified" if verified else "verification incomplete")
    except Exception as e:  # failure -> FAILED, still attempt cleanup
        action.transition(ActionState.FAILED, f"{type(e).__name__}: {e}")
        cln = module.cleanup(action)
        return attack_result(action, "ERROR",
                             errors=[_error("E008", f"TOOL_FAILURE: {e}", True)],
                             cleanup=cln)

    # --- record ---
    action.transition(ActionState.RECORDED, "result recorded")
    metrics = {"runtime_ms": round((time.time() - t0) * 1000),
               "verified": verified,
               "evidence_count": len(collected["evidence"]) + len(vevidence)}
    # Attach typed tool-registry telemetry (spec §6). Additive only — never gates.
    spec = _registry().resolve(action.module, action.capability)
    if spec is not None:
        metrics["tool_id"] = spec.tool_id
        metrics["risk_class"] = spec.risk_class.value
    # --- cleanup ---
    cln = module.cleanup(action)
    action.transition(ActionState.CLEANED_UP, "cleaned up")

    status = "PASS" if verified else "UNKNOWN"
    return attack_result(action, status,
                         result=collected["result"],
                         evidence=collected["evidence"] + vevidence,
                         metrics=metrics, cleanup=cln)


def run_scenario(scenario: dict, policy: Policy | None = None) -> dict:
    from redteam.planner import plan
    policy = policy or Policy()
    actions = plan(scenario)
    results = [run_action(a, policy) for a in actions]
    return {
        "scenario_id": scenario.get("id"),
        "name": scenario.get("name"),
        "actions_total": len(results),
        "executed": sum(r["status"] in ("PASS", "UNKNOWN") for r in results),
        "blocked": sum(r["status"] == "BLOCKED" for r in results),
        "verified": sum(r["metrics"].get("verified") is True for r in results),
        "errors": sum(r["status"] == "ERROR" for r in results),
        "results": results,
    }
