"""Adaptive campaign loop (spec §5 data flow, §25 Definition of Done: no hard-coded path).

Ties together the pieces built in M1–M3 into the target autonomous loop:

    OBJECTIVE
      → next_action (from WORLD STATE + TOOL REGISTRY)   [planner]
      → run_action (POLICY CHECK → EXECUTE → OBSERVE → self-VERIFY → CLEANUP)  [orchestrator]
      → ingest result into the WORLD MODEL (provenance)  [world]
      → reassess → next_action → ... until objective complete / budget / no action

No step order is hard-coded here: the planner decides each step from the evidence in the
world model, and the ports handed to later steps are the ports discovered by earlier ones.
Every consequential decision still passes through the existing policy gate inside run_action.
"""
from __future__ import annotations

from collections import defaultdict

from redteam.adaptive.planner import Objective, next_action, step_signature
from redteam.orchestrator import run_action
from redteam.policy import Policy
from redteam.safety.audit import AuditLog
from redteam.graph.attack_graph import AttackGraph
from redteam.safety.engagement import AutonomyMode, EngagementProfile
from redteam.tools.registry import RiskClass, build_default_registry
from redteam.verify.verifier import IndependentVerifier
from redteam.world.ingest import ingest_attack_result
from redteam.world.model import EntityState, WorldModel


def _world_summary(wm: WorldModel) -> dict:
    counts: dict[str, int] = defaultdict(int)
    for etype in ("asset", "service", "finding"):
        for _ in wm.query(etype):
            counts[etype] += 1
    return dict(counts)


def run_campaign(objective: Objective, policy: Policy | None = None,
                 wm: WorldModel | None = None, registry=None,
                 engagement: EngagementProfile | None = None,
                 audit: AuditLog | None = None, verify: bool = True) -> dict:
    """Drive the adaptive loop to a natural stop. Returns an evidence-linked report.

    Every planned action passes the scope Policy (inside run_action) AND the EngagementProfile
    (autonomy mode + budgets + emergency stop), and both the authorization decision and the
    execution outcome are written to the immutable audit log.
    """
    policy = policy or Policy()
    wm = wm or WorldModel(":memory:")
    registry = registry or build_default_registry()
    engagement = engagement or EngagementProfile(
        objective.target, mode=AutonomyMode.AUTONOMOUS, max_actions=objective.max_actions)
    audit = audit or AuditLog()
    audit.record("campaign_start", {"objective": objective.name, "target": objective.target,
                                    "mode": engagement.mode.value})

    history: set[str] = set()
    failures: dict[str, int] = defaultdict(int)
    trajectory: list[dict] = []
    stop_reason = "no_next_action"

    while True:
        if len(trajectory) >= objective.max_actions:
            stop_reason = "budget_exhausted"
            break
        action = next_action(objective, wm, registry, history, failures)
        if action is None:
            stop_reason = "objective_complete"
            break
        sig = step_signature(action.module, action.capability, objective.target)
        spec = registry.resolve(action.module, action.capability)
        risk = spec.risk_class if spec else RiskClass.GATED  # unknown tool → safest default
        tool_id = spec.tool_id if spec else f"{action.module}.{action.capability}"

        # engagement gate (autonomy mode + budgets + emergency stop), audited
        allowed, reason = engagement.may_execute(tool_id, risk)
        audit.record("authorize", {"step": sig, "tool_id": tool_id, "risk": risk.value,
                                   "allowed": allowed, "reason": reason})
        if not allowed:
            stop_reason = ("emergency_stopped" if engagement.emergency_stopped
                           else "budget_exhausted" if "budget" in reason
                           else "requires_approval")
            break

        engagement.charge(tool_id)
        res = run_action(action, policy)
        audit.record("execute", {"step": sig, "status": res["status"],
                                 "final_state": res["lifecycle"]["final_state"]})
        # fold observations into the world model (provenance-backed)
        ingested = ingest_attack_result(wm, res, target=objective.target)
        history.add(sig)
        if res["status"] in ("ERROR", "BLOCKED"):
            failures[sig] += 1
        trajectory.append({
            "step": sig, "status": res["status"],
            "final_state": res["lifecycle"]["final_state"],
            "risk_class": res["metrics"].get("risk_class"),
            "ingested": ingested,
        })

    # independent verification pass (spec §Verifier): promote SUPPORTED facts to VERIFIED
    # only via a code path separate from the tools that produced them.
    verdicts = {}
    if verify:
        verdicts = IndependentVerifier().verify_world(wm)
        audit.record("verify", verdicts)

    # collect findings from the world model (never fabricated: only what was ingested)
    findings = []
    for f in wm.query("finding"):
        findings.append({"key": f["key"], "state": f["state"],
                         "evidence_field": f["attrs"].get("evidence_field")})
    verified = [f for f in findings if f["state"] == EntityState.VERIFIED.value]

    # derive the attack graph from the (now verified) world model
    graph = AttackGraph.from_world(wm)

    executed = [t for t in trajectory if t["status"] in ("PASS", "UNKNOWN")]
    objective_met = stop_reason == "objective_complete" and len(executed) > 0
    audit.record("campaign_end", {"stop_reason": stop_reason, "objective_met": objective_met,
                                  "actions": len(trajectory)})

    return {
        "objective": {"name": objective.name, "target": objective.target,
                      "max_actions": objective.max_actions},
        "mode": engagement.mode.value,
        "stop_reason": stop_reason,
        "objective_met": objective_met,
        "actions_taken": len(trajectory),
        "actions_executed": len(executed),
        "actions_blocked": sum(1 for t in trajectory if t["status"] == "BLOCKED"),
        "trajectory": trajectory,
        "world_model": _world_summary(wm),
        "findings": findings,
        "verified_findings": verified,
        "verdicts": verdicts,
        "attack_graph": {"nodes": len(graph.nodes), "edges": len(graph.edges),
                         "edges_by_state": graph.to_dict()["edges_by_state"],
                         "verified_paths": len(graph.verified_paths())},
        "graph_gaps": graph.gaps(wm),
        "audit_entries": len(audit),
        "audit_chain_valid": audit.verify_chain(),
    }
