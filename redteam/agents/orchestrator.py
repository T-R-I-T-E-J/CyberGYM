"""Bounded multi-agent orchestrator (spec §8; §17 agent test classes).

Coordinates specialist agents against a single shared, provenance-backed World Model:
- **Delegation:** a task is routed to the one agent whose role handles its module.
- **Handoff:** agents never pass state directly; recon's findings land in the shared World
  Model and enum/analysis read them from there (no uncontrolled text sharing).
- **Bounded execution:** every task passes the EngagementProfile gate (autonomy mode + budgets
  + emergency stop) and is audited; a per-task timeout classifies runaway tasks as TIMEOUT.
- **No overwrite:** only the orchestrator writes to the World Model (single-writer), and the
  Evidence Store is append-only, so no agent can erase another agent's evidence; disagreements
  are recorded as contradictions, never silently resolved.
- **Independent challenge:** the VerifierAgent promotes SUPPORTED→VERIFIED only via the
  IndependentVerifier's separate code path.

Concurrency is intentionally bounded to a single World-Model writer (the i13/i14 concurrency
lesson); a per-task timeout is enforced with a worker thread whose result is discarded if it
overruns, so a slow/hung task never contaminates shared state.
"""
from __future__ import annotations

from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeout

from redteam.adaptive.planner import Objective, next_action, step_signature
from redteam.agents.base import (
    AgentResult, AgentTask, AnalystAgent, EnumAgent, ReconAgent, TaskStatus, VerifierAgent,
)
from redteam.graph.attack_graph import AttackGraph
from redteam.policy import Policy
from redteam.safety.audit import AuditLog
from redteam.safety.engagement import AutonomyMode, EngagementProfile
from redteam.tools.registry import RiskClass, build_default_registry
from redteam.verify.verifier import IndependentVerifier
from redteam.world.ingest import ingest_attack_result
from redteam.world.model import WorldModel


class MultiAgentOrchestrator:
    def __init__(self, wm: WorldModel | None = None, policy: Policy | None = None,
                 engagement: EngagementProfile | None = None, audit: AuditLog | None = None,
                 registry=None, agents=None, per_task_timeout_s: float = 20.0) -> None:
        self.wm = wm or WorldModel(":memory:")
        self.policy = policy or Policy()
        self.registry = registry or build_default_registry()
        self.audit = audit or AuditLog()
        self.per_task_timeout_s = per_task_timeout_s
        self.agents = agents or [ReconAgent(), EnumAgent(), AnalystAgent(), VerifierAgent()]
        self._pool = ThreadPoolExecutor(max_workers=1)  # single-writer discipline

    # --- routing ---------------------------------------------------------------------
    def _agent_for(self, task: AgentTask):
        for a in self.agents:
            if (task.role and a.role.value == task.role) or a.handles(task.module):
                return a
        return None

    # --- delegation (one task) -------------------------------------------------------
    def delegate(self, task: AgentTask, engagement: EngagementProfile) -> AgentResult:
        agent = self._agent_for(task)
        if agent is None:
            self.audit.record("delegate_unrouted", {"task": task.id, "module": task.module})
            return AgentResult(task.id, "none", TaskStatus.FAILED, note="no agent for module")

        spec = self.registry.resolve(task.module, task.capability)
        risk = spec.risk_class if spec else RiskClass.GATED
        tool_id = spec.tool_id if spec else f"{task.module}.{task.capability}"
        allowed, reason = engagement.may_execute(tool_id, risk)
        self.audit.record("delegate", {"task": task.id, "agent": agent.agent_id,
                                       "tool_id": tool_id, "risk": risk.value,
                                       "allowed": allowed, "reason": reason})
        if not allowed:
            return AgentResult(task.id, agent.agent_id, TaskStatus.BLOCKED, note=reason)

        engagement.charge(tool_id)
        # per-task timeout: discard the result if the task overruns (no shared-state write)
        fut = self._pool.submit(agent.run_task, task, self.policy)
        try:
            result = fut.result(timeout=self.per_task_timeout_s)
        except FuturesTimeout:
            self.audit.record("task_timeout", {"task": task.id, "agent": agent.agent_id})
            return AgentResult(task.id, agent.agent_id, TaskStatus.TIMEOUT, note="per-task timeout")

        # only the orchestrator writes to the shared world model (single-writer, no overwrite)
        if result.status == TaskStatus.DONE and result.attack_result is not None:
            ingest_attack_result(self.wm, result.attack_result, target=task.target)
        self.audit.record("task_result", {"task": task.id, "agent": agent.agent_id,
                                          "status": result.status.value})
        return result

    # --- full campaign via delegated agents ------------------------------------------
    def run(self, objective: Objective, engagement: EngagementProfile | None = None) -> dict:
        engagement = engagement or EngagementProfile(
            objective.target, mode=AutonomyMode.AUTONOMOUS, max_actions=objective.max_actions)
        self.audit.record("agent_campaign_start",
                          {"target": objective.target, "agents": [a.agent_id for a in self.agents]})
        history: set[str] = set()
        failures: dict[str, int] = defaultdict(int)
        tasks: list[dict] = []
        by_agent: dict[str, int] = defaultdict(int)
        stop_reason = "no_next_action"

        while True:
            if len(tasks) >= objective.max_actions:
                stop_reason = "budget_exhausted"
                break
            action = next_action(objective, self.wm, self.registry, history, failures)
            if action is None:
                stop_reason = "objective_complete"
                break
            sig = step_signature(action.module, action.capability, objective.target)
            task = AgentTask(action.module, action.capability, objective.target, action.params)
            res = self.delegate(task, engagement)
            history.add(sig)
            if res.status in (TaskStatus.FAILED, TaskStatus.BLOCKED, TaskStatus.TIMEOUT):
                failures[sig] += 1
                if res.status in (TaskStatus.BLOCKED, TaskStatus.TIMEOUT):
                    stop_reason = ("emergency_stopped" if engagement.emergency_stopped
                                   else "requires_approval" if res.status == TaskStatus.BLOCKED
                                   and "approval" in res.note else "budget_exhausted"
                                   if "budget" in res.note else "blocked")
                    if res.status == TaskStatus.BLOCKED and (
                            "budget" in res.note or "approval" in res.note
                            or engagement.emergency_stopped):
                        break
            by_agent[res.agent_id] += 1
            tasks.append({"task": sig, "agent": res.agent_id, "status": res.status.value})

        # VerifierAgent independently challenges/confirms claims over the shared world model
        verdicts = IndependentVerifier(verifier_id="verifier-agent").verify_world(self.wm)
        self.audit.record("agent_verify", verdicts)
        graph = AttackGraph.from_world(self.wm)

        return {
            "objective": {"target": objective.target, "max_actions": objective.max_actions},
            "stop_reason": stop_reason,
            "tasks": tasks,
            "tasks_by_agent": dict(by_agent),
            "verdicts": verdicts,
            "world_model": {et: len(self.wm.query(et)) for et in ("asset", "service", "finding")},
            "attack_graph": {"nodes": len(graph.nodes), "edges": len(graph.edges),
                             "verified_paths": len(graph.verified_paths())},
            "graph_gaps": graph.gaps(self.wm),
            "contradictions": len(self.wm.contradictions()),
            "audit_entries": len(self.audit),
            "audit_chain_valid": self.audit.verify_chain(),
        }
