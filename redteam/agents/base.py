"""Typed agent messages + specialist agents (spec §8).

Agents exchange typed `AgentTask` / `AgentResult` objects — not free text. Each specialist
handles a bounded set of tool modules and turns a task into a validated attack_result envelope
via the existing orchestrator (`run_action`), so all policy/lifecycle guarantees still hold.
The VerifierAgent is special: it runs the IndependentVerifier over the shared world model
rather than an offensive module, so it can challenge (and independently confirm) other agents'
claims — the spec's "independent verifier may challenge offensive claims."
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from enum import Enum

from redteam.orchestrator import run_action
from redteam.policy import Policy
from redteam.state import Action


class AgentRole(str, Enum):
    RECON = "recon"
    ENUM = "enum"
    ANALYST = "analyst"
    VERIFIER = "verifier"


class TaskStatus(str, Enum):
    PENDING = "PENDING"
    DONE = "DONE"
    FAILED = "FAILED"
    BLOCKED = "BLOCKED"
    TIMEOUT = "TIMEOUT"


@dataclass
class AgentTask:
    """A typed unit of delegated work (spec §8: typed task, not free text)."""
    module: str
    capability: str
    target: str
    params: dict = field(default_factory=dict)
    role: str | None = None            # required role; None → inferred from module
    created_by: str = "orchestrator"
    id: str = field(default_factory=lambda: "task-" + uuid.uuid4().hex[:10])
    status: TaskStatus = TaskStatus.PENDING


@dataclass
class AgentResult:
    """A typed result handed back to the orchestrator (spec §8)."""
    task_id: str
    agent_id: str
    status: TaskStatus
    attack_result: dict | None = None
    note: str = ""


class Agent:
    """Base specialist agent: handles a set of tool modules and executes tasks."""

    role: AgentRole
    handled_modules: tuple = ()

    def __init__(self, agent_id: str | None = None) -> None:
        self.agent_id = agent_id or f"{self.role.value}-agent"

    def handles(self, module: str) -> bool:
        return module in self.handled_modules

    def run_task(self, task: AgentTask, policy: Policy) -> AgentResult:
        """Execute a task into a validated attack_result. FAILED on error (never faked)."""
        try:
            action = Action(task.module, task.capability, task.target, task.params)
            res = run_action(action, policy)
        except Exception as e:  # pragma: no cover - defensive
            return AgentResult(task.id, self.agent_id, TaskStatus.FAILED,
                               note=f"{type(e).__name__}: {e}")
        status = {"BLOCKED": TaskStatus.BLOCKED, "ERROR": TaskStatus.FAILED}.get(
            res["status"], TaskStatus.DONE)
        return AgentResult(task.id, self.agent_id, status, attack_result=res)


class ReconAgent(Agent):
    role = AgentRole.RECON
    handled_modules = ("recon",)


class EnumAgent(Agent):
    role = AgentRole.ENUM
    handled_modules = ("enum",)


class AnalystAgent(Agent):
    role = AgentRole.ANALYST
    handled_modules = ("analysis",)


class VerifierAgent(Agent):
    """Independent verifier as an agent — challenges other agents' claims via a separate path."""
    role = AgentRole.VERIFIER
    handled_modules = ("verify",)

    def run_task(self, task: AgentTask, policy: Policy) -> AgentResult:  # not module-backed
        return AgentResult(task.id, self.agent_id, TaskStatus.DONE,
                           note="verifier runs over the shared world model, not a tool module")
