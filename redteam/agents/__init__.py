"""Bounded multi-agent orchestration (spec §8 roles; §17 agent test classes).

Specialist agents communicate through typed AgentTask/AgentResult structures (never
uncontrolled text), share one provenance-backed World Model, and are coordinated by a
bounded orchestrator. No agent overwrites another agent's evidence (the Evidence Store is
append-only and the World Model logs contradictions rather than silently overwriting).
"""
from redteam.agents.base import (  # noqa: F401
    AgentRole,
    AgentTask,
    AgentResult,
    TaskStatus,
    ReconAgent,
    EnumAgent,
    AnalystAgent,
    VerifierAgent,
)
from redteam.agents.orchestrator import MultiAgentOrchestrator  # noqa: F401
