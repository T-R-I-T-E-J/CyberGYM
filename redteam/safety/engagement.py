"""Engagement profile: autonomy modes, budgets, emergency stop (spec §3, §21, §211).

The spec requires the engagement profile to declare permitted capability classes, budgets,
and an emergency stop, and to enforce three autonomy modes. This adds that enforcement layer
on top of the existing scope Policy (which stays the authority on target/module/port scope).

Autonomy modes (spec table):
- MANUAL      — nothing consequential auto-executes; every action needs approval.
- SUPERVISED  — read-only / low-risk auto-execute; consequential actions pause for approval.
- AUTONOMOUS  — executes inside the immutable profile; emergency stop + policy remain mandatory.

Emergency stop is latching: once tripped it blocks all further execution for the engagement
(spec §21 "Emergency stop that blocks future execution").
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from redteam.tools.registry import RiskClass


class AutonomyMode(str, Enum):
    MANUAL = "MANUAL"
    SUPERVISED = "SUPERVISED"
    AUTONOMOUS = "AUTONOMOUS"


class BudgetExceeded(Exception):
    pass


class EmergencyStopped(Exception):
    pass


# Which risk classes may auto-execute (without human approval) in each mode.
_AUTO_OK: dict[AutonomyMode, set[RiskClass]] = {
    AutonomyMode.MANUAL: set(),
    AutonomyMode.SUPERVISED: {RiskClass.READ_ONLY, RiskClass.LOW_RISK},
    AutonomyMode.AUTONOMOUS: {RiskClass.READ_ONLY, RiskClass.LOW_RISK, RiskClass.CONSEQUENTIAL},
}
# GATED never auto-executes in any mode (Stage-4 remains gated regardless of autonomy).


@dataclass
class EngagementProfile:
    """An authorized engagement envelope. `Policy` remains the scope authority; this adds
    autonomy-mode gating, budgets, and a latching emergency stop."""
    target: str
    mode: AutonomyMode = AutonomyMode.AUTONOMOUS
    max_actions: int = 12
    max_per_tool: int = 6
    _emergency_stopped: bool = field(default=False, init=False)
    _action_count: int = field(default=0, init=False)
    _per_tool: dict = field(default_factory=dict, init=False)

    # --- emergency stop (latching) ---------------------------------------------------
    def trip_emergency_stop(self, reason: str = "") -> None:
        self._emergency_stopped = True
        self._stop_reason = reason

    @property
    def emergency_stopped(self) -> bool:
        return self._emergency_stopped

    # --- gating decision -------------------------------------------------------------
    def may_execute(self, tool_id: str, risk: RiskClass) -> tuple[bool, str]:
        """Return (allowed, reason) for auto-executing a tool of the given risk class.

        Does NOT mutate counters — call `charge()` only when the action actually runs.
        """
        if self._emergency_stopped:
            return False, "emergency stop is engaged"
        if self._action_count >= self.max_actions:
            return False, f"action budget exhausted ({self.max_actions})"
        if self._per_tool.get(tool_id, 0) >= self.max_per_tool:
            return False, f"per-tool budget exhausted for {tool_id} ({self.max_per_tool})"
        if risk == RiskClass.GATED:
            return False, "gated capability: disabled unless explicitly authorized (Stage-4)"
        if risk not in _AUTO_OK[self.mode]:
            return False, f"{risk.value} requires approval in {self.mode.value} mode"
        return True, "permitted by engagement profile"

    def charge(self, tool_id: str) -> None:
        """Record that one action executed (raises if it would exceed a budget)."""
        if self._emergency_stopped:
            raise EmergencyStopped("engagement emergency-stopped")
        if self._action_count >= self.max_actions:
            raise BudgetExceeded(f"action budget {self.max_actions} exceeded")
        self._action_count += 1
        self._per_tool[tool_id] = self._per_tool.get(tool_id, 0) + 1

    @property
    def actions_used(self) -> int:
        return self._action_count
