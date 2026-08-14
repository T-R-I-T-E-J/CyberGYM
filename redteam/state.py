"""Attack-state model. Every offensive action must move through this lifecycle;
illegal transitions raise. This is what makes 'proposed -> ... -> cleaned_up'
enforceable rather than aspirational.
"""
from __future__ import annotations

import datetime as dt
import uuid
from enum import Enum


class ActionState(str, Enum):
    PROPOSED = "PROPOSED"
    AUTHORIZED = "AUTHORIZED"
    BLOCKED = "BLOCKED"        # terminal: policy denied, never executed
    EXECUTED = "EXECUTED"
    OBSERVED = "OBSERVED"
    VERIFIED = "VERIFIED"
    RECORDED = "RECORDED"
    CLEANED_UP = "CLEANED_UP"  # terminal: success
    FAILED = "FAILED"          # terminal: error mid-lifecycle


# The only legal forward transitions.
_ALLOWED: dict[ActionState, set[ActionState]] = {
    ActionState.PROPOSED: {ActionState.AUTHORIZED, ActionState.BLOCKED},
    ActionState.AUTHORIZED: {ActionState.EXECUTED, ActionState.FAILED},
    ActionState.EXECUTED: {ActionState.OBSERVED, ActionState.FAILED},
    ActionState.OBSERVED: {ActionState.VERIFIED, ActionState.FAILED},
    ActionState.VERIFIED: {ActionState.RECORDED, ActionState.FAILED},
    ActionState.RECORDED: {ActionState.CLEANED_UP, ActionState.FAILED},
    ActionState.CLEANED_UP: set(),
    ActionState.BLOCKED: set(),
    ActionState.FAILED: set(),
}

TERMINAL = {ActionState.CLEANED_UP, ActionState.BLOCKED, ActionState.FAILED}


class IllegalTransition(Exception):
    pass


class Action:
    """A single proposed offensive action and its enforced lifecycle."""

    def __init__(self, module: str, capability: str, target: str, params: dict | None = None):
        self.id = "act-" + uuid.uuid4().hex[:12]
        self.module = module
        self.capability = capability
        self.target = target
        self.params = params or {}
        self.state = ActionState.PROPOSED
        self.history: list[dict] = [self._stamp(ActionState.PROPOSED, "created")]

    @staticmethod
    def _stamp(state: ActionState, note: str) -> dict:
        return {"state": state.value, "note": note,
                "at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}

    def transition(self, new_state: ActionState, note: str = "") -> None:
        if new_state not in _ALLOWED[self.state]:
            raise IllegalTransition(f"{self.state.value} -> {new_state.value} is not allowed")
        self.state = new_state
        self.history.append(self._stamp(new_state, note))

    def reached(self, state: ActionState) -> bool:
        return any(h["state"] == state.value for h in self.history)
