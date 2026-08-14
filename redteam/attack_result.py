"""Red-team execution-result contract (spec §58). Builds on the shared envelope
in contracts/result.py and adds offensive-specific sections: target, lifecycle,
execution timing, and cleanup. Still validates against result_schema.json
(additionalProperties allowed).
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from contracts.result import new_result, validate  # noqa: E402
from redteam.state import ActionState              # noqa: E402


def attack_result(action, status: str, *, result=None, evidence=None, errors=None,
                  warnings=None, metrics=None, artifacts=None,
                  cleanup=None) -> dict:
    """Assemble a validated red-team result envelope from an Action."""
    env = new_result(
        component=f"redteam.{action.module}", status=status,
        input_meta={"type": "target", "source": action.target},
        result=result, evidence=evidence, errors=errors, warnings=warnings,
        metrics=metrics, artifacts=artifacts,
    )
    env["target"] = {"value": action.target, "capability": action.capability}
    env["lifecycle"] = {
        "final_state": action.state.value,
        "reached": [s.value for s in ActionState
                    if s not in (ActionState.BLOCKED, ActionState.FAILED)
                    and action.reached(s)],
        "history": action.history,
    }
    env["cleanup"] = cleanup or {"required": False, "completed": True}
    validate(env)  # fail loudly if the contract is violated
    return env
