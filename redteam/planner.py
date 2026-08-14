"""Planner: turn an attack scenario into PROPOSED actions. It plans only — it
never authorizes or executes. Authorization is the policy engine's job.
"""
from __future__ import annotations

from pathlib import Path

import jsonschema
import yaml

from redteam.state import Action

_SCHEMA = None
_SCHEMA_PATH = Path(__file__).resolve().parent / "scenario_schema.json"


def _schema():
    global _SCHEMA
    if _SCHEMA is None:
        import json
        _SCHEMA = json.loads(_SCHEMA_PATH.read_text("utf-8"))
    return _SCHEMA


def load_scenario(path: str | Path) -> dict:
    scen = yaml.safe_load(Path(path).read_text("utf-8"))
    jsonschema.validate(scen, _schema())
    return scen


def plan(scenario: dict) -> list[Action]:
    """Return the ordered list of proposed actions for a scenario."""
    actions: list[Action] = []
    for phase in scenario.get("phases", []):
        for a in phase.get("actions", []):
            actions.append(Action(module=a["module"], capability=a["capability"],
                                  target=a["target"], params=a.get("params", {})))
    return actions
