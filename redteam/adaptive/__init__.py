"""Adaptive planning (spec §4 Planner, §12 attack-graph-gap-driven selection).

The autonomous counterpart to the static `redteam.planner`: instead of expanding a
pre-written scenario into a fixed action list, it selects the next action from the current
World-Model state and the Tool Registry, runs it under policy, folds the result back into
the World Model, and reassesses — the real plan→policy→execute→observe→update→reassess loop.
"""
from redteam.adaptive.planner import Objective, next_action, step_signature  # noqa: F401
from redteam.adaptive.campaign import run_campaign  # noqa: F401
