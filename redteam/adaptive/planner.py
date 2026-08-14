"""Adaptive planner — select the next action from evidence, not from a script (spec §4/§12).

`next_action` is a pure function of (objective, world state, tool registry, what has already
been tried). It fills the next *evidence gap* in a recon→enum→analysis funnel:

  1. host_info      — nothing known yet about the host
  2. tcp_scan       — no ports discovered yet
  3. service_probe  — open ports exist in the world model but their services are unidentified
  4. weakness_map   — services are known but not yet analyzed for weaknesses
  5. stop           — the funnel is complete, OR earlier evidence makes further work wasted
                      (e.g. tcp_scan found no open ports → do NOT probe/analyze nothing)

This is genuinely world-state-driven, not a fixed list:
- steps 3–4 only fire when the world model actually contains the prerequisite evidence, so a
  host with no open ports terminates early (spec metric: minimize wasted actions);
- step 4 is driven by ATTACK-GRAPH GAPS (spec §12): it analyses only when the graph reports a
  weakness-prone service that has not yet been analysed;
- the ports handed to steps 3–4 are the ports *discovered* and stored in the world model,
  never hard-coded;
- a step that has already been tried (or that has failed too many times) is skipped, so the
  loop cannot spin (no-op avoidance / failure adaptation, spec §20).

The planner proposes; it never authorizes or executes — the policy engine and orchestrator
do that, exactly as with the static planner.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from redteam.state import Action
from redteam.tools.registry import ToolRegistry
from redteam.world.model import WorldModel

_MAX_FAILS = 2  # after this many failures of the same step, give up on it and move on


@dataclass
class Objective:
    """An authorized assessment objective (spec §7 Objective: goal + success criteria)."""
    target: str
    name: str = "assess_host"
    max_actions: int = 12


def step_signature(module: str, capability: str, target: str) -> str:
    return f"{module}.{capability}@{target}"


def _open_ports(wm: WorldModel, target: str) -> list[int]:
    """Ports the world model has actually observed open on the target (evidence-driven)."""
    ports = set()
    for s in wm.query("service"):
        if s["key"].get("host") == target and s["attrs"].get("state") == "open":
            ports.add(int(s["key"]["port"]))
    return sorted(ports)


def _identified_ports(wm: WorldModel, target: str) -> set[int]:
    """Ports whose service has been identified (has a 'service' attribute)."""
    return {int(s["key"]["port"]) for s in wm.query("service")
            if s["key"].get("host") == target and s["attrs"].get("service")}


def next_action(objective: Objective, wm: WorldModel, registry: ToolRegistry,
                history: set[str], failures: dict[str, int] | None = None) -> Action | None:
    """Return the next best action, or None to stop. Pure: performs no side effects."""
    failures = failures or {}
    target = objective.target
    if len([h for h in history]) >= objective.max_actions:
        return None

    def avail(module: str, capability: str) -> bool:
        sig = step_signature(module, capability, target)
        return (sig not in history
                and failures.get(sig, 0) < _MAX_FAILS
                and registry.resolve(module, capability) is not None)

    # 1) establish the host
    if avail("recon", "host_info"):
        return Action("recon", "host_info", target)

    # 2) discover ports — use the BROAD bounded sweep, not tcp_scan's narrow default list
    #    (the e2e range benchmark showed tcp_scan's defaults miss non-standard ports like
    #    8081/2222/6380; service_sweep's fixed common-port list covers them).
    if avail("recon", "service_sweep"):
        return Action("recon", "service_sweep", target)

    open_ports = _open_ports(wm, target)

    # 3) identify services on discovered open ports — only if there ARE unidentified ones
    if open_ports and set(open_ports) - _identified_ports(wm, target) and avail("enum", "service_probe"):
        return Action("enum", "service_probe", target, {"ports": open_ports})

    # 4) analyze — driven by ATTACK-GRAPH GAPS (spec §12): only when the graph reports a
    #    weakness-prone service that has not been analysed yet.
    from redteam.graph.attack_graph import AttackGraph
    gaps = AttackGraph.from_world(wm).gaps(wm)
    if any(g["gap"] == "analyze_service" for g in gaps) and avail("analysis", "weakness_map"):
        return Action("analysis", "weakness_map", target, {"ports": open_ports or None})

    # 5) nothing left worth doing (no open ports, or no weakness-prone services to analyse)
    return None
