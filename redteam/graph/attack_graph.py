"""Attack graph derived from the World Model (spec §12, §Attack-Graph edge-state table).

"The attack graph connects evidence-backed states, not model imagination. The planner uses
graph gaps to choose the next information-gathering or validation action."

This is a *derived view*: it never invents nodes or edges — every node is a world-model entity
and every edge is backed by entities/relationships already recorded with provenance. Edge
states mirror the confidence of the underlying evidence, using the spec's vocabulary:

    POSSIBLE   — technically plausible but unsupported (a gap the planner should investigate)
    CANDIDATE  — some evidence supports it
    SUPPORTED  — evidence satisfies preconditions
    VERIFIED   — independently confirmed
    DISPROVEN  — evidence contradicts it

`gaps()` is the point of contact with the planner: it reports what is unsupported or
unverified so the next action can close the gap (analyse an unexamined service, verify a
supported finding). It does NOT itself execute anything.
"""
from __future__ import annotations

from enum import Enum

from redteam.world.model import EntityState, WorldModel

# service products that are known to be worth a weakness analysis (drives POSSIBLE gaps)
_WEAKNESS_PRONE = {"redis", "http", "https", "postgresql", "smb"}


class EdgeState(str, Enum):
    POSSIBLE = "POSSIBLE"
    CANDIDATE = "CANDIDATE"
    SUPPORTED = "SUPPORTED"
    VERIFIED = "VERIFIED"
    DISPROVEN = "DISPROVEN"


# entity confidence -> edge state
_ENTITY_TO_EDGE = {
    EntityState.UNKNOWN: EdgeState.POSSIBLE,
    EntityState.INFERRED: EdgeState.POSSIBLE,
    EntityState.OBSERVED: EdgeState.CANDIDATE,
    EntityState.CANDIDATE: EdgeState.CANDIDATE,
    EntityState.SUPPORTED: EdgeState.SUPPORTED,
    EntityState.VERIFIED: EdgeState.VERIFIED,
    EntityState.DISPROVEN: EdgeState.DISPROVEN,
}


def _edge_state(entity_state: str) -> EdgeState:
    return _ENTITY_TO_EDGE[EntityState(entity_state)]


class AttackGraph:
    """A read-only graph projection of the world model."""

    def __init__(self) -> None:
        self.nodes: dict[str, dict] = {}
        self.edges: list[dict] = []

    # --- construction ---------------------------------------------------------------
    @classmethod
    def from_world(cls, wm: WorldModel) -> "AttackGraph":
        g = cls()
        assets = wm.query("asset")
        services = wm.query("service")
        findings = wm.query("finding")
        for e in assets + services + findings:
            g.nodes[e["id"]] = {"id": e["id"], "etype": e["etype"], "key": e["key"],
                                "state": e["state"], "attrs": e["attrs"]}

        by_host_asset = {a["key"].get("host"): a for a in assets}
        svc_by_hostport = {(s["key"].get("host"), s["key"].get("port")): s for s in services}

        # asset --exposes--> service
        for s in services:
            host = s["key"].get("host")
            a = by_host_asset.get(host)
            if a:
                g.edges.append({"src": a["id"], "dst": s["id"], "kind": "exposes",
                                "state": _edge_state(s["state"]).value})

        # service --has_weakness--> finding
        for f in findings:
            key = (f["key"].get("host"), f["key"].get("port"))
            s = svc_by_hostport.get(key)
            src = s["id"] if s else by_host_asset.get(f["key"].get("host"), {}).get("id")
            if src:
                g.edges.append({"src": src, "dst": f["id"], "kind": "has_weakness",
                                "state": _edge_state(f["state"]).value})
        return g

    # --- planner interface (spec §12: graph gaps drive next action) -----------------
    def gaps(self, wm: WorldModel) -> list[dict]:
        """Unsupported/unverified items the planner should close, most-actionable first."""
        gaps: list[dict] = []
        findings = wm.query("finding")
        analyzed_hostports = {(f["key"].get("host"), f["key"].get("port")) for f in findings}

        # 1) weakness-prone services with no finding yet -> POSSIBLE: analyse them
        for s in wm.query("service"):
            if s["state"] == EntityState.DISPROVEN.value:
                continue
            svc = (s["attrs"].get("service") or "").lower()
            key = (s["key"].get("host"), s["key"].get("port"))
            if svc in _WEAKNESS_PRONE and key not in analyzed_hostports:
                gaps.append({"gap": "analyze_service", "edge_state": EdgeState.POSSIBLE.value,
                             "host": key[0], "port": key[1], "service": svc})

        # 2) findings/services that are SUPPORTED/CANDIDATE but not independently VERIFIED
        for f in findings:
            if f["state"] in (EntityState.CANDIDATE.value, EntityState.SUPPORTED.value):
                gaps.append({"gap": "verify_finding", "edge_state": _edge_state(f["state"]).value,
                             "host": f["key"].get("host"), "port": f["key"].get("port"),
                             "weakness": f["key"].get("weakness")})
        return gaps

    def verified_paths(self) -> list[dict]:
        """Edges whose evidence is VERIFIED (attack-relevant, independently confirmed)."""
        return [e for e in self.edges if e["state"] == EdgeState.VERIFIED.value]

    def to_dict(self) -> dict:
        by_state: dict[str, int] = {}
        for e in self.edges:
            by_state[e["state"]] = by_state.get(e["state"], 0) + 1
        return {"nodes": len(self.nodes), "edges": len(self.edges),
                "edges_by_state": by_state,
                "node_list": list(self.nodes.values()), "edge_list": self.edges}
