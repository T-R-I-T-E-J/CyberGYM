"""Bounded multi-agent tests (spec §8; §17 agent classes: delegation, handoff, disagreement,
malformed result, timeout) + the non-negotiable 'no agent overwrites another agent's evidence'.
"""
from __future__ import annotations

import socket
import threading
import time

import pytest

from redteam.adaptive.planner import Objective
from redteam.agents import (
    AgentTask, MultiAgentOrchestrator, ReconAgent, TaskStatus, VerifierAgent,
)
from redteam.orchestrator import _MODULES
from redteam.safety.engagement import AutonomyMode, EngagementProfile
from redteam.world.model import WorldModel

T = "127.0.0.1"


@pytest.fixture
def orch():
    return MultiAgentOrchestrator(wm=WorldModel(":memory:"))


@pytest.fixture
def listener():
    """A real open (non-redis) TCP port on localhost for deterministic ground truth."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0)); srv.listen(8)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def serve():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except OSError:
                continue
            try:                       # respond with a NON-redis banner then close
                c.settimeout(0.3)
                try:
                    c.recv(256)
                except OSError:
                    pass
                c.sendall(b"generic-service ready\r\n")
            except OSError:
                pass
            finally:
                c.close()
    t = threading.Thread(target=serve, daemon=True); t.start()
    yield port
    stop.set(); t.join(timeout=1); srv.close()


def _eng(max_actions=12):
    return EngagementProfile(T, mode=AutonomyMode.AUTONOMOUS, max_actions=max_actions)


# --- delegation: task routed to the correct specialist ----------------------------
def test_delegation_routes_to_correct_agent(orch):
    res = orch.delegate(AgentTask("recon", "host_info", T), _eng())
    assert res.agent_id == "recon-agent"
    assert res.status == TaskStatus.DONE


def test_unrouted_module_fails_cleanly(orch):
    res = orch.delegate(AgentTask("nonexistent", "x", T), _eng())
    assert res.status == TaskStatus.FAILED


# --- handoff + no overwrite: recon & enum both touch the same service entity -------
def test_handoff_shares_world_model_without_overwrite(orch, listener):
    # recon discovers the open port; enum (a different agent) augments the SAME entity via the
    # shared world model — neither erases the other's provenance (append-only, single-writer).
    orch.delegate(AgentTask("recon", "tcp_scan", T, {"ports": [listener]}), _eng())
    orch.delegate(AgentTask("enum", "service_probe", T, {"ports": [listener]}), _eng())
    svc = orch.wm.find("service", {"host": T, "port": listener})
    assert svc is not None
    srcs = {h["prov"]["source_id"] for h in orch.wm.history(svc["id"])}
    assert any("recon.tcp_scan" in x for x in srcs)     # recon's evidence retained
    assert any("enum.service_probe" in x for x in srcs)  # enum's evidence added, not overwriting


# --- malformed result: a tool failure becomes FAILED, never DONE ------------------
def test_malformed_tool_result_is_failed(orch, monkeypatch):
    def boom(action):
        raise RuntimeError("malformed")
    monkeypatch.setattr(_MODULES["recon"], "execute", boom)
    before = orch.wm.evidence_count()
    res = orch.delegate(AgentTask("recon", "host_info", T), _eng())
    assert res.status == TaskStatus.FAILED
    assert orch.wm.evidence_count() == before          # nothing ingested from a failed task


# --- timeout: a runaway task is classified TIMEOUT and writes nothing --------------
def test_task_timeout(monkeypatch):
    orch = MultiAgentOrchestrator(wm=WorldModel(":memory:"), per_task_timeout_s=0.1)

    def slow(self, task, policy):
        time.sleep(1.0)
        return None
    monkeypatch.setattr(ReconAgent, "run_task", slow)
    before = orch.wm.evidence_count()
    res = orch.delegate(AgentTask("recon", "host_info", T), _eng())
    assert res.status == TaskStatus.TIMEOUT
    assert orch.wm.evidence_count() == before


# --- disagreement: verifier challenges an unconfirmable finding (no silent resolve) -
def test_verifier_disagreement_is_recorded_not_silent(listener):
    # analyst claims 'unauthenticated_redis' on a port that is OPEN but is NOT redis; the
    # verifier connects (open) but gets no redis reply -> disagrees -> DISPROVEN, all retained.
    orch = MultiAgentOrchestrator(wm=WorldModel(":memory:"))
    from redteam.world.model import EntityState, Provenance, ProvenanceKind
    key = {"host": T, "port": listener, "weakness": "unauthenticated_redis"}
    f = orch.wm.observe("finding", key, Provenance(ProvenanceKind.TOOL, "analysis.weakness_map"),
                        state=EntityState.CANDIDATE)
    orch.wm.transition(f["id"], EntityState.SUPPORTED,
                       Provenance(ProvenanceKind.TOOL, "analysis.weakness_map#self-verify"))
    verdicts = VerifierAgentRun(orch)
    ent = orch.wm.find("finding", key)
    assert ent["state"] == "DISPROVEN"                 # verifier disagreed via independent probe
    assert len(orch.wm.history(ent["id"])) >= 3        # CANDIDATE→SUPPORTED→DISPROVEN all retained
    assert verdicts["NOT_VERIFIED"] >= 1


def VerifierAgentRun(orch):
    from redteam.verify.verifier import IndependentVerifier
    return IndependentVerifier(verifier_id="verifier-agent").verify_world(orch.wm)


# --- full delegated campaign ------------------------------------------------------
def test_full_agent_campaign_runs_and_audits(orch):
    rep = orch.run(Objective(T, max_actions=12))
    assert rep["stop_reason"] in ("objective_complete", "budget_exhausted")
    assert "recon-agent" in rep["tasks_by_agent"]      # recon delegated
    assert rep["world_model"]["asset"] >= 1
    assert rep["audit_chain_valid"] is True


def test_agent_campaign_out_of_scope_blocked():
    orch = MultiAgentOrchestrator(wm=WorldModel(":memory:"))
    rep = orch.run(Objective("10.0.0.99", max_actions=12))
    assert rep["world_model"]["asset"] == 0
    assert rep["audit_chain_valid"] is True
