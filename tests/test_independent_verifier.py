"""Independent Verifier tests (spec §Verifier, §26). Deterministic: uses a real local TCP
listener as ground truth so verification does not depend on the Docker range, and asserts the
verifier confirms via an independent path (not the module's own verify()).
"""
from __future__ import annotations

import socket
import threading

import pytest

from redteam.adaptive.campaign import run_campaign
from redteam.adaptive.planner import Objective
from redteam.verify.verifier import IndependentVerifier, Verdict
from redteam.world.model import EntityState, Provenance, ProvenanceKind, WorldModel


@pytest.fixture
def listener():
    """A real TCP server on an ephemeral localhost port; yields the port, then closes."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def serve():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
                c.close()
            except OSError:
                pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    yield port
    stop.set(); t.join(timeout=1); srv.close()


@pytest.fixture
def wm():
    m = WorldModel(":memory:")
    yield m
    m.close()


def _supported_service(wm, port):
    """A service the pipeline reported open+self-verified (state SUPPORTED)."""
    e = wm.observe("service", {"host": "127.0.0.1", "port": port},
                   Provenance(ProvenanceKind.TOOL, "recon.tcp_scan"),
                   attrs={"state": "open"}, state=EntityState.OBSERVED)
    wm.transition(e["id"], EntityState.SUPPORTED,
                  Provenance(ProvenanceKind.TOOL, "recon.tcp_scan#self-verify"))
    return wm.find("service", {"host": "127.0.0.1", "port": port})


def test_verifies_open_service_independently(wm, listener):
    ent = _supported_service(wm, listener)
    v = IndependentVerifier()
    verdict = v.verify_entity(wm, ent)
    assert verdict == Verdict.VERIFIED
    # promoted to VERIFIED with VERIFIER provenance (independent path)
    ent2 = wm.find("service", {"host": "127.0.0.1", "port": listener})
    assert ent2["state"] == "VERIFIED"
    last = wm.history(ent2["id"])[-1]
    assert last["prov"]["source_kind"] == "VERIFIER"


def test_disproves_closed_service(wm):
    # a service claimed open on a port nothing is listening on
    ent = _supported_service(wm, 65533)
    verdict = IndependentVerifier().verify_entity(wm, ent)
    assert verdict == Verdict.NOT_VERIFIED
    assert wm.find("service", {"host": "127.0.0.1", "port": 65533})["state"] == "DISPROVEN"


def test_insufficient_when_no_independent_method(wm):
    ent = wm.observe("finding", {"host": "127.0.0.1", "port": 80, "weakness": "exotic_thing"},
                     Provenance(ProvenanceKind.TOOL, "analysis.weakness_map"),
                     state=EntityState.CANDIDATE)
    assert IndependentVerifier().verify_entity(wm, ent) == Verdict.INSUFFICIENT
    # untouched — no fabricated verdict
    assert wm.find("finding", ent["key"])["state"] == "CANDIDATE"


def test_verifier_does_not_call_module_verify(monkeypatch, wm, listener):
    # independence guard: if the verifier secretly used the analysis module, this would fire
    import redteam.modules.analysis as analysis_mod

    def tripwire(*a, **k):
        raise AssertionError("IndependentVerifier must not call module.verify()")
    monkeypatch.setattr(analysis_mod.AnalysisModule, "verify", tripwire)
    ent = _supported_service(wm, listener)
    assert IndependentVerifier().verify_entity(wm, ent) == Verdict.VERIFIED


def test_model_claim_still_cannot_be_verified_directly(wm, listener):
    # §26: even with a real open port, a MODEL-sourced VERIFIED transition is refused;
    # only the VERIFIER path (independent probe) may promote.
    from redteam.world.model import ProvenanceRequired
    e = wm.observe("service", {"host": "127.0.0.1", "port": listener},
                   Provenance(ProvenanceKind.MODEL, "sec"), state=EntityState.CANDIDATE)
    with pytest.raises(ProvenanceRequired):
        wm.transition(e["id"], EntityState.VERIFIED, Provenance(ProvenanceKind.MODEL, "sec"))


def test_campaign_verify_pass_runs_and_audits():
    rep = run_campaign(Objective("127.0.0.1", max_actions=12))
    assert "verdicts" in rep
    assert rep["audit_chain_valid"] is True
    # verified findings, if any, are a subset of all findings and reached VERIFIED via the verifier
    for f in rep["verified_findings"]:
        assert f["state"] == "VERIFIED"
