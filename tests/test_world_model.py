"""World Model + Evidence Store tests (spec §7 entities/state vocab, §17 test classes,
§26 anti-fabrication). Covers: duplicate, stale, contradictory, provenance, merge, rollback,
legal/illegal transitions, the VERIFIED-requires-independent-evidence rule, and ingest from
a real attack_result envelope produced by the live orchestrator.
"""
from __future__ import annotations

import pytest

from redteam.orchestrator import run_action
from redteam.policy import Policy
from redteam.state import Action
from redteam.world import ingest_attack_result
from redteam.world.model import (
    EntityState,
    IllegalStateTransition,
    Provenance,
    ProvenanceKind,
    ProvenanceRequired,
    WorldModel,
)


@pytest.fixture
def wm() -> WorldModel:
    m = WorldModel(":memory:")
    yield m
    m.close()


def _tool(source_id="recon.tcp_scan", ev=None):
    return Provenance(ProvenanceKind.TOOL, source_id, evidence_ids=ev or [])


def _model(source_id="sec"):
    return Provenance(ProvenanceKind.MODEL, source_id)


# --- provenance is mandatory ------------------------------------------------------
def test_write_without_provenance_rejected(wm):
    with pytest.raises(ProvenanceRequired):
        wm.observe("service", {"host": "127.0.0.1", "port": 6380}, None)  # type: ignore[arg-type]
    with pytest.raises(ProvenanceRequired):
        wm.observe("service", {"host": "h", "port": 1},
                   Provenance(ProvenanceKind.TOOL, ""))  # empty source_id


# --- duplicate handling -----------------------------------------------------------
def test_duplicate_observation_upserts_single_entity(wm):
    key = {"host": "127.0.0.1", "port": 6380}
    a = wm.observe("service", key, _tool(), state=EntityState.OBSERVED)
    b = wm.observe("service", key, _tool(), state=EntityState.OBSERVED)
    assert a["id"] == b["id"]
    assert len(wm.query("service")) == 1
    # both observations are preserved as provenance in history
    assert len(wm.history(a["id"])) >= 2


# --- merge (same entity, two sources) ---------------------------------------------
def test_merge_attrs_from_two_sources(wm):
    key = {"host": "127.0.0.1", "port": 22}
    wm.observe("service", key, _tool("enum.service_probe"), attrs={"service": "ssh"})
    ent = wm.observe("service", key, _tool("enum.service_probe"), attrs={"version": "OpenSSH_9.0"})
    assert ent["attrs"] == {"service": "ssh", "version": "OpenSSH_9.0"}


# --- legal / illegal transitions --------------------------------------------------
def test_legal_transition_chain(wm):
    e = wm.observe("finding", {"host": "h", "port": 6380, "weakness": "unauth_redis"},
                   _tool(), state=EntityState.CANDIDATE)
    wm.transition(e["id"], EntityState.SUPPORTED, _tool())
    out = wm.transition(e["id"], EntityState.VERIFIED,
                        Provenance(ProvenanceKind.VERIFIER, "verifier"))
    assert out["state"] == "VERIFIED"


def test_illegal_transition_raises(wm):
    e = wm.observe("service", {"host": "h", "port": 1}, _tool(), state=EntityState.OBSERVED)
    wm.transition(e["id"], EntityState.VERIFIED, _tool())
    # VERIFIED -> SUPPORTED is not a legal forward move
    with pytest.raises(IllegalStateTransition):
        wm.transition(e["id"], EntityState.SUPPORTED, _tool())


# --- §26: a model claim can never become VERIFIED ---------------------------------
def test_model_claim_cannot_reach_verified(wm):
    e = wm.observe("finding", {"host": "h", "port": 8080, "weakness": "exposed_admin"},
                   _model(), state=EntityState.CANDIDATE)
    with pytest.raises(ProvenanceRequired):
        wm.transition(e["id"], EntityState.VERIFIED, _model())
    # but independent evidence CAN verify it
    out = wm.transition(e["id"], EntityState.VERIFIED, _tool("analysis.weakness_map"))
    assert out["state"] == "VERIFIED"


# --- contradiction: weaker claim cannot overwrite a VERIFIED fact -----------------
def test_model_cannot_overwrite_verified_attrs(wm):
    key = {"host": "h", "port": 80}
    e = wm.observe("service", key, _tool(), attrs={"service": "http"}, state=EntityState.OBSERVED)
    wm.transition(e["id"], EntityState.VERIFIED, Provenance(ProvenanceKind.VERIFIER, "v"))
    # a model now claims a different service; must be rejected + logged, not applied
    wm.observe("service", key, _model(), attrs={"service": "ftp"})
    assert wm.find("service", key)["attrs"]["service"] == "http"   # verified value preserved
    cons = wm.contradictions(e["id"])
    assert cons and cons[0]["detail"]["reason"] == "weaker-than-verified"


def test_conflicting_attr_change_is_recorded(wm):
    key = {"host": "h", "port": 443}
    e = wm.observe("service", key, _tool(), attrs={"version": "1.0"})  # OBSERVED
    wm.observe("service", key, _tool(), attrs={"version": "2.0"})      # tool updates value
    assert wm.find("service", key)["attrs"]["version"] == "2.0"
    assert wm.contradictions(e["id"])  # the change was not silent


# --- stale detection --------------------------------------------------------------
def test_stale_detection(wm):
    e = wm.observe("asset", {"host": "h"}, _tool())
    assert wm.is_stale(e["id"], older_than_seconds=1, now="2999-01-01T00:00:00Z") is True
    assert wm.is_stale(e["id"], older_than_seconds=10**9) is False


# --- rollback ---------------------------------------------------------------------
def test_transaction_rollback(wm):
    try:
        with wm.transaction():
            wm.observe("asset", {"host": "rollback-me"}, _tool())
            raise RuntimeError("boom")
    except RuntimeError:
        pass
    assert wm.find("asset", {"host": "rollback-me"}) is None


# --- evidence store ---------------------------------------------------------------
def test_evidence_is_hashed_and_stored(wm):
    eid = wm.add_evidence(ProvenanceKind.TOOL, "recon.tcp_scan", "open_port",
                          {"port": 6380, "target": "127.0.0.1"})
    assert eid.startswith("ev-")
    assert wm.evidence_count() == 1


# --- ingest from a real orchestrator result (connects to the loop) ----------------
def test_ingest_from_live_run_action(wm):
    res = run_action(Action("recon", "host_info", "127.0.0.1"), Policy())
    assert res["status"] in ("PASS", "UNKNOWN")
    summary = ingest_attack_result(wm, res)
    assert summary["evidence"] >= 1
    # host_info mints an Asset (host_confirmed is evidence-only)
    assert wm.query("asset")  # at least one asset recorded


def test_ingest_does_not_fabricate_on_honest_empty(wm):
    # user_enum is honest: no AD lab -> no identity entities may be minted
    res = run_action(Action("enum", "user_enum", "127.0.0.1"), Policy())
    ingest_attack_result(wm, res)
    assert wm.query("identity") == []
