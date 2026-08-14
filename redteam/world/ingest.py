"""Ingest an attack_result envelope into the World Model (spec §5 data flow).

This is the seam that connects the existing execution loop to the persistent world state:
`orchestrator.run_action()` already returns a validated `attack_result` envelope whose
`evidence` list is produced by the modules' read-only observations and their `verify()`
re-checks. Here we turn those observations into provenance-backed entities.

Provenance rules honored:
- Every entity/evidence gets provenance sourced from the executing TOOL (`metrics.tool_id`),
  never from a model. Read-only tool observations are independent evidence.
- A module's own `verify()` re-check runs the SAME code path, so it can only raise a fact to
  SUPPORTED ("evidence satisfies preconditions"), never VERIFIED. Only the separate
  `redteam.verify.IndependentVerifier` — a different code path — may promote SUPPORTED→VERIFIED
  (§26; spec §Verifier "must not reuse only the attacker's assertion").
- "Honest / no-fabrication" observations (e.g. identity_state_reported_honestly) are stored
  as evidence only — they must NOT mint fabricated Identity/Share entities.

Only the entity types the current read-only pipeline can actually evidence are minted here
(Asset, Service, Finding); the World Model already supports the full spec entity set, so
adding Identity/Session/Credential later is purely additive.
"""
from __future__ import annotations

from redteam.world.model import EntityState, Provenance, ProvenanceKind, WorldModel

# observations that assert a fact but carry no entity to mint (record as evidence only)
_EVIDENCE_ONLY = {
    "host_info", "domain_state_reported", "share_state_reported",
    "identity_state_reported_honestly", "version_category_reported", "host_confirmed",
}


def _tool_id(result: dict) -> str:
    return (result.get("metrics") or {}).get("tool_id") or result.get("component") or "unknown"


def ingest_attack_result(wm: WorldModel, result: dict, target: str | None = None) -> dict:
    """Fold one attack_result into `wm`. Returns a summary of what was created/updated.

    Idempotent w.r.t. entity identity: re-ingesting the same result reinforces the same
    entities (deterministic ids) rather than duplicating them.
    """
    tool_id = _tool_id(result)
    target = target or (result.get("target") or {}).get("value") or "unknown"
    # A module's own verify() re-check is the SAME code path, so it counts as SUPPORTED
    # ("evidence satisfies preconditions"), NOT VERIFIED. Only the separate IndependentVerifier
    # (redteam/verify) may promote to VERIFIED — this is the §26 rule and resolves the earlier
    # over-claim where self-verify was labelled VERIFIER-kind.
    self_ver_prov = Provenance(ProvenanceKind.TOOL, f"{tool_id}#self-verify", confidence=1.0)

    summary = {"assets": 0, "services": 0, "findings": 0, "evidence": 0, "supported": 0}

    def host_of(ev: dict) -> str:
        return ev.get("host") or ev.get("target") or target

    for ev in result.get("evidence", []):
        obs = ev.get("observation")
        eid = wm.add_evidence(ProvenanceKind.TOOL, tool_id, obs or "unknown", ev)
        summary["evidence"] += 1
        prov = Provenance(ProvenanceKind.TOOL, tool_id, evidence_ids=[eid])

        if obs in _EVIDENCE_ONLY:
            # asset facts from host_info are safe to record as an Asset; the rest are honest
            # "nothing to mint" statements and must not fabricate entities.
            if obs == "host_info" and ev.get("hostname"):
                wm.observe("asset", {"host": ev["hostname"]}, prov,
                           attrs={"hostname": ev["hostname"]}, state=EntityState.OBSERVED)
                summary["assets"] += 1
            continue

        if obs in ("open_port", "verified_open_port"):
            host = host_of(ev)
            wm.observe("asset", {"host": host}, prov, state=EntityState.OBSERVED)
            svc = wm.observe("service", {"host": host, "port": ev["port"]}, prov,
                             attrs={"state": "open"}, state=EntityState.OBSERVED)
            summary["assets"] += 1; summary["services"] += 1
            if obs == "verified_open_port":
                wm.transition(svc["id"], EntityState.SUPPORTED, self_ver_prov)
                summary["supported"] += 1

        elif obs in ("service", "verified_service"):
            host = host_of(ev)
            attrs = {k: ev.get(k) for k in ("service", "version") if ev.get(k) is not None}
            svc = wm.observe("service", {"host": host, "port": ev["port"]}, prov,
                             attrs=attrs, state=EntityState.OBSERVED)
            summary["services"] += 1
            if obs == "verified_service":
                wm.transition(svc["id"], EntityState.SUPPORTED, self_ver_prov)
                summary["supported"] += 1

        elif obs in ("live_host", "verified_live_host"):
            host = host_of(ev)
            a = wm.observe("asset", {"host": host}, prov, attrs={"alive": True},
                           state=EntityState.OBSERVED)
            summary["assets"] += 1
            if obs == "verified_live_host":
                wm.transition(a["id"], EntityState.SUPPORTED, self_ver_prov)
                summary["supported"] += 1

        elif obs in ("weakness", "config_finding", "verified_weakness"):
            host = host_of(ev)
            wk = ev.get("weakness")
            if not wk:
                continue
            key = {"host": host, "port": ev.get("port"), "weakness": wk}
            attrs = {"evidence_field": ev.get("field")}
            # a candidate finding starts at CANDIDATE (evidence supports it, not yet verified)
            f = wm.observe("finding", key, prov, attrs=attrs, state=EntityState.CANDIDATE)
            summary["findings"] += 1
            if obs == "verified_weakness":
                # module self-verify -> SUPPORTED; the IndependentVerifier promotes to VERIFIED
                wm.transition(f["id"], EntityState.SUPPORTED, self_ver_prov)
                summary["supported"] += 1

    return summary
