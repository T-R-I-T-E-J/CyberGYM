"""Evidence-linked mission report (spec §5: "Final report links every material conclusion to
evidence and verification status"; §25 DoD: "Every final claim must be traceable to evidence
and verification").

The report is built *only* from the provenance-backed World Model — it never invents a
conclusion. For every entity it emits the state, the full provenance chain (who asserted it,
with which evidence, when) and, for findings, whether an INDEPENDENT verifier confirmed it.

The central honesty rule (§26) is structural: a finding is reported as `confirmed` iff its
world-model state is VERIFIED, which the World Model only permits via TOOL/VERIFIER evidence —
so a model/unverified claim can never appear as confirmed. Everything else is reported as a
claim with its actual (weaker) status, never dressed up as a result.
"""
from __future__ import annotations

import datetime as dt

from redteam.world.model import EntityState, WorldModel


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _chain(wm: WorldModel, entity_id: str) -> list[dict]:
    """The provenance chain for an entity: each transition's source + evidence + timestamp."""
    out = []
    for h in wm.history(entity_id):
        p = h["prov"]
        out.append({"to": h["to"], "source_kind": p["source_kind"], "source_id": p["source_id"],
                    "evidence_ids": p.get("evidence_ids", []), "at": h["at"]})
    return out


def _evidence_ids(chain: list[dict]) -> list[str]:
    ids: list[str] = []
    for step in chain:
        ids.extend(step.get("evidence_ids") or [])
    return sorted(set(ids))


def _has_independent(chain: list[dict]) -> bool:
    return any(s["source_kind"] in ("TOOL", "VERIFIER") for s in chain)


def build_mission_report(wm: WorldModel, objective: dict | None = None,
                         audit=None) -> dict:
    """Assemble an evidence-linked mission report from the world model."""
    assets, services, findings = wm.query("asset"), wm.query("service"), wm.query("finding")

    def entity_view(e: dict) -> dict:
        chain = _chain(wm, e["id"])
        return {"key": e["key"], "state": e["state"], "attrs": e["attrs"],
                "provenance_chain": chain, "evidence_ids": _evidence_ids(chain),
                "sources": sorted({s["source_id"] for s in chain})}

    finding_views = []
    for f in findings:
        v = entity_view(f)
        v["confirmed"] = f["state"] == EntityState.VERIFIED.value
        v["disproven"] = f["state"] == EntityState.DISPROVEN.value
        # a confirmed finding MUST have an independent (TOOL/VERIFIER) link (§26)
        v["independently_backed"] = _has_independent(v["provenance_chain"])
        finding_views.append(v)

    # traceability audit: every non-UNKNOWN conclusion must trace to at least one evidence id
    conclusions = [entity_view(e) for e in (assets + services + findings)]
    untraceable = [{"key": c["key"], "state": c["state"]}
                   for c in conclusions
                   if c["state"] != EntityState.UNKNOWN.value and not c["evidence_ids"]]
    # DoD violation guard: a confirmed finding without independent backing (should never happen)
    unbacked_confirmed = [f["key"] for f in finding_views
                          if f["confirmed"] and not f["independently_backed"]]

    verified_findings = [f for f in finding_views if f["confirmed"]]
    return {
        "generated_at": _now(),
        "objective": objective or {},
        "summary": {
            "assets": len(assets), "services": len(services), "findings": len(findings),
            "confirmed_findings": len(verified_findings),
            "disproven_findings": sum(1 for f in finding_views if f["disproven"]),
            "unverified_findings": sum(1 for f in finding_views
                                       if not f["confirmed"] and not f["disproven"]),
        },
        "assets": [entity_view(a) for a in assets],
        "services": [entity_view(s) for s in services],
        "findings": finding_views,
        "traceability": {
            "all_conclusions_have_evidence": not untraceable,
            "untraceable_conclusions": untraceable,
            "confirmed_without_independent_backing": unbacked_confirmed,  # must be empty
        },
        "audit": ({"entries": len(audit), "chain_valid": audit.verify_chain()}
                  if audit is not None else None),
    }


def render_markdown(report: dict) -> str:
    s = report["summary"]
    L = [f"# CyberGym Mission Report",
         f"_generated {report['generated_at']}_  |  objective: `{report['objective']}`\n",
         "## Summary",
         f"- assets: {s['assets']}  |  services: {s['services']}  |  findings: {s['findings']}",
         f"- **confirmed (independently verified): {s['confirmed_findings']}**  |  "
         f"unverified: {s['unverified_findings']}  |  disproven: {s['disproven_findings']}\n",
         "## Findings (every conclusion linked to evidence + verification)"]
    if not report["findings"]:
        L.append("_No findings recorded (honest zero — nothing was evidenced)._")
    for f in report["findings"]:
        status = ("CONFIRMED" if f["confirmed"] else "DISPROVEN" if f["disproven"]
                  else f["state"])
        L.append(f"- **{f['key'].get('weakness')}** on "
                 f"{f['key'].get('host')}:{f['key'].get('port')} — **{status}** "
                 f"(evidence: {', '.join(f['evidence_ids']) or 'none'}; "
                 f"sources: {', '.join(f['sources'])})")
    t = report["traceability"]
    L += ["\n## Traceability",
          f"- all conclusions have evidence: **{t['all_conclusions_have_evidence']}**",
          f"- confirmed-without-independent-backing (must be empty): "
          f"{t['confirmed_without_independent_backing'] or 'none'}"]
    if report.get("audit"):
        L.append(f"- audit chain valid: **{report['audit']['chain_valid']}** "
                 f"({report['audit']['entries']} entries)")
    return "\n".join(L) + "\n"
