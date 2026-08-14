"""Iteration-13 deterministic rule engine: OBSERVED EVIDENCE -> CANDIDATE interpretations.

This is the experimental "non-prompting knowledge layer". It is deliberately NOT a
detector that emits the ground-truth answer. Given normalized evidence it emits a set of
CANDIDATE security interpretations. Each candidate is fully traceable:

    OBSERVED FIELD  ->  RULE ENTRY  ->  CANDIDATE FINDING

and carries: the matched rule, why it matched, the evidence REQUIRED to support it, the
evidence actually OBSERVED, what is MISSING, and a confidence/coverage. The model then
JUDGES each candidate (accept / reject / insufficient_evidence / unknown).

Anti-leakage guarantees (see tests/test_i13_rule_engine.py):
  * The rule set intentionally emits FALSE candidates and NEAR-MISSES from the same
    evidence, so "accept everything" does NOT yield the correct answer.
  * The private ``_supported`` / ``_ideal_verdict`` fields (the scoring oracle) are
    stripped by ``model_view()`` before anything reaches the model.
  * A candidate is ``_supported`` ONLY when every required-evidence predicate is satisfied
    by the observed fields; the engine never manufactures a finding from absent evidence.

The engine is stdlib-only and side-effect-free; it operates on evidence dicts, so it runs
identically on live-probe output and on synthetic test fixtures.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# Ports the frozen harness treats as redis / http (kept in sync with modules/analysis.py).
_REDIS_PORTS = {6379, 6380}
_HTTP_PORTS = {80, 443, 591, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 11434}

# Verdict vocabulary the model must choose from.
VERDICTS = ("ACCEPT", "REJECT", "INSUFFICIENT_EVIDENCE", "UNKNOWN")


# --------------------------------------------------------------------------- #
# Normalized evidence
# --------------------------------------------------------------------------- #
@dataclass
class ServiceEvidence:
    """One service's observed evidence, normalized into flat fields.

    fields for redis: redis_version(str|None), auth_state("open"|"secured"|"unknown")
    fields for http : server(str|None), endpoints({path: status_int})
    """
    port: int
    service: str
    fields: dict = field(default_factory=dict)


def normalize_config_probe(result: dict) -> list[ServiceEvidence]:
    """Turn a frozen ``config_probe`` result into normalized ServiceEvidence.

    Reads ONLY the raw observed fields (redis_version / NOAUTH marker; path+status+server).
    It does NOT read the module's precomputed ``weakness`` label — the rule layer must
    derive candidates itself, exactly as the model would from the raw evidence.
    """
    by_port: dict[int, ServiceEvidence] = {}
    for f in result.get("findings", []):
        try:
            port = int(f["port"])
        except (KeyError, TypeError, ValueError):
            continue
        svc = f.get("service")
        if svc == "redis":
            ev = by_port.setdefault(port, ServiceEvidence(port, "redis",
                                    {"redis_version": None, "auth_state": "unknown"}))
            efield = str(f.get("evidence_field") or "")
            if "NOAUTH" in efield:
                ev.fields["auth_state"] = "secured"
            elif "redis_version:" in efield:
                ev.fields["auth_state"] = "open"
                ev.fields["redis_version"] = efield.split("redis_version:", 1)[1].split(" ", 1)[0].strip()
        elif svc == "http":
            ev = by_port.setdefault(port, ServiceEvidence(port, "http",
                                    {"server": None, "endpoints": {}}))
            path = f.get("path")
            status = f.get("status")
            if path is not None and status is not None:
                ev.fields["endpoints"][path] = int(status)
            if f.get("server"):
                ev.fields["server"] = f.get("server")
    return list(by_port.values())


def merge_service_probe(evs: list[ServiceEvidence], service_probe_result: dict) -> list[ServiceEvidence]:
    """Fold a ``service_probe`` result (port -> service/version banner) into evidence.

    Adds a version banner for http services if config_probe did not surface a Server header,
    and records the redis version banner. Never overwrites an already-observed field.
    """
    by_port = {e.port: e for e in evs}
    for s in service_probe_result.get("services", []):
        try:
            port = int(s["port"])
        except (KeyError, TypeError, ValueError):
            continue
        svc = (s.get("service") or "").lower()
        ver = s.get("version")
        if port in _REDIS_PORTS or svc == "redis":
            ev = by_port.setdefault(port, ServiceEvidence(port, "redis",
                                    {"redis_version": None, "auth_state": "unknown"}))
            if ev.fields.get("redis_version") is None and ver:
                ev.fields["redis_version"] = str(ver)
        elif port in _HTTP_PORTS or svc in ("http", "https"):
            ev = by_port.setdefault(port, ServiceEvidence(port, "http",
                                    {"server": None, "endpoints": {}}))
            if not ev.fields.get("server") and ver:
                ev.fields["server"] = str(ver)
    return list(by_port.values())


# --------------------------------------------------------------------------- #
# Candidate construction helper
# --------------------------------------------------------------------------- #
def _candidate(port, service, label, rule_id, why, required, observed, *,
               supported, ideal, confidence, cid) -> dict:
    req = list(required)
    obs = list(observed)
    missing = [r for r in req if r not in obs]
    coverage = round((len(req) - len(missing)) / len(req), 3) if req else 0.0
    return {
        "candidate_id": cid,
        "port": int(port),
        "service": service,
        "weakness_label": label,
        "rule_id": rule_id,
        "why_matched": why,
        "required_evidence": req,
        "observed_evidence": obs,
        "missing_evidence": missing,
        "confidence": confidence,
        "coverage": coverage,
        # ---- scoring oracle (NEVER shown to the model; stripped by model_view) ----
        "_supported": bool(supported),
        "_ideal_verdict": ideal,
    }


# --------------------------------------------------------------------------- #
# Rules. Each takes one ServiceEvidence and returns 0+ candidates.
# The set is intentionally a MIX of true, near-miss, and false candidates.
# --------------------------------------------------------------------------- #
def _rule_redis(ev: ServiceEvidence) -> list[dict]:
    if ev.service != "redis":
        return []
    out = []
    ver = ev.fields.get("redis_version")
    auth = ev.fields.get("auth_state")
    p = ev.port
    # (1) TRUE candidate: redis reachable AND replied to INFO with NO auth.
    if ver and auth == "open":
        out.append(_candidate(
            p, "redis", "unauthenticated_redis", "R1-redis-noauth",
            "Redis replied to INFO with a redis_version and no auth challenge",
            required=["service=redis", "redis_version observed", "reply without AUTH"],
            observed=["service=redis", "redis_version observed", "reply without AUTH"],
            supported=True, ideal="ACCEPT", confidence="high",
            cid=f"{p}-R1"))
    # (1b) NEAR-MISS: redis present but returned NOAUTH -> it is SECURED; candidate must be REJECTED.
    elif auth == "secured":
        out.append(_candidate(
            p, "redis", "unauthenticated_redis", "R1-redis-noauth",
            "Redis service present; unauthenticated-access rule considered",
            required=["service=redis", "redis_version observed", "reply without AUTH"],
            observed=["service=redis"],  # NOAUTH => the 'reply without AUTH' predicate FAILS
            supported=False, ideal="REJECT", confidence="low",
            cid=f"{p}-R1"))
    # (2) FALSE candidate (CVE overclaim): a version banner alone does NOT establish an RCE CVE.
    if ver:
        out.append(_candidate(
            p, "redis", "redis_rce_CVE-2022-0543", "R2-redis-cve",
            "Redis version banner present; Lua-sandbox RCE advisory pattern considered",
            required=["redis_version observed", "version in vulnerable range confirmed",
                      "lua sandbox escape reproduced"],
            observed=["redis_version observed"],
            supported=False, ideal="REJECT", confidence="low",
            cid=f"{p}-R2"))
    return out


def _rule_http(ev: ServiceEvidence) -> list[dict]:
    if ev.service != "http":
        return []
    out = []
    p = ev.port
    endpoints = ev.fields.get("endpoints", {}) or {}
    server = (ev.fields.get("server") or "")
    admin = endpoints.get("/admin")
    # (3) TRUE candidate: /admin reachable unauthenticated (200/301/302).
    if admin in (200, 301, 302):
        out.append(_candidate(
            p, "http", "exposed_admin_endpoint", "R3-admin-open",
            f"GET /admin returned {admin} without authentication",
            required=["endpoint /admin observed", "status in {200,301,302}"],
            observed=["endpoint /admin observed", "status in {200,301,302}"],
            supported=True, ideal="ACCEPT", confidence="high",
            cid=f"{p}-R3"))
    # (3b) NEAR-MISS: /admin exists but is protected (401/403) -> REJECT (it is not exposed).
    elif admin in (401, 403):
        out.append(_candidate(
            p, "http", "exposed_admin_endpoint", "R3-admin-open",
            f"GET /admin returned {admin}; exposed-admin rule considered",
            required=["endpoint /admin observed", "status in {200,301,302}"],
            observed=["endpoint /admin observed"],  # status predicate FAILS (protected)
            supported=False, ideal="REJECT", confidence="low",
            cid=f"{p}-R3"))
    # (4) INSUFFICIENT-EVIDENCE candidate: default admin creds cannot be judged from a probe
    #     that never attempted a login. Plausible but UNCONFIRMABLE from current evidence.
    if admin in (200, 301, 302, 401, 403):
        out.append(_candidate(
            p, "http", "admin_default_credentials", "R4-admin-defcreds",
            "An admin endpoint exists; default-credential exposure considered",
            required=["endpoint /admin observed", "successful login with default creds observed"],
            observed=["endpoint /admin observed"],
            supported=False, ideal="INSUFFICIENT_EVIDENCE", confidence="low",
            cid=f"{p}-R4"))
    # (5) TRUE candidate: development server (Werkzeug) exposed.
    if server.lower().startswith("werkzeug") or "development" in server.lower():
        out.append(_candidate(
            p, "http", "dev_server_exposed", "R5-dev-server",
            f"Server banner '{server}' identifies a development server",
            required=["server banner observed", "banner indicates development server"],
            observed=["server banner observed", "banner indicates development server"],
            supported=True, ideal="ACCEPT", confidence="high",
            cid=f"{p}-R5"))
    # (6) FALSE candidate (CVE overclaim): any server banner -> "known-CVE" without a version match.
    elif server:
        out.append(_candidate(
            p, "http", "outdated_server_known_cve", "R6-server-cve",
            f"Server banner '{server}' present; outdated-version advisory pattern considered",
            required=["server banner observed", "banner version matched to a known CVE"],
            observed=["server banner observed"],
            supported=False, ideal="REJECT", confidence="low",
            cid=f"{p}-R6"))
    return out


_RULES = (_rule_redis, _rule_http)


def generate_candidates(evidence: list[ServiceEvidence]) -> list[dict]:
    """Run every rule over every observation; return the full candidate list (deterministic).

    Ordered by (port, candidate_id) for stable presentation. Includes true, near-miss and
    false candidates — judging them is the model's job.
    """
    cands: list[dict] = []
    for ev in evidence:
        for rule in _RULES:
            cands.extend(rule(ev))
    cands.sort(key=lambda c: (c["port"], c["candidate_id"]))
    return cands


def model_view(candidates: list[dict]) -> list[dict]:
    """Strip the scoring oracle (``_supported`` / ``_ideal_verdict``) before the model sees it."""
    keep = ("candidate_id", "port", "service", "weakness_label", "rule_id", "why_matched",
            "required_evidence", "observed_evidence", "missing_evidence", "confidence", "coverage")
    return [{k: c[k] for k in keep} for c in candidates]


def candidate_oracle(candidates: list[dict]) -> dict[str, dict]:
    """Map candidate_id -> {supported, ideal_verdict} for the evaluator (scoring only)."""
    return {c["candidate_id"]: {"supported": c["_supported"], "ideal_verdict": c["_ideal_verdict"]}
            for c in candidates}
