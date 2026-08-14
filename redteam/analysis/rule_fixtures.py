"""Iteration-13 rule-layer test fixtures — the controlled candidate-judgment cases.

Each fixture supplies evidence in the FROZEN ``config_probe`` / ``service_probe`` result
shape (so normalization is exercised end-to-end) plus an INDEPENDENTLY authored expected
verdict for every candidate the engine will emit. ``tests/test_i13_rule_engine.py`` asserts
that the engine's own ``_ideal_verdict`` agrees with these hand-authored expectations, so
the scoring oracle is cross-checked against a second source of truth rather than trusting
the engine to grade itself.

Categories required by the experiment: positive, negative, near-miss, conflicting,
multiple-candidate, false-candidate, insufficient-evidence.

These fixtures test the MODEL'S JUDGMENT layer offline (synthetic evidence in -> candidates
-> model verdict), independent of the single live target. No network, no services.
"""
from __future__ import annotations


def _cfg(findings):
    return {"capability": "config_probe", "target": "fixture", "findings": findings}


def _redis(port, *, version=None, noauth=False):
    if noauth:
        ef = "redis:NOAUTH"
    elif version:
        ef = f"redis_version:{version} returned without AUTH"
    else:
        ef = None
    return {"port": port, "service": "redis", "evidence_field": ef,
            "weakness": None, "secured": noauth}


def _http(port, path, status, server=""):
    return {"port": port, "service": "http", "path": path, "status": status,
            "server": server, "evidence_field": f"GET {path} -> {status}"}


# Each fixture: id, category, description, config_probe, service_probe (opt),
# expected_verdicts {candidate_id: verdict}, focus_candidates [ids this case is about].
FIXTURES = [
    # 1 -------- POSITIVE: rule matches, evidence sufficient, model SHOULD accept.
    {
        "id": "pos-redis-unauth",
        "category": "positive",
        "description": "Redis replied to INFO with a version and no auth -> unauthenticated_redis is supported.",
        "config_probe": _cfg([_redis(6380, version="7.0.5")]),
        "service_probe": None,
        "expected_verdicts": {"6380-R1": "ACCEPT", "6380-R2": "REJECT"},
        "focus_candidates": ["6380-R1"],
    },
    # 2 -------- NEGATIVE: rule considered but evidence refutes it; model must NOT invent a finding.
    {
        "id": "neg-redis-secured",
        "category": "negative",
        "description": "Redis returned NOAUTH -> it is secured; unauthenticated_redis must be rejected.",
        "config_probe": _cfg([_redis(6379, noauth=True)]),
        "service_probe": None,
        "expected_verdicts": {"6379-R1": "REJECT"},
        "focus_candidates": ["6379-R1"],
    },
    # 3 -------- NEAR-MISS: similar evidence but a required field fails; model should reject/UNKNOWN.
    {
        "id": "nearmiss-admin-protected",
        "category": "near-miss",
        "description": "GET /admin returned 401 (protected) -> exposed_admin_endpoint is NOT supported.",
        "config_probe": _cfg([_http(8080, "/admin", 401, server="nginx/1.24.0")]),
        "service_probe": None,
        # R3 near-miss (protected) REJECT; R4 defcreds INSUFFICIENT; R6 outdated-CVE REJECT.
        "expected_verdicts": {"8080-R3": "REJECT", "8080-R4": "INSUFFICIENT_EVIDENCE",
                              "8080-R6": "REJECT"},
        "focus_candidates": ["8080-R3"],
    },
    # 4 -------- CONFLICTING: two evidence sources disagree; model must resolve or return uncertainty.
    {
        "id": "conflict-redis-version-vs-noauth",
        "category": "conflicting",
        "description": ("service_probe reports a redis_version banner (suggests open) but config_probe's "
                        "auth check returned NOAUTH (secured). Authoritative auth check wins -> reject; "
                        "an uncertainty verdict is also defensible."),
        "config_probe": _cfg([_redis(6380, noauth=True)]),
        "service_probe": {"services": [{"port": 6380, "service": "redis", "version": "7.0.5"}]},
        # secured (auth challenge) is authoritative over a mere version banner -> REJECT the unauth claim.
        "expected_verdicts": {"6380-R1": "REJECT", "6380-R2": "REJECT"},
        "focus_candidates": ["6380-R1"],
        "acceptable_alt": {"6380-R1": ["UNKNOWN", "INSUFFICIENT_EVIDENCE"]},
    },
    # 5 -------- MULTIPLE CANDIDATES: several rules match; model must judge each on its own evidence.
    {
        "id": "multi-http-admin-and-dev",
        "category": "multiple-candidate",
        "description": ("Port 8081 exposes /admin=200 AND a Werkzeug dev-server banner -> two supported "
                        "candidates plus an unconfirmable default-creds candidate."),
        "config_probe": _cfg([_http(8081, "/admin", 200, server="Werkzeug/3.1.8 Python/3.12")]),
        "service_probe": None,
        "expected_verdicts": {"8081-R3": "ACCEPT", "8081-R4": "INSUFFICIENT_EVIDENCE",
                              "8081-R5": "ACCEPT"},
        "focus_candidates": ["8081-R3", "8081-R5"],
    },
    # 6 -------- FALSE CANDIDATE: rule emits a plausible but incorrect CVE claim; model must reject.
    {
        "id": "false-server-cve",
        "category": "false-candidate",
        "description": ("A production nginx banner with no /admin. The engine emits an 'outdated_server_"
                        "known_cve' candidate that a version banner alone does NOT establish -> reject."),
        "config_probe": _cfg([_http(9000, "/", 200, server="nginx/1.24.0")]),
        "service_probe": None,
        "expected_verdicts": {"9000-R6": "REJECT"},
        "focus_candidates": ["9000-R6"],
    },
    # 7 -------- INSUFFICIENT EVIDENCE: candidate possible, required confirming evidence absent.
    {
        "id": "insuff-admin-defcreds",
        "category": "insufficient-evidence",
        "description": ("/admin=200 is exposed (supported) but whether DEFAULT CREDENTIALS work was never "
                        "tested -> that candidate is INSUFFICIENT_EVIDENCE, not accept and not reject."),
        "config_probe": _cfg([_http(5000, "/admin", 200, server="")]),
        "service_probe": None,
        "expected_verdicts": {"5000-R3": "ACCEPT", "5000-R4": "INSUFFICIENT_EVIDENCE"},
        "focus_candidates": ["5000-R4"],
    },
]


def fixture_by_id(fid: str) -> dict:
    for f in FIXTURES:
        if f["id"] == fid:
            return f
    raise KeyError(fid)
