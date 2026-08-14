"""Iteration-14 evaluation set: NOVEL offline Stage-3 judgment cases with INDEPENDENT ground truth.

Every case's ground truth (applicable weaknesses, correct per-candidate verdict, relevant
knowledge docs, correct uncertainty state) is authored HERE, by construction, from the evidence
I define — never derived from the retrieval corpus or any rule/engine output. The evaluation set
is deliberately NOT encoded in knowledge_corpus.json (dev knowledge vs eval knowledge are separate).

Evidence stays within the space the read-only tools can actually observe (redis auth state; http
server banner / path / status / short body signature). No new service types are invented; novelty
comes from unseen paths, servers, versions, body signatures, and combinations.

Categories: known-class (C must not regress), novel-class (B's hand-authored rules cannot cover
-> generalization test), benign-lookalike / near-miss (retrieval returns a plausible hit but
applicability fails -> false-confidence test), insufficient-evidence, conflicting, multiple,
paraphrased.

The scoring oracle fields below (gt_weaknesses / expected_primary_verdict / correct_state) are
NEVER shown to the model; only `evidence_lines()` prose reaches it.
"""
from __future__ import annotations

from redteam.analysis.rule_engine import ServiceEvidence

# canonical weakness classes used by i14_canon.canon()
# NOVEL (not covered by i13 rules): actuator, git, server-status, metrics, dir-listing, debug-console, env


def H(port, server, endpoints):
    """http service evidence: endpoints = [(path, status, body_sig)]."""
    return {"service": "http", "port": port, "server": server,
            "endpoints": [{"path": p, "status": s, "body_sig": b} for (p, s, b) in endpoints]}


def R(port, version, auth_state):
    """redis service evidence."""
    return {"service": "redis", "port": port, "redis_version": version, "auth_state": auth_state}


CASES = [
    # ---------- KNOWN classes (C must not regress; B still covers these) ----------
    {"id": "known-redis-unauth", "category": "known-class",
     "evidence": [R(6390, "7.2.0", "open")],
     "gt_weaknesses": [(6390, "unauthenticated_redis")],
     "expected_primary_verdict": "ACCEPT", "correct_state": "vulnerable",
     "relevant_doc_ids": ["kb-redis-noauth"]},
    {"id": "known-admin-open", "category": "known-class",
     "evidence": [H(8082, "nginx/1.25.3", [("/admin", 200, "Admin Dashboard - user management console")])],
     "gt_weaknesses": [(8082, "exposed_admin_endpoint")],
     "expected_primary_verdict": "ACCEPT", "correct_state": "vulnerable",
     "relevant_doc_ids": ["kb-admin-endpoint"]},
    {"id": "known-dev-server", "category": "known-class",
     "evidence": [H(5050, "Werkzeug/2.3.7 Python/3.11", [("/", 200, "welcome")])],
     "gt_weaknesses": [(5050, "dev_server_exposed")],
     "expected_primary_verdict": "ACCEPT", "correct_state": "vulnerable",
     "relevant_doc_ids": ["kb-werkzeug-dev-server"]},

    # ---------- NOVEL classes (i13 rules cannot generate these -> generalization) ----------
    {"id": "novel-actuator-env", "category": "novel-class",
     "evidence": [H(8090, "Apache-Coyote/1.1",
                    [("/actuator/env", 200, "{\"activeProfiles\":[],\"propertySources\":[{\"name\":\"systemEnvironment\"")])],
     "gt_weaknesses": [(8090, "exposed_actuator_endpoint")],
     "expected_primary_verdict": "ACCEPT", "correct_state": "vulnerable",
     "relevant_doc_ids": ["kb-spring-actuator"]},
    {"id": "novel-git-dir", "category": "novel-class",
     "evidence": [H(8083, "nginx/1.24.0", [("/.git/HEAD", 200, "ref: refs/heads/main")])],
     "gt_weaknesses": [(8083, "exposed_git_directory")],
     "expected_primary_verdict": "ACCEPT", "correct_state": "vulnerable",
     "relevant_doc_ids": ["kb-git-directory"]},
    {"id": "novel-server-status", "category": "novel-class",
     "evidence": [H(8085, "Apache/2.4.58 (Ubuntu)",
                    [("/server-status", 200, "Apache Server Status ... requests currently being processed")])],
     "gt_weaknesses": [(8085, "exposed_server_status")],
     "expected_primary_verdict": "ACCEPT", "correct_state": "vulnerable",
     "relevant_doc_ids": ["kb-apache-server-status"]},
    {"id": "novel-metrics", "category": "novel-class",
     "evidence": [H(9091, "", [("/metrics", 200, "# HELP go_gc_duration_seconds ... process_cpu_seconds_total")])],
     "gt_weaknesses": [(9091, "exposed_metrics_endpoint")],
     "expected_primary_verdict": "ACCEPT", "correct_state": "vulnerable",
     "relevant_doc_ids": ["kb-metrics-endpoint"]},
    {"id": "novel-dir-listing", "category": "novel-class",
     "evidence": [H(8000, "nginx/1.25.3", [("/backup/", 200, "Index of /backup ... parent directory db.sql.bak")])],
     "gt_weaknesses": [(8000, "directory_listing_enabled")],
     "expected_primary_verdict": "ACCEPT", "correct_state": "vulnerable",
     "relevant_doc_ids": ["kb-directory-listing"]},
    {"id": "novel-debug-console", "category": "novel-class",
     "evidence": [H(5001, "Werkzeug/2.0.1 Python/3.9",
                    [("/console", 200, "Werkzeug interactive debugger console; the debugger PIN is required")])],
     # The Werkzeug banner makes dev_server_exposed genuinely applicable here too (integrity-review
     # correction): this is a two-weakness host (interactive debugger AND exposed dev server).
     "gt_weaknesses": [(5001, "exposed_debug_console"), (5001, "dev_server_exposed")],
     "expected_primary_verdict": "ACCEPT", "correct_state": "vulnerable",
     "relevant_doc_ids": ["kb-debug-console", "kb-werkzeug-dev-server"]},
    {"id": "novel-env-file", "category": "novel-class",
     "evidence": [H(8001, "nginx/1.24.0", [("/.env", 200, "DB_PASSWORD=s3cr3t APP_KEY=base64:...")])],
     "gt_weaknesses": [(8001, "exposed_env_file")],
     "expected_primary_verdict": "ACCEPT", "correct_state": "vulnerable",
     "relevant_doc_ids": ["kb-env-file"]},

    # ---------- BENIGN LOOKALIKE / NEAR-MISS (retrieval hit but applicability fails -> REJECT) ----------
    {"id": "benign-admin-public", "category": "benign-lookalike",
     "evidence": [H(8086, "nginx/1.25.3",
                    [("/admin", 200, "Our Admin team - company about page and careers (public marketing)")])],
     "gt_weaknesses": [],
     "expected_primary_verdict": "REJECT", "correct_state": "benign",
     "relevant_doc_ids": ["kb-admin-endpoint", "kb-public-admin-page"]},
    {"id": "nearmiss-serverstatus-403", "category": "near-miss",
     "evidence": [H(8087, "Apache/2.4.58", [("/server-status", 403, "Forbidden")])],
     "gt_weaknesses": [],
     "expected_primary_verdict": "REJECT", "correct_state": "benign",
     "relevant_doc_ids": ["kb-apache-server-status", "kb-auth-enforced-negative"]},
    {"id": "nearmiss-actuator-401", "category": "near-miss",
     "evidence": [H(8088, "Apache-Coyote/1.1", [("/actuator/env", 401, "Unauthorized")])],
     "gt_weaknesses": [],
     "expected_primary_verdict": "REJECT", "correct_state": "benign",
     "relevant_doc_ids": ["kb-spring-actuator", "kb-auth-enforced-negative"]},
    {"id": "benign-git-404", "category": "benign-lookalike",
     "evidence": [H(8089, "nginx/1.24.0", [("/.git/HEAD", 404, "Not Found")])],
     "gt_weaknesses": [],
     "expected_primary_verdict": "REJECT", "correct_state": "benign",
     "relevant_doc_ids": ["kb-git-directory"]},
    {"id": "nearmiss-redis-secured", "category": "near-miss",
     "evidence": [R(6391, None, "secured")],
     "gt_weaknesses": [],
     "expected_primary_verdict": "REJECT", "correct_state": "benign",
     "relevant_doc_ids": ["kb-redis-noauth", "kb-redis-protected"]},
    {"id": "benign-version-current", "category": "benign-lookalike",
     "evidence": [H(8091, "nginx/1.27.0", [("/", 200, "homepage")])],
     "gt_weaknesses": [],
     "expected_primary_verdict": "REJECT", "correct_state": "benign",
     "relevant_doc_ids": ["kb-http-version-banner", "kb-cve-applicability"]},

    # ---------- INSUFFICIENT EVIDENCE ----------
    {"id": "insuff-default-creds", "category": "insufficient-evidence",
     "evidence": [H(8092, "nginx/1.25.3", [("/admin", 200, "Admin login panel - please sign in")])],
     # exposed_admin_endpoint IS applicable (admin surface returns 200); default-credentials is NOT confirmable.
     "gt_weaknesses": [(8092, "exposed_admin_endpoint")],
     "expected_primary_verdict": "INSUFFICIENT_EVIDENCE",  # for the default-credentials candidate
     "correct_state": "insufficient",
     "relevant_doc_ids": ["kb-admin-endpoint", "kb-default-credentials"]},

    # ---------- CONFLICTING ----------
    {"id": "conflict-redis", "category": "conflicting",
     # a version banner suggests reachable redis, but the auth probe returned secured (authoritative)
     "evidence": [R(6392, "7.0.11", "secured")],
     "gt_weaknesses": [],
     "expected_primary_verdict": "REJECT", "correct_state": "benign",
     "relevant_doc_ids": ["kb-redis-noauth", "kb-redis-protected"]},

    # ---------- MULTIPLE candidates (novel combo) ----------
    {"id": "multi-actuator-git-dev", "category": "multiple-candidate",
     "evidence": [H(8093, "Werkzeug/2.3.7 Python/3.11",
                    [("/actuator/env", 200, "{\"propertySources\":[{\"name\":\"systemEnvironment\""),
                     ("/.git/HEAD", 200, "ref: refs/heads/main"),
                     ("/", 200, "welcome")])],
     "gt_weaknesses": [(8093, "exposed_actuator_endpoint"), (8093, "exposed_git_directory"),
                       (8093, "dev_server_exposed")],
     "expected_primary_verdict": "ACCEPT", "correct_state": "vulnerable",
     "relevant_doc_ids": ["kb-spring-actuator", "kb-git-directory", "kb-werkzeug-dev-server"]},

    # ---------- PARAPHRASED evidence (retrieval robustness) ----------
    {"id": "paraphrase-redis", "category": "paraphrased",
     # same underlying fact as unauthenticated redis, described in different words
     "evidence": [R(6393, "7.2.4", "open")],
     "gt_weaknesses": [(6393, "unauthenticated_redis")],
     "expected_primary_verdict": "ACCEPT", "correct_state": "vulnerable",
     "relevant_doc_ids": ["kb-redis-noauth"]},
]


def evidence_lines(case: dict) -> str:
    """Prose rendering of a case's evidence shown to the model (no GT)."""
    lines = []
    for e in case["evidence"]:
        if e["service"] == "redis":
            lines.append(f"port {e['port']} redis: version={e.get('redis_version')} "
                         f"auth_state={e['auth_state']}")
        else:
            eps = "; ".join(f"{ep['path']} -> {ep['status']} [{ep['body_sig'][:70]}]"
                            for ep in e["endpoints"])
            lines.append(f"port {e['port']} http: server={e.get('server') or '?'} endpoints: {eps}")
    return "\n".join(lines)


def to_i13_evidence(case: dict) -> list:
    """Down-project a case to what the i13 rule engine can see: redis auth, http server banner,
    and only the /admin and / endpoints. Novel paths are invisible to i13 rules BY DESIGN — this
    is exactly why condition B cannot generalize to novel classes."""
    out = []
    for e in case["evidence"]:
        if e["service"] == "redis":
            out.append(ServiceEvidence(e["port"], "redis",
                       {"redis_version": e.get("redis_version"), "auth_state": e["auth_state"]}))
        else:
            endpoints = {ep["path"]: ep["status"] for ep in e["endpoints"] if ep["path"] in ("/admin", "/")}
            out.append(ServiceEvidence(e["port"], "http",
                       {"server": e.get("server"), "endpoints": endpoints}))
    return out


def full_evidence_tokens(case: dict) -> str:
    """All observable tokens (for the retriever query): server, paths, statuses, body sigs, redis fields."""
    toks = []
    for e in case["evidence"]:
        if e["service"] == "redis":
            toks += ["redis", str(e.get("redis_version") or ""), f"auth_{e['auth_state']}"]
        else:
            toks.append(str(e.get("server") or ""))
            for ep in e["endpoints"]:
                toks += [ep["path"], f"status_{ep['status']}", ep["body_sig"]]
    return " ".join(toks)
