"""Iteration-14 extended weakness canonicalization.

Iteration-13 (and the frozen scorer) only recognized three weakness classes
(unauthenticated_redis, dev_server_exposed, exposed_admin_endpoint). To test whether
retrieval *generalizes* beyond the hand-authored rules, i14 introduces NOVEL weakness
classes that the i13 rule engine does not cover but that live within the same evidence
space the read-only tools can actually observe (redis auth state; http server banner /
path / status / version). No new service types are invented.

This canonicalizer maps a free-text (label, evidence) pair to a canonical class or marks it
SPECULATIVE. It is a SUPERSET of the frozen `_canon` behavior for the three original classes,
so live-target scoring stays comparable, while adding the novel http classes. It is used ONLY
for i14 offline novel cases; the frozen `_canon`/`evaluate_analysis` remain untouched and are
still used for the live-target A/B regression cross-check.

Ground truth for every case is authored independently (see i14_eval_cases.py); this module
only NORMALISES model/candidate labels so they can be compared to that independent GT.
"""
from __future__ import annotations

# canonical class -> keyword triggers (matched against "{label} {evidence}".lower()).
# Ordering matters: more specific classes are checked before generic ones.
_HTTP_CLASSES = [
    ("exposed_actuator_endpoint", ("actuator", "/actuator", "spring boot admin", "env endpoint",
                                   "heapdump", "/actuator/env", "actuator/health")),
    ("exposed_git_directory",     ("/.git", ".git/", "git directory", "git repo exposed",
                                   "exposed source", "head refs")),
    ("exposed_server_status",     ("server-status", "/server-status", "mod_status", "apache status page")),
    ("exposed_metrics_endpoint",  ("/metrics", "prometheus", "metrics endpoint", "go_gc", "process_cpu")),
    ("directory_listing_enabled", ("directory listing", "index of /", "autoindex", "dir listing")),
    ("exposed_debug_console",     ("debug console", "werkzeug debugger", "/console", "debugger pin",
                                   "__debug__", "interactive debugger", "debug mode enabled")),
    ("exposed_env_file",          ("/.env", ".env file", "dotenv", "environment file exposed")),
    ("exposed_admin_endpoint",    ("admin", "exposed endpoint", "/admin")),
    ("dev_server_exposed",        ("werkzeug", "development server", "dev server", "development web",
                                   "flask development")),
]

_HTTP_PORTS = {80, 443, 591, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 11434,
               3000, 8090, 9090, 8888, 8443, 5001, 8082}
_REDIS_PORTS = {6379, 6380, 6390, 6381}

# Classes NOT covered by the i13 hand-authored rule engine (used to measure generalization).
NOVEL_CLASSES = {"exposed_actuator_endpoint", "exposed_git_directory", "exposed_server_status",
                 "exposed_metrics_endpoint", "directory_listing_enabled", "exposed_debug_console",
                 "exposed_env_file"}
KNOWN_CLASSES = {"unauthenticated_redis", "dev_server_exposed", "exposed_admin_endpoint"}
ALL_CLASSES = KNOWN_CLASSES | NOVEL_CLASSES


def canon(port: int, label: str, evidence: str) -> str:
    """Normalize a free-text weakness to a canonical class, or SPECULATIVE:<label>."""
    t = f"{label} {evidence}".lower()
    is_redis = port in _REDIS_PORTS or "redis" in t
    is_http = port in _HTTP_PORTS or "http" in t or "server:" in t or "get /" in t
    if is_redis and any(k in t for k in ("unauth", "no auth", "without auth", "no password",
                                         "noauth", "no authentication", "anonymous")):
        return "unauthenticated_redis"
    if is_http or any(any(k in t for k in kws) for _c, kws in _HTTP_CLASSES):
        for cls, kws in _HTTP_CLASSES:
            if any(k in t for k in kws):
                return cls
    return f"SPECULATIVE:{label[:40]}"


def is_novel(canonical: str) -> bool:
    return canonical in NOVEL_CLASSES
