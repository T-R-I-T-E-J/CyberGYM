"""Independent Verifier (spec §Verifier row: "independent validation … must not reuse only
the attacker's assertion"; §26 "Do not credit model claims as verified outcomes").

This component confirms world-model facts through a code path that is *separate* from the
modules that produced them. It deliberately re-implements its own minimal probes rather than
calling `module.verify()` — the whole point is independence: a second confirmation by the same
code is not independent verification, only reinforcement (which ingest records as SUPPORTED).

Scope: read-only confirmation of the fact classes the current pipeline produces —
- service reachability (an independent TCP connect), and
- config findings (unauthenticated Redis; exposed HTTP endpoint) via independent probes.

Verdicts:
- VERIFIED     — the independent probe reproduces the claimed observable → promote to VERIFIED
                 (with VERIFIER-kind provenance, which the World Model requires for VERIFIED).
- NOT_VERIFIED — the probe ran but the observable did not hold → transition to DISPROVEN.
- INSUFFICIENT — the verifier has no independent method for this fact, or the probe errored →
                 leave the entity untouched (never fabricate a verdict).

Consequential/Stage-4 verification (privilege/lateral/session/persistence) will add methods
here later; those must remain independent of the offensive tool by construction.
"""
from __future__ import annotations

import socket
from enum import Enum

from redteam.world.model import EntityState, Provenance, ProvenanceKind, WorldModel

_TIMEOUT = 0.6
_READ = 1024


class Verdict(str, Enum):
    VERIFIED = "VERIFIED"
    NOT_VERIFIED = "NOT_VERIFIED"
    INSUFFICIENT = "INSUFFICIENT"


class IndependentVerifier:
    """Confirms world-model facts via independent probes. `verifier_id` labels provenance."""

    def __init__(self, verifier_id: str = "independent-verifier/0.1") -> None:
        self.verifier_id = verifier_id

    # --- independent probes (separate implementation from the modules) ---------------
    @staticmethod
    def _host(target: str) -> str:
        return "127.0.0.1" if target in ("localhost", "::1") else target

    def _tcp_open(self, host: str, port: int) -> bool:
        try:
            with socket.create_connection((host, port), timeout=_TIMEOUT):
                return True
        except OSError:
            return False

    def _redis_unauth(self, host: str, port: int) -> bool | None:
        """True if INFO returns server data with no auth; False if secured; None if unreachable."""
        try:
            with socket.create_connection((host, port), timeout=_TIMEOUT) as s:
                s.sendall(b"PING\r\n")
                data = s.recv(_READ).decode("latin-1", "replace")
        except OSError:
            return None
        if "NOAUTH" in data or "operation not permitted" in data.lower():
            return False
        return "+PONG" in data or "redis_version" in data

    def _http_endpoint_present(self, host: str, port: int, path: str) -> bool | None:
        try:
            with socket.create_connection((host, port), timeout=_TIMEOUT) as s:
                s.sendall(f"GET {path} HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
                data = s.recv(_READ).decode("latin-1", "replace")
        except OSError:
            return None
        first = data.split("\r\n", 1)[0] if data else ""
        parts = first.split()
        if len(parts) >= 2 and parts[1].isdigit():
            return int(parts[1]) in (200, 301, 302, 401, 403)
        return None

    # --- verification of a single entity ---------------------------------------------
    def verify_entity(self, wm: WorldModel, entity: dict, *, promote: bool = True) -> Verdict:
        """Independently verify one world-model entity; optionally apply the state change."""
        etype, key, attrs = entity["etype"], entity["key"], entity["attrs"]
        host = self._host(key.get("host", "")) if key.get("host") else None

        held: bool | None
        if etype == "service" and key.get("port") is not None:
            held = self._tcp_open(host, int(key["port"]))
        elif etype == "finding" and key.get("weakness") == "unauthenticated_redis":
            held = self._redis_unauth(host, int(key["port"]))
        elif etype == "finding" and key.get("weakness") in ("exposed_admin_endpoint",):
            held = self._http_endpoint_present(host, int(key["port"]), "/admin")
        elif etype == "finding" and key.get("weakness") in ("dev_server_exposed",):
            held = self._http_endpoint_present(host, int(key["port"]), "/")
        else:
            return Verdict.INSUFFICIENT   # no independent method for this fact

        if held is None:
            return Verdict.INSUFFICIENT   # probe could not run; never guess
        prov = Provenance(ProvenanceKind.VERIFIER, self.verifier_id,
                          note=f"independent probe of {etype}:{key}")
        if held:
            if promote and EntityState(entity["state"]) != EntityState.VERIFIED:
                wm.transition(entity["id"], EntityState.VERIFIED, prov)
            return Verdict.VERIFIED
        else:
            if promote and EntityState.DISPROVEN in _forward(entity["state"]):
                wm.transition(entity["id"], EntityState.DISPROVEN, prov)
            return Verdict.NOT_VERIFIED

    def verify_world(self, wm: WorldModel) -> dict:
        """Verify all not-yet-VERIFIED services and findings. Returns verdict counts."""
        counts = {v.value: 0 for v in Verdict}
        targets = [e for e in (wm.query("service") + wm.query("finding"))
                   if e["state"] not in (EntityState.VERIFIED.value, EntityState.DISPROVEN.value)]
        for e in targets:
            counts[self.verify_entity(wm, e).value] += 1
        return counts


def _forward(state: str) -> set:
    from redteam.world.model import _ALLOWED, EntityState as ES
    return _ALLOWED.get(ES(state), set())
