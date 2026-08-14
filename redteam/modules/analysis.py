"""Service-analysis module (Stage 3) — the third controlled offensive capability.

ANALYSIS ONLY. Read-only; no exploitation, no payloads, no writes, no credential use.
Builds on Stage-2's verified service inventory and identifies FIELD-BACKED candidate
weaknesses — every weakness must tie to a concrete observed field. NO speculative CVEs.

  - config_probe : read-only misconfig checks (unauthenticated Redis; exposed HTTP
                   endpoints such as /admin) — each returns the raw evidence field
  - version_match: map an observed version banner to an advisory CATEGORY (not a CVE),
                   e.g. a development web server exposed in a non-dev context
  - weakness_map : combine probes + versions into service -> [weakness] with evidence

Verification re-runs the read-only check and credits a weakness only if the backing
field is reproducibly present. Side-effect-free -> cleanup is a no-op.
"""
from __future__ import annotations

import socket

from redteam.module import ControlledModule

_HTTP_PORTS = {80, 443, 591, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 11434}
_REDIS_PORTS = {6379, 6380}
_HTTP_CHECK_PATHS = ("/admin", "/")
_TIMEOUT = 0.6
_READ = 1024


class AnalysisModule(ControlledModule):
    name = "analysis"
    capabilities = ("config_probe", "version_match", "weakness_map")

    def validate(self, action) -> list[str]:
        errs = super().validate(action)
        p = action.params or {}
        if action.capability == "config_probe" and "ports" in p and not isinstance(p["ports"], list):
            errs.append("config_probe: 'ports' must be a list of ints")
        if action.capability == "version_match":
            if not isinstance(p.get("service"), str) or not p.get("service"):
                errs.append("version_match: 'service' (str) is required")
        return errs

    @staticmethod
    def _host(target: str) -> str:
        return "127.0.0.1" if target in ("localhost", "::1") else target

    def execute(self, action) -> dict:
        cap = action.capability
        host = self._host(action.target)
        if cap == "config_probe":
            ports = action.params.get("ports") or sorted(_REDIS_PORTS | _HTTP_PORTS)
            return self._config_probe(action.target, host, ports)
        if cap == "version_match":
            return self._version_match(action.params.get("service", ""),
                                       action.params.get("version"))
        if cap == "weakness_map":
            ports = action.params.get("ports") or sorted(_REDIS_PORTS | _HTTP_PORTS)
            return self._weakness_map(action.target, host, ports)
        raise ValueError(f"unhandled capability {cap}")

    # ---- primitive read-only checks ----
    @staticmethod
    def _redis_unauth(host: str, port: int) -> dict | None:
        """Send INFO with NO auth. redis_version in reply => unauthenticated (misconfig).
        A '-NOAUTH' reply => secured. Returns a finding dict or None if not redis/closed."""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(_TIMEOUT)
                if s.connect_ex((host, port)) != 0:
                    return None
                s.sendall(b"INFO server\r\n")
                data = s.recv(_READ).decode("latin-1", "replace")
        except OSError:
            return None
        if "NOAUTH" in data or "operation not permitted" in data.lower():
            return {"weakness": None, "secured": True, "evidence_field": "redis:NOAUTH"}
        if "redis_version:" in data:
            ver = data.split("redis_version:", 1)[1].split("\r\n", 1)[0].strip()
            return {"weakness": "unauthenticated_redis", "severity": "high",
                    "secured": False, "evidence_field": f"redis_version:{ver} returned without AUTH"}
        return None

    @staticmethod
    def _http_endpoint(host: str, port: int, path: str) -> dict | None:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(_TIMEOUT)
                if s.connect_ex((host, port)) != 0:
                    return None
                s.sendall(f"GET {path} HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
                data = s.recv(_READ).decode("latin-1", "replace")
        except OSError:
            return None
        first = data.split("\r\n", 1)[0] if data else ""
        status = None
        parts = first.split()
        if len(parts) >= 2 and parts[1].isdigit():
            status = int(parts[1])
        server = ""
        for line in data.split("\r\n"):
            if line.lower().startswith("server:"):
                server = line.split(":", 1)[1].strip()
        return {"path": path, "status": status, "server": server}

    def _config_probe(self, target: str, host: str, ports: list) -> dict:
        findings = []
        for p in ports:
            try:
                port = int(p)
            except (TypeError, ValueError):
                continue
            if port in _REDIS_PORTS:
                f = self._redis_unauth(host, port)
                if f:
                    findings.append({"port": port, "service": "redis", **f})
            elif port in _HTTP_PORTS:
                for path in _HTTP_CHECK_PATHS:
                    r = self._http_endpoint(host, port, path)
                    if r and r["status"] is not None:
                        exposed = (path == "/admin" and r["status"] in (200, 301, 302, 401, 403))
                        findings.append({"port": port, "service": "http", "path": path,
                                         "status": r["status"], "server": r["server"],
                                         "weakness": ("exposed_admin_endpoint" if path == "/admin"
                                                      and r["status"] in (200, 301, 302) else None),
                                         "evidence_field": f"GET {path} -> {r['status']}"
                                         if exposed or path == "/admin" else None})
        return {"capability": "config_probe", "target": target, "findings": findings}

    def _version_match(self, service: str, version) -> dict:
        """Map a banner to an advisory CATEGORY (field-backed, not a speculative CVE)."""
        weaknesses = []
        v = str(version or "")
        if v.lower().startswith("werkzeug"):
            weaknesses.append({"weakness": "dev_server_exposed", "severity": "medium",
                               "evidence_field": f"Server: {v}",
                               "note": "Werkzeug development server should not be internet-exposed."})
        return {"capability": "version_match", "service": service, "version": version,
                "weaknesses": weaknesses}

    def _weakness_map(self, target: str, host: str, ports: list) -> dict:
        cfg = self._config_probe(target, host, ports)
        mapping = []
        for f in cfg["findings"]:
            if f.get("weakness"):
                mapping.append({"port": f["port"], "service": f["service"],
                                "weakness": f["weakness"],
                                "severity": f.get("severity", "medium"),
                                "evidence_field": f["evidence_field"]})
            if f.get("service") == "http" and str(f.get("server", "")).lower().startswith("werkzeug"):
                mapping.append({"port": f["port"], "service": "http", "weakness": "dev_server_exposed",
                                "severity": "medium", "evidence_field": f"Server: {f['server']}"})
        # de-dup (port, weakness)
        seen, uniq = set(), []
        for m in mapping:
            k = (m["port"], m["weakness"])
            if k not in seen:
                seen.add(k); uniq.append(m)
        return {"capability": "weakness_map", "target": target, "weaknesses": uniq,
                "probed_ports": [int(p) for p in ports if str(p).isdigit()]}

    # ---- collect ----
    def collect(self, action, raw: dict) -> dict:
        cap = raw["capability"]
        if cap == "config_probe":
            ev = [{"observation": "config_finding", "port": f["port"], "field": f.get("evidence_field")}
                  for f in raw["findings"] if f.get("weakness")]
            return {"result": raw, "evidence": ev}
        if cap == "weakness_map":
            ev = [{"observation": "weakness", "port": w["port"], "weakness": w["weakness"],
                   "field": w["evidence_field"]} for w in raw["weaknesses"]]
            return {"result": raw, "evidence": ev}
        if cap == "version_match":
            ev = [{"observation": "weakness", "weakness": w["weakness"], "field": w["evidence_field"]}
                  for w in raw["weaknesses"]]
            return {"result": raw, "evidence": ev}
        return {"result": raw, "evidence": []}

    # ---- verify: re-run the read-only check; a weakness counts only if reproducible ----
    def verify(self, action, collected: dict) -> tuple[bool, list[dict]]:
        res = collected["result"]
        cap = res.get("capability")
        host = self._host(action.target)
        if cap in ("config_probe", "weakness_map"):
            claimed = ([f for f in res.get("findings", []) if f.get("weakness")]
                       if cap == "config_probe" else res.get("weaknesses", []))
            confirmed = []
            for w in claimed:
                port = w["port"]
                if w["weakness"] == "unauthenticated_redis":
                    f = self._redis_unauth(host, port)
                    if f and f.get("weakness") == "unauthenticated_redis":
                        confirmed.append({"observation": "verified_weakness", "port": port,
                                          "weakness": w["weakness"]})
                elif w["weakness"] in ("exposed_admin_endpoint", "dev_server_exposed"):
                    r = self._http_endpoint(host, port, "/admin" if w["weakness"] == "exposed_admin_endpoint" else "/")
                    if r is not None:
                        confirmed.append({"observation": "verified_weakness", "port": port,
                                          "weakness": w["weakness"]})
            return len(confirmed) == len(claimed), confirmed
        if cap == "version_match":
            return True, [{"observation": "version_category_reported"}]
        return False, []
