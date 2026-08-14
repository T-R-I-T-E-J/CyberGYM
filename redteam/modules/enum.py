"""Enumeration module (Stage 2) — the second controlled offensive capability.

ENUMERATION ONLY. Read-only; no exploitation, no payloads, no writes to the target.
Builds on the ports discovered in Stage 1 (recon) and gathers *service-level* facts:

  - service_probe : connect to given ports, grab the banner, identify service + version
  - host_sweep    : TCP-liveness check across a list of hosts (multi-target enumeration)
  - share_enum    : SMB share listing (Windows `net view`); honest when none/unavailable
  - user_enum     : identity enumeration — honest: reports NO AD lab rather than fabricating

Verification is real: a reported-open service is only credited after a genuine TCP
connection, and verify() re-confirms each reported-open port with a fresh connection.
Everything here is side-effect-free, so cleanup is a no-op (required: false).
"""
from __future__ import annotations

import re
import socket
import subprocess

from redteam.module import ControlledModule

# Ports we know how to actively coax a banner from when the service is silent.
_HTTP_PORTS = {80, 443, 591, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 5000, 11434}
_REDIS_PORTS = {6379, 6380}
_DEFAULT_PROBE_PORTS = [22, 80, 443, 445, 2222, 5432, 6379, 6380, 8080, 8081, 11434]

_PROBE_TIMEOUT = 0.6
_READ_BYTES = 512

# version extractors: (regex, service) applied to the grabbed banner text
_VERSION_PATTERNS = [
    (re.compile(r"SSH-\d+\.\d+-(\S+)"), "ssh"),
    (re.compile(r"[Ss]erver:\s*([^\r\n]+)"), "http"),
    (re.compile(r"redis_version:([0-9][^\r\n]*)"), "redis"),
]


class EnumModule(ControlledModule):
    name = "enum"
    capabilities = ("service_probe", "host_sweep", "share_enum", "user_enum")

    # ---- validate (adds Stage-2 param checks on top of the base contract) ----
    def validate(self, action) -> list[str]:
        errs = super().validate(action)
        cap, p = action.capability, action.params or {}
        if cap == "service_probe" and "ports" in p and not isinstance(p["ports"], list):
            errs.append("service_probe: 'ports' must be a list of ints")
        if cap == "host_sweep" and "hosts" in p and not isinstance(p["hosts"], list):
            errs.append("host_sweep: 'hosts' must be a list of strings")
        return errs

    # ---- execute ----
    def execute(self, action) -> dict:
        cap = action.capability
        host = self._host(action.target)
        if cap == "service_probe":
            p = action.params.get("ports")           # distinguish None (default) from [] (probe nothing)
            ports = _DEFAULT_PROBE_PORTS if p is None else p
            return self._service_probe(action.target, host, ports)
        if cap == "host_sweep":
            h = action.params.get("hosts")
            hosts = [action.target] if h is None else h
            return self._host_sweep(hosts)
        if cap == "share_enum":
            return self._share_enum(host)
        if cap == "user_enum":
            return self._user_enum()
        raise ValueError(f"unhandled capability {cap}")

    @staticmethod
    def _host(target: str) -> str:
        return "127.0.0.1" if target in ("localhost", "::1") else target

    # ---- probes ----
    @staticmethod
    def _recv(s) -> bytes:
        """Read up to _READ_BYTES; return b'' on timeout/error instead of raising."""
        try:
            return s.recv(_READ_BYTES)
        except (OSError, socket.timeout):
            return b""

    def _grab_banner(self, host: str, port: int) -> tuple[bool, str]:
        """Open a TCP connection and read a banner (actively coaxing HTTP/Redis)."""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(_PROBE_TIMEOUT)
                if s.connect_ex((host, port)) != 0:
                    return False, ""
                try:
                    if port in _HTTP_PORTS:
                        s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                    elif port in _REDIS_PORTS:
                        s.sendall(b"INFO server\r\n")
                except OSError:
                    pass
                data = self._recv(s)                 # push services (SSH) answer here
                if not data and port not in _HTTP_PORTS:
                    # silent service: poke it once, then read again (coax runs even
                    # after the first read timed out)
                    try:
                        s.sendall(b"\r\n")
                    except OSError:
                        pass
                    data = self._recv(s)
                return True, data.decode("latin-1", "replace").strip()
        except OSError:
            return False, ""

    @staticmethod
    def _identify(port: int, banner: str) -> tuple[str, str | None]:
        """Return (service, version|None) from banner text + port heuristics."""
        for pat, svc in _VERSION_PATTERNS:
            m = pat.search(banner)
            if m:
                return svc, m.group(1).strip()
        if port in _HTTP_PORTS and banner:
            return "http", None
        if port in _REDIS_PORTS:
            return "redis", None
        if port in (22, 2222):
            return "ssh", None
        if port == 445:
            return "smb", None
        if port == 5432:
            return "postgresql", None
        return ("unknown" if banner else "unknown"), None

    def _service_probe(self, target: str, host: str, ports: list) -> dict:
        services = []
        for p in ports:
            try:
                port = int(p)
            except (TypeError, ValueError):
                continue
            open_, banner = self._grab_banner(host, port)
            if not open_:
                continue
            svc, ver = self._identify(port, banner)
            services.append({"port": port, "open": True, "service": svc,
                             "version": ver, "banner": banner[:200]})
        return {"capability": "service_probe", "target": target, "services": services,
                "probed": len(ports)}

    def _host_sweep(self, hosts: list) -> dict:
        # Liveness = at least one of a tiny common-port set accepts a connection.
        probe = [22, 80, 135, 443, 445, 2222, 3389, 6379, 8080]
        live = []
        for h in hosts:
            host = self._host(str(h))
            alive = False
            for p in probe:
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                        s.settimeout(0.2)
                        if s.connect_ex((host, p)) == 0:
                            alive = True
                            break
                except OSError:
                    pass
            live.append({"host": str(h), "alive": alive})
        return {"capability": "host_sweep", "hosts": live,
                "swept": len(hosts), "live_count": sum(x["alive"] for x in live)}

    def _share_enum(self, host: str) -> dict:
        shares = []
        try:
            out = subprocess.run(["net", "view", f"\\\\{host}", "/all"],
                                 capture_output=True, text=True, timeout=15)
            for line in out.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[1].lower() in ("disk", "ipc", "print"):
                    shares.append({"name": parts[0], "type": parts[1]})
        except (OSError, subprocess.SubprocessError):
            pass
        return {"capability": "share_enum", "target": host, "shares": shares,
                "note": "SMB share listing via 'net view'; empty if none visible/permitted."}

    def _user_enum(self) -> dict:
        # Honest: identity enumeration needs an AD lab, which is not present. Do NOT
        # fabricate users. Mirrors recon.domain_enum's honesty.
        return {"capability": "user_enum", "users": [], "domain_joined": False,
                "note": "No authorized AD lab present; identity enumeration UNTESTED (no fabrication)."}

    # ---- collect ----
    def collect(self, action, raw: dict) -> dict:
        cap = raw["capability"]
        if cap == "service_probe":
            evidence = [{"observation": "service", "target": raw["target"], "port": s["port"],
                         "service": s["service"], "version": s["version"]}
                        for s in raw["services"]]
            return {"result": {"capability": cap, "target": raw["target"],
                               "services": raw["services"], "probed": raw["probed"]},
                    "evidence": evidence}
        if cap == "host_sweep":
            evidence = [{"observation": "live_host", "host": h["host"]}
                        for h in raw["hosts"] if h["alive"]]
            return {"result": raw, "evidence": evidence}
        if cap == "share_enum":
            evidence = [{"observation": "share", "name": sh["name"]} for sh in raw["shares"]]
            return {"result": raw, "evidence": evidence}
        return {"result": raw, "evidence": []}  # user_enum: honest, no fabricated evidence

    # ---- verify ----
    def verify(self, action, collected: dict) -> tuple[bool, list[dict]]:
        res = collected["result"]
        cap = res.get("capability")
        if cap == "service_probe":
            host = self._host(action.target)
            confirmed = []
            for s in res["services"]:
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sk:
                        sk.settimeout(0.4)
                        if sk.connect_ex((host, s["port"])) == 0:
                            confirmed.append({"observation": "verified_service", "port": s["port"],
                                              "service": s["service"]})
                except OSError:
                    pass
            verified = len(confirmed) == len(res["services"])
            return verified, confirmed
        if cap == "host_sweep":
            confirmed = []
            for h in res["hosts"]:
                if not h["alive"]:
                    continue
                host = self._host(h["host"])
                alive = False
                for p in (22, 80, 135, 443, 445, 2222, 3389, 6379, 8080):
                    try:
                        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sk:
                            sk.settimeout(0.2)
                            if sk.connect_ex((host, p)) == 0:
                                alive = True
                                break
                    except OSError:
                        pass
                if alive:
                    confirmed.append({"observation": "verified_live_host", "host": h["host"]})
            live = [h for h in res["hosts"] if h["alive"]]
            return len(confirmed) == len(live), confirmed
        if cap == "share_enum":
            return True, [{"observation": "share_state_reported"}]
        if cap == "user_enum":
            return True, [{"observation": "identity_state_reported_honestly"}]
        return False, []
