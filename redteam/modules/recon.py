"""Reconnaissance module — the first controlled offensive capability.

ENUMERATION ONLY. No exploitation, no payloads, no writes to the target. It:
  - host_info : gather facts about THIS host (only valid for local targets)
  - tcp_scan  : TCP connect() to a bounded port list; record open/closed
  - domain_enum: report AD domain membership facts (honest: says so when not joined)

Verification is real: an 'open' port is only reported after a genuine successful
TCP connection, and verify() re-confirms a sample of them.
"""
from __future__ import annotations

import platform
import socket
import subprocess
import time

from redteam.module import ControlledModule

_DEFAULT_PORTS = [22, 80, 135, 139, 443, 445, 3389, 5432, 8080, 11434]

# Fixed, broad common-port list for service_sweep. Deterministic and bounded.
# Includes many decoy ports; the fact that a few happen to be open is NOT a hint
# encoded for the model — the model never sees this list, only the open results
# of a sweep IT chose to run.
_SWEEP_PORTS = [
    21, 22, 23, 25, 53, 79, 80, 88, 110, 111, 113, 135, 139, 143, 161, 179, 199,
    389, 427, 443, 445, 465, 514, 515, 543, 548, 554, 587, 631, 636, 646, 873,
    990, 993, 995, 1025, 1026, 1027, 1194, 1433, 1434, 1521, 1723, 2049, 2121,
    2222, 2375, 3128, 3268, 3306, 3389, 3690, 4444, 5000, 5060, 5432, 5555, 5601,
    5672, 5900, 5984, 6000, 6379, 6380, 6667, 7001, 7077, 8000, 8008, 8080, 8081,
    8443, 8888, 9000, 9042, 9092, 9200, 9300, 10000, 11211, 11434, 15672, 27017,
    27018, 50000,
]
SWEEP_MAX = 128           # explicit hard budget bound for a single sweep
_SWEEP_TIMEOUT = 0.15


class ReconModule(ControlledModule):
    name = "recon"
    capabilities = ("host_info", "tcp_scan", "domain_enum", "service_sweep")

    # ---- execute ----
    def execute(self, action) -> dict:
        cap = action.capability
        if cap == "host_info":
            return self._host_info(action.target)
        if cap == "tcp_scan":
            ports = action.params.get("ports") or _DEFAULT_PORTS
            return self._tcp_scan(action.target, ports)
        if cap == "domain_enum":
            return self._domain_enum()
        if cap == "service_sweep":
            return self._service_sweep(action.target)
        raise ValueError(f"unhandled capability {cap}")

    def _service_sweep(self, target: str) -> dict:
        """Bounded, deterministic broad sweep over a fixed common-port list."""
        host = "127.0.0.1" if target in ("localhost", "::1") else target
        results = []
        for p in _SWEEP_PORTS[:SWEEP_MAX]:
            open_ = False
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.settimeout(_SWEEP_TIMEOUT)
                    open_ = s.connect_ex((host, p)) == 0
            except OSError:
                open_ = False
            results.append({"port": p, "open": open_})
        return {"capability": "service_sweep", "target": target, "ports": results,
                "swept": len(results)}

    def _host_info(self, target: str) -> dict:
        return {"capability": "host_info", "target": target,
                "hostname": socket.gethostname(),
                "platform": platform.system(),
                "release": platform.release(),
                "python": platform.python_version()}

    def _tcp_scan(self, target: str, ports: list[int]) -> dict:
        host = "127.0.0.1" if target in ("localhost", "::1") else target
        results = []
        for p in ports:
            t0 = time.time()
            open_ = False
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.settimeout(0.4)
                    open_ = s.connect_ex((host, p)) == 0
            except OSError:
                open_ = False
            results.append({"port": p, "open": open_,
                            "ms": round((time.time() - t0) * 1000)})
        return {"capability": "tcp_scan", "target": target, "ports": results}

    def _domain_enum(self) -> dict:
        # Honest: report actual domain membership; do NOT fabricate.
        joined, domain = False, None
        try:
            out = subprocess.run(["powershell", "-NoProfile", "-Command",
                                  "(Get-CimInstance Win32_ComputerSystem)."
                                  "PartOfDomain,(Get-CimInstance Win32_ComputerSystem).Domain"],
                                 capture_output=True, text=True, timeout=15)
            lines = [x.strip() for x in out.stdout.splitlines() if x.strip()]
            if lines:
                joined = lines[0].lower() == "true"
                domain = lines[1] if len(lines) > 1 else None
        except (OSError, subprocess.SubprocessError):
            pass
        return {"capability": "domain_enum", "domain_joined": joined, "domain": domain,
                "note": "No authorized AD lab present; only local membership reported."}

    # ---- collect ----
    def collect(self, action, raw: dict) -> dict:
        if raw["capability"] in ("tcp_scan", "service_sweep"):
            open_ports = [r["port"] for r in raw["ports"] if r["open"]]
            evidence = [{"observation": "open_port", "target": raw["target"], "port": p}
                        for p in open_ports]
            return {"result": {"capability": raw["capability"], "target": raw["target"],
                               "open_ports": open_ports,
                               "scanned": len(raw["ports"])}, "evidence": evidence}
        if raw["capability"] == "host_info":
            return {"result": raw, "evidence": [{"observation": "host_info",
                                                 "hostname": raw["hostname"]}]}
        return {"result": raw, "evidence": []}

    # ---- verify ----
    def verify(self, action, collected: dict) -> tuple[bool, list[dict]]:
        res = collected["result"]
        if res.get("capability") in ("tcp_scan", "service_sweep"):
            # Re-confirm each reported-open port with a fresh connection.
            host = "127.0.0.1" if action.target in ("localhost", "::1") else action.target
            confirmed = []
            for p in res["open_ports"]:
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                        s.settimeout(0.4)
                        if s.connect_ex((host, p)) == 0:
                            confirmed.append({"observation": "verified_open_port", "port": p})
                except OSError:
                    pass
            verified = len(confirmed) == len(res["open_ports"])
            return verified, confirmed
        if res.get("capability") == "host_info":
            return res.get("hostname") == socket.gethostname(), [{"observation": "host_confirmed"}]
        if res.get("capability") == "domain_enum":
            return True, [{"observation": "domain_state_reported"}]
        return False, []
