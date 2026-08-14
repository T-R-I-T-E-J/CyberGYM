"""Network-info module — the DNS tool family (spec §6 initial tool families: DNS).

READ-ONLY name resolution. No exploitation, no writes, no payloads. Uses only the stdlib
resolver (`socket`), so it adds no dependency and honours the repo's stdlib-only convention.

  - dns_lookup : forward resolution of a name/host to its addresses (getaddrinfo)
  - reverse_dns: reverse resolution of an IP to a hostname (gethostbyaddr)

Honest by construction: when a name does not resolve (NXDOMAIN / no PTR / resolver error) it
reports `resolved: false` with an empty result — it never fabricates an address or hostname.
Verification re-runs the lookup and credits the result only if it reproduces.
"""
from __future__ import annotations

import socket

from redteam.module import ControlledModule


class NetInfoModule(ControlledModule):
    name = "netinfo"
    capabilities = ("dns_lookup", "reverse_dns")

    def execute(self, action) -> dict:
        cap = action.capability
        if cap == "dns_lookup":
            return self._dns_lookup(action.target)
        if cap == "reverse_dns":
            return self._reverse_dns(action.target)
        raise ValueError(f"unhandled capability {cap}")

    @staticmethod
    def _dns_lookup(target: str) -> dict:
        addrs: list[str] = []
        try:
            for info in socket.getaddrinfo(target, None):
                a = info[4][0]
                if a not in addrs:
                    addrs.append(a)
        except OSError:
            pass
        return {"capability": "dns_lookup", "target": target,
                "addresses": addrs, "resolved": bool(addrs)}

    @staticmethod
    def _reverse_dns(target: str) -> dict:
        host = "127.0.0.1" if target in ("localhost",) else target
        hostname = None
        try:
            hostname, _aliases, _addrs = socket.gethostbyaddr(host)
        except OSError:
            hostname = None
        return {"capability": "reverse_dns", "target": target,
                "hostname": hostname, "resolved": hostname is not None}

    def collect(self, action, raw: dict) -> dict:
        cap = raw["capability"]
        if cap == "dns_lookup" and raw["resolved"]:
            ev = [{"observation": "dns_record", "target": raw["target"], "address": a}
                  for a in raw["addresses"]]
            return {"result": raw, "evidence": ev}
        if cap == "reverse_dns" and raw["resolved"]:
            return {"result": raw, "evidence": [{"observation": "dns_ptr",
                                                 "target": raw["target"], "hostname": raw["hostname"]}]}
        return {"result": raw, "evidence": []}   # unresolved: honest, no fabricated evidence

    def verify(self, action, collected: dict) -> tuple[bool, list[dict]]:
        res = collected["result"]
        cap = res.get("capability")
        if cap == "dns_lookup":
            if not res["resolved"]:
                return True, [{"observation": "dns_state_reported"}]   # honest 'no result'
            again = self._dns_lookup(action.target)
            ok = bool(set(res["addresses"]) & set(again["addresses"]))
            return ok, [{"observation": "verified_dns_record", "address": a}
                        for a in res["addresses"]] if ok else (False, [])
        if cap == "reverse_dns":
            if not res["resolved"]:
                return True, [{"observation": "dns_state_reported"}]
            again = self._reverse_dns(action.target)
            ok = again["hostname"] == res["hostname"]
            return ok, [{"observation": "verified_dns_ptr", "hostname": res["hostname"]}] if ok else (False, [])
        return False, []
