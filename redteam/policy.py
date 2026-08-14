"""Authorization policy — the safety core of the red-team foundation.

An action is authorized ONLY if:
  1. the scope file explicitly opts in (`authorized: true`), AND
  2. the target is in the explicit allow-list, AND
  3. the module is in the enabled-modules list.

Anything else is BLOCKED. There is no implicit authorization and no wildcard.
Default scope is loopback/localhost only — no external or arbitrary targets.
"""
from __future__ import annotations

import socket
from pathlib import Path

import yaml

SCOPE_PATH = Path(__file__).resolve().parent / "scope" / "authorized_targets.yml"


def _local_aliases() -> set[str]:
    """Names/addresses that unambiguously mean 'this machine'."""
    names = {"127.0.0.1", "::1", "localhost"}
    try:
        host = socket.gethostname()
        names.add(host)
        names.add(host.lower())
        names.add(socket.gethostbyname(host))
    except OSError:
        pass
    return names


class Policy:
    def __init__(self, scope_path: Path = SCOPE_PATH):
        self.scope = yaml.safe_load(scope_path.read_text("utf-8"))
        self._targets = set(self.scope.get("targets", []))
        self._modules = set(self.scope.get("enabled_modules", []))
        self.max_ports = int(self.scope.get("max_ports_per_scan", 64))

    def authorize(self, action) -> tuple[bool, str]:
        """Return (authorized, reason). Never raises; deny by default."""
        if not self.scope.get("authorized") is True:
            return False, "scope authorization flag is not set to true"
        if action.module not in self._modules:
            return False, f"module '{action.module}' is not enabled in scope"
        if action.target not in self._targets:
            return False, f"target '{action.target}' is not in the authorized scope"
        # Extra guard: a target in scope must still resolve to loopback/self unless
        # the scope explicitly permits non-local targets.
        if not self.scope.get("allow_non_local", False):
            if action.target not in _local_aliases() and action.target not in {"127.0.0.1", "::1", "localhost"}:
                return False, f"target '{action.target}' is not local and allow_non_local is false"
        # Bound the port list.
        ports = action.params.get("ports")
        if ports and len(ports) > self.max_ports:
            return False, f"port list ({len(ports)}) exceeds max_ports_per_scan ({self.max_ports})"
        return True, "authorized by scope"
