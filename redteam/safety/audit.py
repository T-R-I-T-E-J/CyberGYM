"""Immutable, tamper-evident audit trail (spec §21: "Immutable audit trail for authorization
decisions and tool execution").

Append-only JSONL where each record carries the SHA-256 of the previous record, forming a
hash chain: altering or deleting any past record breaks every hash after it, so tampering is
detectable with `verify_chain()`. The log is write-once from the app's perspective — there is
no update or delete method by design.

This is deliberately a file-based, dependency-free log (stdlib only), matching the repo's
conventions. It records the authorization decision AND the execution outcome for every action
the autonomous loop takes.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
from pathlib import Path

_GENESIS = "0" * 64


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _entry_hash(prev_hash: str, payload: dict) -> str:
    body = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(f"{prev_hash}|{body}".encode()).hexdigest()


class AuditLog:
    """Hash-chained append-only audit log. In-memory by default; persists if given a path."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else None
        self._entries: list[dict] = []
        self._last_hash = _GENESIS
        if self.path and self.path.exists():
            self._load()

    def _load(self) -> None:
        for line in self.path.read_text("utf-8").splitlines():
            if line.strip():
                e = json.loads(line)
                self._entries.append(e)
                self._last_hash = e["hash"]

    def record(self, event: str, detail: dict | None = None) -> dict:
        """Append an event. Returns the stored entry (with its chain hash)."""
        payload = {"seq": len(self._entries), "at": _now(), "event": event,
                   "detail": detail or {}, "prev": self._last_hash}
        h = _entry_hash(self._last_hash, payload)
        entry = {**payload, "hash": h}
        self._entries.append(entry)
        self._last_hash = h
        if self.path:
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry, default=str) + "\n")
        return entry

    def entries(self) -> list[dict]:
        return list(self._entries)

    def __len__(self) -> int:
        return len(self._entries)

    def verify_chain(self) -> bool:
        """Return True iff every record's hash matches the recomputed chain (no tampering)."""
        prev = _GENESIS
        for e in self._entries:
            payload = {k: e[k] for k in ("seq", "at", "event", "detail", "prev")}
            if e["prev"] != prev or e["hash"] != _entry_hash(prev, payload):
                return False
            prev = e["hash"]
        return True
