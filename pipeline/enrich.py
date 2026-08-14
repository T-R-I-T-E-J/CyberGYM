"""Enrich raw AD events by resolving cryptic GUIDs to human-readable names.

Windows Security EventID 4662 (and others) reference control-access-rights and
schema objects by GUID. The DCSync signature in particular lives in the
`Properties` field as the replication extended-right GUIDs below. Resolving them
turns an opaque event into one an LLM (or analyst) can actually reason about.
"""
from __future__ import annotations

import re

# High-value AD GUIDs for attack detection. Extended-rights + a few object types.
KNOWN_GUIDS: dict[str, str] = {
    # --- DCSync / replication extended rights (the DCSync signature) ---
    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2": "DS-Replication-Get-Changes",
    "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2": "DS-Replication-Get-Changes-All",
    "89e95b76-444d-4c62-991a-0facbeda640c": "DS-Replication-Get-Changes-In-Filtered-Set",
    "1131f6ab-9c07-11d1-f79f-00c04fc2dcd2": "DS-Replication-Synchronize",
    # --- Other commonly-abused extended rights ---
    "00299570-246d-11d0-a768-00aa006e0529": "User-Force-Change-Password",
    "ab721a53-1e2f-11d0-9819-00aa0040529b": "User-Change-Password",
    "e362ed86-b728-0842-b27d-2dea7a9df218": "ms-Mcs-AdmPwd (LAPS password read)",
    "45ec5156-db7e-47bb-b53f-dbeb2d03c40f": "Reanimate-Tombstones",
    # --- Object types often seen in 4662 ---
    "19195a5b-6da0-11d0-afd3-00c04fd930c9": "Domain-DNS (domain object)",
    "bf967aba-0de6-11d0-a285-00aa003049e2": "User (class)",
    "bf967a86-0de6-11d0-a285-00aa003049e2": "Computer (class)",
    "bf967a9c-0de6-11d0-a285-00aa003049e2": "Group (class)",
}

_GUID_RE = re.compile(r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                      r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12})")


def _annotate(value: str) -> str:
    """Append resolved names inline next to any known GUID in the string."""
    found = {g.lower() for g in _GUID_RE.findall(value)}
    hits = [f"{g} = {KNOWN_GUIDS[g]}" for g in found if g in KNOWN_GUIDS]
    return f"{value}  [{'; '.join(hits)}]" if hits else value


def enrich_event(event: dict, mode: str = "inline") -> dict:
    """Resolve cryptic AD GUIDs to names.

    mode="inline"  -> annotate field values in place (best for LLM *reasoning*;
                      e.g. reasoner connects 'replication + user account = DCSync').
    mode="notes"   -> leave field values PRISTINE, add a separate `_ResolvedGUIDs`
                      map (best for `detect`, so Sigma rules copy real raw values).

    Validation showed the inline cue is what lets the reasoning models flag DCSync,
    while pristine fields are what keep generated detection rules valid -- hence the
    per-task split.
    """
    data = event.get("EventData")
    if not isinstance(data, dict):
        return event

    resolved: dict[str, str] = {}
    for val in data.values():
        if isinstance(val, str):
            for g in _GUID_RE.findall(val):
                gl = g.lower()
                if gl in KNOWN_GUIDS:
                    resolved[gl] = KNOWN_GUIDS[gl]
    if not resolved:
        return event

    out = dict(event)
    if mode == "inline":
        out["EventData"] = {
            k: (_annotate(v) if isinstance(v, str) and _GUID_RE.search(v) else v)
            for k, v in data.items()
        }
    else:  # "notes": raw fields untouched, names alongside
        out["_ResolvedGUIDs"] = resolved
    return out


def enrich_events(events: list[dict], mode: str = "inline") -> list[dict]:
    return [enrich_event(e, mode) for e in events]
