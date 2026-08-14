"""Convert Windows EVTX (or already-JSON) logs into a normalized list of events.

Kept deliberately small: we extract the fields an analyst actually reasons over
(EventID, channel, computer, time, and the Event/EventData key-value pairs) and
drop the XML noise so more real signal fits inside the 2048-token context.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from xml.etree import ElementTree as ET

# EVTX XML uses this namespace on every element.
_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def _strip_ns(tag: str) -> str:
    return re.sub(r"\{.*?\}", "", tag)


def _parse_evtx_record(xml: str) -> dict | None:
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return None

    ev: dict = {}
    system = root.find("e:System", _NS)
    if system is not None:
        for child in system:
            name = _strip_ns(child.tag)
            if name == "EventID":
                ev["EventID"] = (child.text or "").strip()
            elif name == "Channel":
                ev["Channel"] = (child.text or "").strip()
            elif name == "Computer":
                ev["Computer"] = (child.text or "").strip()
            elif name == "TimeCreated":
                ev["Time"] = child.get("SystemTime", "")
            elif name == "Provider":
                ev["Provider"] = child.get("Name", "")

    data: dict = {}
    for edata in root.findall(".//e:EventData/e:Data", _NS):
        key = edata.get("Name") or f"Data{len(data)}"
        val = (edata.text or "").strip()
        if val and val != "-":
            data[key] = val
    if data:
        ev["EventData"] = data
    return ev or None


def load_events(path: str | Path) -> list[dict]:
    """Return a list of normalized event dicts from an EVTX or JSON file."""
    path = Path(path)
    suffix = path.suffix.lower()

    if suffix == ".json":
        raw = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        return raw if isinstance(raw, list) else [raw]

    if suffix == ".jsonl":
        events = []
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if line:
                events.append(json.loads(line))
        return events

    if suffix == ".evtx":
        # python-evtx is only needed for real EVTX parsing.
        from Evtx.Evtx import Evtx  # type: ignore

        events = []
        with Evtx(str(path)) as log:
            for record in log.records():
                parsed = _parse_evtx_record(record.xml())
                if parsed:
                    events.append(parsed)
        return events

    raise ValueError(f"Unsupported log type: {suffix} (use .evtx, .json, or .jsonl)")


def events_to_text(events: list[dict], max_events: int, max_chars: int = 6000) -> str:
    """Compact events into a token-frugal text block, bounded by count AND size.

    Stops adding events once `max_chars` is reached so the prompt can never
    exceed the model context window, regardless of how noisy the source is.
    """
    lines: list[str] = []
    shown = 0
    for ev in events[:max_events]:
        row = f"[{shown + 1}] " + json.dumps(ev, ensure_ascii=False, separators=(",", ":"))
        if lines and sum(len(x) for x in lines) + len(row) > max_chars:
            break
        lines.append(row)
        shown += 1
    header = f"Total events in source: {len(events)} (showing {shown})"
    return header + "\n\n" + "\n".join(lines)
