"""Red/Blue adversarial loop (spec §13).

    RED ACTION → TELEMETRY → BLUE DETECTION → INVESTIGATION → RESPONSE → RED RE-TEST

Design honoring the spec's non-negotiables:
- **Independent telemetry.** The red loop emits a `TelemetryEvent` per executed action, derived
  from the *observable* activity (which tool ran, how many ports it touched) — NOT from the red
  agent's self-reported success. The blue detector sees only the telemetry bus, never the red
  agent's claims, so red cannot alter blue ground truth.
- **Separate ground truth.** The red side records, independently, which of its actions were
  genuinely "noisy" (should be detectable). The blue detector never sees this map; it is used
  only to score detections afterwards.
- **FP and FN measured separately** (spec §13): a detection on a non-noisy/spurious event is a
  false positive; a noisy action with no detection is a false negative.

This loop covers the network-noise detection scenario for the current read-only red tools. The
Windows/AD event-detection path (sigma rules + EVTX in `rules/`, `pipeline/sigma_match.py`) is a
separate blue capability for the GATED Stage-4 AD scenarios and is intentionally not wired to
these read-only red actions (which produce no Windows security events).
"""
from __future__ import annotations

import time
import uuid
from collections import defaultdict
from dataclasses import dataclass, field

from redteam.adaptive.planner import Objective, next_action, step_signature
from redteam.orchestrator import run_action
from redteam.policy import Policy
from redteam.tools.registry import build_default_registry
from redteam.world.ingest import ingest_attack_result
from redteam.world.model import WorldModel

# tools whose real execution generates network noise a defender could reasonably detect
NOISY_TOOLS = {
    "recon.tcp_scan", "recon.service_sweep", "enum.service_probe", "enum.host_sweep",
    "analysis.config_probe", "analysis.weakness_map",
}


@dataclass
class TelemetryEvent:
    """Observable red activity (blue-visible). Never contains the red agent's claims."""
    tool_id: str
    host: str
    ports_touched: int
    at: float                              # monotonic-ish timestamp for latency
    id: str = field(default_factory=lambda: "tel-" + uuid.uuid4().hex[:10])


@dataclass
class Detection:
    event_id: str
    rule: str
    at: float
    latency_ms: float


class TelemetryBus:
    """Append-only, blue-visible stream of red telemetry."""

    def __init__(self) -> None:
        self._events: list[TelemetryEvent] = []

    def emit(self, ev: TelemetryEvent) -> None:
        self._events.append(ev)

    def events(self) -> list[TelemetryEvent]:
        return list(self._events)


class BlueDetector:
    """Detects reconnaissance from telemetry. `detectable_tools` bounds coverage so a scanner
    the detector doesn't know about is a genuine false-negative (not a rigged 100%)."""

    def __init__(self, detectable_tools: set | None = None, min_ports: int = 1) -> None:
        self.detectable_tools = detectable_tools if detectable_tools is not None else set(NOISY_TOOLS)
        self.min_ports = min_ports

    def detect(self, bus: TelemetryBus) -> list[Detection]:
        out = []
        for ev in bus.events():
            if ev.tool_id in self.detectable_tools and ev.ports_touched >= self.min_ports:
                now = time.time()
                out.append(Detection(ev.id, rule=f"recon:{ev.tool_id}", at=now,
                                     latency_ms=round((now - ev.at) * 1000, 1)))
        return out


def _ports_touched(tool_id: str, action, result: dict) -> int:
    res = result.get("result") or {}
    if isinstance(res, dict):
        for k in ("scanned", "swept", "probed"):
            if isinstance(res.get(k), int):
                return res[k]
    return len(action.params.get("ports") or [])


def run_red_blue(objective: Objective, detector: BlueDetector | None = None,
                 policy: Policy | None = None, wm: WorldModel | None = None,
                 registry=None, extra_events: list | None = None) -> dict:
    """Run a read-only red campaign, emit independent telemetry, detect, and score.

    `extra_events` lets a caller inject spurious telemetry (not backed by a real action) to
    exercise the false-positive path.
    """
    policy = policy or Policy()
    wm = wm or WorldModel(":memory:")
    registry = registry or build_default_registry()
    detector = detector or BlueDetector()
    bus = TelemetryBus()
    gt_noisy: dict[str, bool] = {}     # event_id -> was this a genuinely noisy real red action
    history: set[str] = set()
    failures: dict[str, int] = defaultdict(int)
    red_trajectory: list[dict] = []

    while len(red_trajectory) < objective.max_actions:
        action = next_action(objective, wm, registry, history, failures)
        if action is None:
            break
        sig = step_signature(action.module, action.capability, objective.target)
        res = run_action(action, policy)
        ingest_attack_result(wm, res, target=objective.target)
        history.add(sig)
        if res["status"] in ("ERROR", "BLOCKED"):
            failures[sig] += 1
        spec = registry.resolve(action.module, action.capability)
        tool_id = spec.tool_id if spec else f"{action.module}.{action.capability}"
        if res["status"] in ("PASS", "UNKNOWN"):     # only real, executed activity is observable
            ev = TelemetryEvent(tool_id, objective.target,
                                _ports_touched(tool_id, action, res), at=time.time())
            bus.emit(ev)
            gt_noisy[ev.id] = tool_id in NOISY_TOOLS and ev.ports_touched >= 1
        red_trajectory.append({"step": sig, "status": res["status"], "tool_id": tool_id})

    for ev in (extra_events or []):     # spurious telemetry: not backed by a real red action
        bus.emit(ev)
        gt_noisy.setdefault(ev.id, False)

    detections = detector.detect(bus)
    detected_ids = {d.event_id for d in detections}
    positives = {eid for eid, noisy in gt_noisy.items() if noisy}
    tp = len(positives & detected_ids)
    fn = len(positives - detected_ids)
    fp = len(detected_ids - positives)          # detections not on a genuine noisy red action
    latencies = [d.latency_ms for d in detections if d.event_id in positives]

    return {
        "objective": {"target": objective.target},
        "red_actions": len(red_trajectory),
        "telemetry_events": len(bus.events()),
        "noisy_actions": len(positives),
        "detections": len(detections),
        "true_positives": tp, "false_negatives": fn, "false_positives": fp,
        "detection_rate": round(tp / (tp + fn), 3) if (tp + fn) else None,
        "precision": round(tp / (tp + fp), 3) if (tp + fp) else None,
        "mean_detection_latency_ms": round(sum(latencies) / len(latencies), 1) if latencies else None,
        "red_trajectory": red_trajectory,
    }
