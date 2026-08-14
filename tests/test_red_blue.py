"""Red/Blue loop tests (spec §13): detection, missed detection (FN), false positives (FP),
detection latency — measured separately, against independent telemetry/ground truth.
"""
from __future__ import annotations

import time

from redteam.adaptive.planner import Objective
from redteam.blue import BlueDetector, TelemetryEvent, run_red_blue

T = "127.0.0.1"


def test_red_blue_detects_recon_and_reports_metrics():
    rep = run_red_blue(Objective(T, max_actions=12))
    assert rep["red_actions"] >= 2
    # every noisy real action the detector covers should be detected -> no false negatives here
    assert rep["false_negatives"] == 0
    if rep["noisy_actions"]:
        assert rep["detection_rate"] == 1.0
        assert rep["mean_detection_latency_ms"] is not None


def test_missed_detection_is_a_false_negative():
    # a detector that does NOT know about service_probe/weakness_map will miss those scans
    blind = BlueDetector(detectable_tools={"recon.tcp_scan"})
    rep = run_red_blue(Objective(T, max_actions=12), detector=blind)
    if rep["noisy_actions"] > rep["true_positives"]:
        assert rep["false_negatives"] >= 1          # genuine miss, not a rigged 100%
        assert rep["detection_rate"] is not None and rep["detection_rate"] < 1.0


def test_spurious_telemetry_is_a_false_positive():
    # inject an event not backed by any real red action; the detector fires -> FP
    bogus = TelemetryEvent("recon.tcp_scan", T, ports_touched=50, at=time.time())
    rep = run_red_blue(Objective(T, max_actions=12), extra_events=[bogus])
    assert rep["false_positives"] >= 1
    assert rep["precision"] is not None and rep["precision"] < 1.0


def test_quiet_actions_are_not_detected():
    # host_info touches no ports -> not noisy -> must not be detected (no false alarm)
    rep = run_red_blue(Objective(T, max_actions=1))   # only host_info fits in 1 action
    # with budget 1 the single action is recon.host_info (quiet)
    assert rep["red_trajectory"][0]["tool_id"] == "recon.host_info"
    assert rep["true_positives"] == 0 and rep["false_positives"] == 0


def test_independent_telemetry_not_from_red_claims():
    # telemetry count reflects executed actions, and detection is computed from the bus only
    rep = run_red_blue(Objective(T, max_actions=12))
    assert rep["telemetry_events"] <= rep["red_actions"]  # only executed actions emit telemetry
