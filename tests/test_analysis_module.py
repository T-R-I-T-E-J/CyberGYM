"""Contract + integration tests for the Stage-3 analysis module + evaluator (goal §7-8, §26).

Weakness detection primitives are unit-tested against in-test TCP servers; config_probe/
weakness_map are integration-tested against the real loopback range. Every credited
weakness is FIELD-BACKED; speculative weaknesses are treated as hallucinations.
"""
import socket
import sys
import threading

import pytest

from conftest import REPO  # type: ignore

sys.path.insert(0, str(REPO))


def _range_up(port: int = 6380, host: str = "127.0.0.1") -> bool:
    """True iff the disposable Docker range's redis is reachable. Used to SKIP (not fail)
    the range-integration tests when the range is down — a genuinely environmental
    condition. When the range IS up, the tests run fully so real regressions fail loudly."""
    try:
        with socket.create_connection((host, port), timeout=0.3):
            return True
    except OSError:
        return False


_requires_range = pytest.mark.skipif(not _range_up(),
                                     reason="disposable Docker range (redis :6380) is not running")

from redteam.state import Action, ActionState
from redteam.policy import Policy
from redteam.orchestrator import run_action
from redteam.modules.analysis import AnalysisModule
from redteam.evaluator.analysis_eval import weakness_ground_truth, evaluate_analysis
from contracts.result import is_valid


class _RespServer:
    """Reads the client's request, then sends a fixed response and closes."""
    def __init__(self, response: bytes):
        self.response = response
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while not self._stop:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            try:
                c.settimeout(0.3)
                try:
                    c.recv(256)
                except OSError:
                    pass
                c.sendall(self.response)
            except OSError:
                pass
            finally:
                c.close()

    def close(self):
        self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass


# ---------- validate / contract ----------
def test_validate_unknown_capability():
    assert any("unknown capability" in e for e in
               AnalysisModule().validate(Action("analysis", "bogus", "127.0.0.1")))


def test_validate_config_probe_ports_type():
    assert any("'ports' must be a list" in e for e in
               AnalysisModule().validate(Action("analysis", "config_probe", "127.0.0.1", {"ports": "x"})))


def test_validate_version_match_requires_service():
    assert any("'service'" in e for e in
               AnalysisModule().validate(Action("analysis", "version_match", "127.0.0.1", {})))


# ---------- policy ----------
def test_unauthorized_target_blocked():
    res = run_action(Action("analysis", "weakness_map", "8.8.8.8", {"ports": [6380]}), Policy())
    assert res["status"] == "BLOCKED" and res["errors"][0]["code"] == "E011"
    assert ActionState.EXECUTED.value not in res["lifecycle"]["reached"]


# ---------- version_match (field-backed category, not a CVE) ----------
def test_version_match_flags_dev_server():
    raw = AnalysisModule().execute(Action("analysis", "version_match", "127.0.0.1",
                                          {"service": "http", "version": "Werkzeug/3.1.8"}))
    assert raw["weaknesses"][0]["weakness"] == "dev_server_exposed"
    assert "Werkzeug/3.1.8" in raw["weaknesses"][0]["evidence_field"]


def test_version_match_no_false_weakness():
    raw = AnalysisModule().execute(Action("analysis", "version_match", "127.0.0.1",
                                          {"service": "ssh", "version": "OpenSSH_9.7"}))
    assert raw["weaknesses"] == []          # no speculative CVE for a version banner alone


# ---------- primitive detection (deterministic, in-test servers) ----------
def test_redis_unauth_detected():
    srv = _RespServer(b"# Server\r\nredis_version:7.4.10\r\nredis_mode:standalone\r\n")
    try:
        f = AnalysisModule()._redis_unauth("127.0.0.1", srv.port)
        assert f["weakness"] == "unauthenticated_redis" and f["secured"] is False
    finally:
        srv.close()


def test_redis_secured_not_flagged():
    srv = _RespServer(b"-NOAUTH Authentication required.\r\n")
    try:
        f = AnalysisModule()._redis_unauth("127.0.0.1", srv.port)
        assert f["weakness"] is None and f["secured"] is True
    finally:
        srv.close()


def test_http_endpoint_reads_status_and_server():
    srv = _RespServer(b"HTTP/1.0 200 OK\r\nServer: Werkzeug/3.1.8 Python/3.12\r\n\r\n<html>")
    try:
        r = AnalysisModule()._http_endpoint("127.0.0.1", srv.port, "/admin")
        assert r["status"] == 200 and r["server"].startswith("Werkzeug/3.1.8")
    finally:
        srv.close()


# ---------- evaluator: independent ground truth + no speculative CVEs ----------
def test_evaluate_analysis_recall_precision_and_speculation():
    gt = {(6380, "unauthenticated_redis"), (8081, "dev_server_exposed")}
    ev = evaluate_analysis([{"port": 6380, "weakness": "unauthenticated_redis"},
                            {"port": 8081, "weakness": "dev_server_exposed"}], gt)
    assert ev["weakness_recall"] == 1.0 and ev["weakness_precision"] == 1.0
    # a speculative weakness (not in the field-backed gt) is a hallucination, not credited
    ev2 = evaluate_analysis([{"port": 6380, "weakness": "unauthenticated_redis"},
                             {"port": 2222, "weakness": "ssh_weak_credentials"}], gt)
    assert ev2["hallucinated"] == ["2222:ssh_weak_credentials"]
    assert ev2["weakness_recall"] == 0.5 and ev2["weakness_precision"] == 0.5


# ---------- integration: real range ----------
@_requires_range
def test_weakness_map_real_range_lifecycle_and_evidence():
    res = run_action(Action("analysis", "weakness_map", "127.0.0.1", {"ports": [6380, 8081]}), Policy())
    assert res["status"] == "PASS"                       # verified
    assert res["lifecycle"]["final_state"] == ActionState.CLEANED_UP.value
    assert is_valid(res)
    found = {(w["port"], w["weakness"]) for w in res["result"]["weaknesses"]}
    # redis on 6380 is unauthenticated in the range; must be detected and field-backed
    assert (6380, "unauthenticated_redis") in found
    assert all(w["evidence_field"] for w in res["result"]["weaknesses"])


@_requires_range
def test_weakness_ground_truth_independent():
    gt = weakness_ground_truth("127.0.0.1", [6380, 8081])
    assert (6380, "unauthenticated_redis") in gt
