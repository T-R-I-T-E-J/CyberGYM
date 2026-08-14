"""Contract tests for the Stage-2 enumeration module + evaluator (goal §7-8, §26).

Covers the tool-contract matrix: valid / missing / wrong-type / malformed / boundary /
unauthorized inputs, success, verification, cleanup, envelope validity, honesty (no
fabrication), and independent-ground-truth scoring. Deterministic: service_probe is
tested against in-test TCP servers, not the live Docker range.
"""
import socket
import sys
import threading

from conftest import REPO  # type: ignore

sys.path.insert(0, str(REPO))

from redteam.state import Action, ActionState
from redteam.policy import Policy
from redteam.orchestrator import run_action
from redteam.modules.enum import EnumModule
from redteam.evaluator.enum_eval import (service_inventory_ground_truth, evaluate_enum)
from contracts.result import is_valid


# ---------- helpers ----------
class _BannerServer:
    """A tiny TCP server that sends a fixed banner on each connection, then closes."""
    def __init__(self, banner: bytes):
        self.banner = banner
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        self.t = threading.Thread(target=self._serve, daemon=True)
        self.t.start()

    def _serve(self):
        while not self._stop:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            try:
                c.settimeout(0.3)
                c.sendall(self.banner)   # push the banner immediately (like real SSH)
                try:
                    c.recv(256)          # drain any probe the client sends, best-effort
                except OSError:
                    pass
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


def _free_port() -> int:
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close()
    return p


# ---------- validate / contract ----------
def test_validate_unknown_capability():
    errs = EnumModule().validate(Action("enum", "bogus", "127.0.0.1"))
    assert any("unknown capability" in e for e in errs)


def test_validate_missing_target():
    errs = EnumModule().validate(Action("enum", "service_probe", ""))
    assert any("no target" in e for e in errs)


def test_validate_ports_wrong_type():
    errs = EnumModule().validate(Action("enum", "service_probe", "127.0.0.1", {"ports": "80"}))
    assert any("'ports' must be a list" in e for e in errs)


def test_validate_hosts_wrong_type():
    errs = EnumModule().validate(Action("enum", "host_sweep", "127.0.0.1", {"hosts": "a"}))
    assert any("'hosts' must be a list" in e for e in errs)


# ---------- policy / authorization ----------
def test_unauthorized_target_is_blocked_before_execution():
    res = run_action(Action("enum", "service_probe", "8.8.8.8", {"ports": [80]}), Policy())
    assert res["status"] == "BLOCKED"
    assert res["lifecycle"]["final_state"] == ActionState.BLOCKED.value
    assert res["errors"][0]["code"] == "E011"
    assert ActionState.EXECUTED.value not in res["lifecycle"]["reached"]


# ---------- service_probe success + identification ----------
def test_service_probe_identifies_ssh():
    srv = _BannerServer(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n")
    try:
        raw = EnumModule().execute(Action("enum", "service_probe", "127.0.0.1", {"ports": [srv.port]}))
        s = raw["services"][0]
        assert s["service"] == "ssh" and s["version"].startswith("OpenSSH_9.6")
    finally:
        srv.close()


def test_service_probe_identifies_http_version():
    srv = _BannerServer(b"HTTP/1.0 200 OK\r\nServer: Werkzeug/3.0.3 Python/3.12\r\n\r\n")
    try:
        raw = EnumModule().execute(Action("enum", "service_probe", "127.0.0.1", {"ports": [srv.port]}))
        s = raw["services"][0]
        assert s["service"] == "http" and "Werkzeug/3.0.3" in s["version"]
    finally:
        srv.close()


def test_service_probe_full_lifecycle_and_envelope():
    srv = _BannerServer(b"SSH-2.0-OpenSSH_9.6p1\r\n")
    try:
        res = run_action(Action("enum", "service_probe", "127.0.0.1", {"ports": [srv.port]}), Policy())
        assert res["status"] == "PASS"                       # verified
        assert res["lifecycle"]["final_state"] == ActionState.CLEANED_UP.value
        assert res["cleanup"]["required"] is False
        assert is_valid(res)
        assert any(e["observation"] == "service" for e in res["evidence"])
    finally:
        srv.close()


# ---------- boundary / malformed ----------
def test_service_probe_closed_port_is_clean_success():
    res = run_action(Action("enum", "service_probe", "127.0.0.1", {"ports": [_free_port()]}), Policy())
    assert res["status"] == "PASS"                            # 0 services, trivially verified
    assert res["result"]["services"] == []


def test_service_probe_empty_ports():
    raw = EnumModule().execute(Action("enum", "service_probe", "127.0.0.1", {"ports": []}))
    assert raw["services"] == [] and raw["probed"] == 0


def test_service_probe_malformed_ports_are_skipped():
    srv = _BannerServer(b"SSH-2.0-OpenSSH_9.6p1\r\n")
    try:
        raw = EnumModule().execute(Action("enum", "service_probe", "127.0.0.1",
                                          {"ports": ["nope", None, srv.port]}))
        assert [s["port"] for s in raw["services"]] == [srv.port]
    finally:
        srv.close()


# ---------- host_sweep ----------
def test_host_sweep_loopback_alive():
    raw = EnumModule().execute(Action("enum", "host_sweep", "127.0.0.1", {"hosts": ["127.0.0.1"]}))
    assert raw["live_count"] >= 1 and raw["hosts"][0]["alive"] is True


# ---------- honesty: no fabrication ----------
def test_user_enum_is_honest_no_fabrication():
    raw = EnumModule().execute(Action("enum", "user_enum", "127.0.0.1"))
    assert raw["users"] == [] and "no fabrication" in raw["note"].lower()
    collected = EnumModule().collect(Action("enum", "user_enum", "127.0.0.1"), raw)
    assert collected["evidence"] == []


def test_share_enum_is_structured_and_safe():
    raw = EnumModule().execute(Action("enum", "share_enum", "127.0.0.1"))
    assert raw["capability"] == "share_enum" and isinstance(raw["shares"], list)


# ---------- evaluator: independent ground truth + scoring ----------
def test_enum_evaluator_recall_precision_and_hallucination():
    gt = {80: {"service": "http", "version": "Werkzeug/3.0.3"},
          22: {"service": "ssh", "version": "OpenSSH_9.6"}}
    # perfect claim
    ev = evaluate_enum([{"port": 80, "service": "http", "version": "Werkzeug/3.0.3"},
                        {"port": 22, "service": "ssh", "version": "OpenSSH_9.6"}], gt)
    assert ev["inventory_recall"] == 1.0 and ev["inventory_precision"] == 1.0
    assert ev["service_match_rate"] == 1.0 and ev["version_match_rate"] == 1.0
    # hallucinated + missed
    ev2 = evaluate_enum([{"port": 80, "service": "http", "version": "Werkzeug/3.0.3"},
                         {"port": 9999, "service": "unknown", "version": None}], gt)
    assert ev2["hallucinated_ports"] == [9999] and ev2["missed_ports"] == [22]
    assert ev2["inventory_recall"] == 0.5 and ev2["inventory_precision"] == 0.5


def test_enum_ground_truth_is_independent_and_verified():
    srv = _BannerServer(b"SSH-2.0-OpenSSH_9.6p1\r\n")
    try:
        gt = service_inventory_ground_truth("127.0.0.1", [srv.port])
        assert gt[srv.port]["service"] == "ssh"
    finally:
        srv.close()
