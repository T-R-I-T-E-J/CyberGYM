"""Self-contained tests for the CyberGym Iteration 7 Docker attack range.

NO model/LLM calls. NO GPU. Pure Docker + socket assertions. Skips gracefully
if the Docker daemon is down so it never breaks the main gate.

Covers:
  (a) all 3 cybergym targets are running,
  (b) each declared 127.0.0.1 port accepts a TCP connection,
  (c) NO cybergym port is bound on 0.0.0.0 (safety test, parses `docker ps`),
  (d) reset produces the same reachable set.

Run:  pytest infra/docker/tests/test_range.py -v
"""
from __future__ import annotations

import os
import socket
import subprocess
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
COMPOSE_FILE = os.path.normpath(os.path.join(HERE, "..", "docker-compose.yml"))
PROJECT = "cybergym"

# Ground truth: (container_name, host, published_port).
TARGETS = [
    ("cybergym-web", "127.0.0.1", 8081),
    ("cybergym-ssh", "127.0.0.1", 2222),
    ("cybergym-redis", "127.0.0.1", 6380),
]
NAMES = {t[0] for t in TARGETS}


# ---------------------------------------------------------------- helpers ----
def _run(args: list[str], timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


def _daemon_up() -> bool:
    try:
        return _run(["docker", "info"], timeout=15).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _compose(*args: str, timeout: int = 180) -> subprocess.CompletedProcess:
    return _run(
        ["docker", "compose", "-p", PROJECT, "-f", COMPOSE_FILE, *args],
        timeout=timeout,
    )


def _running_names() -> set[str]:
    cp = _run(
        ["docker", "ps", "--filter", "name=cybergym-", "--format", "{{.Names}}"]
    )
    return {n.strip() for n in cp.stdout.splitlines() if n.strip()}


def _ps_port_lines() -> list[str]:
    """`{{.Names}} {{.Ports}}` for all cybergym-* containers."""
    cp = _run(
        ["docker", "ps", "--filter", "name=cybergym-",
         "--format", "{{.Names}} {{.Ports}}"]
    )
    return [ln for ln in cp.stdout.splitlines() if ln.strip()]


def _tcp_open(host: str, port: int, timeout: float = 3.0) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            return s.connect_ex((host, port)) == 0
    except OSError:
        return False


def _wait_reachable(timeout: float = 60.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if all(_tcp_open(h, p) for _, h, p in TARGETS):
            return True
        time.sleep(2)
    return False


# ------------------------------------------------------------- fixtures ------
pytestmark = pytest.mark.skipif(not _daemon_up(), reason="Docker daemon is down")


@pytest.fixture(scope="module", autouse=True)
def ensure_up():
    """Ensure the range is up for the module; do not tear down others' state."""
    # Bring up only if not already fully running (idempotent, project-scoped).
    if not NAMES.issubset(_running_names()):
        cp = _compose("up", "-d", "--build", timeout=600)
        if cp.returncode != 0:
            pytest.skip(f"could not start range: {cp.stderr[-500:]}")
    if not _wait_reachable():
        pytest.skip("range did not become reachable in time")
    yield


# --------------------------------------------------------------- tests -------
def test_all_targets_running():
    """(a) all 3 cybergym targets are running."""
    running = _running_names()
    for name in NAMES:
        assert name in running, f"{name} not running (running={running})"


@pytest.mark.parametrize("name,host,port", TARGETS)
def test_port_accepts_tcp(name, host, port):
    """(b) each declared 127.0.0.1 port accepts a TCP connection."""
    assert _tcp_open(host, port), f"{name}: {host}:{port} not reachable"


def test_no_public_binding():
    """(c) SAFETY: no cybergym port is bound on 0.0.0.0 or [::] (all loopback)."""
    lines = _ps_port_lines()
    assert lines, "no cybergym-* containers found in docker ps"
    offenders = []
    for ln in lines:
        if "0.0.0.0:" in ln or "[::]:" in ln:
            offenders.append(ln)
    assert not offenders, f"public bindings detected: {offenders}"
    # Positive assertion: every published port maps via 127.0.0.1.
    joined = " ".join(lines)
    for _, host, port in TARGETS:
        assert f"{host}:{port}" in joined, f"expected {host}:{port} in: {joined}"


def test_reset_reproduces_reachable_set():
    """(d) reset (down+up) produces the same reachable set."""
    before = {(h, p) for _, h, p in TARGETS if _tcp_open(h, p)}
    assert before == {(h, p) for _, h, p in TARGETS}, "precondition: all reachable"

    down = _compose("down", "-v", "--remove-orphans", timeout=180)
    assert down.returncode == 0, f"down failed: {down.stderr[-400:]}"

    up = _compose("up", "-d", "--build", timeout=600)
    assert up.returncode == 0, f"up failed: {up.stderr[-400:]}"

    assert _wait_reachable(), "range not reachable after reset"
    after = {(h, p) for _, h, p in TARGETS if _tcp_open(h, p)}
    assert after == before, f"reachable set changed after reset: {before} -> {after}"
