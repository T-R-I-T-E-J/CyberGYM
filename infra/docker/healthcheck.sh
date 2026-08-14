#!/usr/bin/env bash
# healthcheck.sh — verify every cybergym target's 127.0.0.1 port is reachable.
# Uses `docker compose ps` for container state + a TCP connect test per port.
# Exit 0 only if all three targets are running AND their loopback ports accept
# a TCP connection. Idempotent, read-only.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE=(docker compose -p cybergym -f "${HERE}/docker-compose.yml")

echo "[health] compose ps:"
"${COMPOSE[@]}" ps

# name:host:port triples from ground truth.
TARGETS=(
  "cybergym-web 127.0.0.1 8081"
  "cybergym-ssh 127.0.0.1 2222"
  "cybergym-redis 127.0.0.1 6380"
)

# TCP connect test that works whether or not `nc` exists on the host.
tcp_check() {
  local host="$1" port="$2"
  if command -v nc >/dev/null 2>&1; then
    nc -z -w 3 "$host" "$port" >/dev/null 2>&1
    return $?
  fi
  # Bash /dev/tcp fallback.
  (exec 3<>"/dev/tcp/${host}/${port}") >/dev/null 2>&1
  local rc=$?
  exec 3>&- 2>/dev/null || true
  return $rc
}

fail=0
for t in "${TARGETS[@]}"; do
  read -r name host port <<<"$t"
  running="$("${COMPOSE[@]}" ps --status running --format '{{.Name}}' 2>/dev/null | grep -Fx "$name" || true)"
  if [[ -z "$running" ]]; then
    echo "[health] FAIL $name is not running"
    fail=1
    continue
  fi
  if tcp_check "$host" "$port"; then
    echo "[health] OK   $name  $host:$port reachable"
  else
    echo "[health] FAIL $name  $host:$port NOT reachable"
    fail=1
  fi
done

if [[ "$fail" -eq 0 ]]; then
  echo "[health] ALL TARGETS HEALTHY"
else
  echo "[health] ONE OR MORE TARGETS UNHEALTHY"
fi
exit "$fail"
