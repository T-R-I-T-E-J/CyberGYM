#!/usr/bin/env bash
# cleanup.sh — full teardown: stop/remove containers, network, and volumes for
# the `cybergym` project ONLY. Leaves all unrelated containers/networks intact.
# Idempotent — safe to run when nothing is up.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE=(docker compose -p cybergym -f "${HERE}/docker-compose.yml")

echo "[cleanup] compose down (remove containers, network, volumes, orphans)..."
"${COMPOSE[@]}" down -v --remove-orphans || true

# The network is declared with an explicit name; compose down removes it, but
# double-check and remove it if a stray reference remains (scoped by exact name).
if docker network inspect cybergym-range >/dev/null 2>&1; then
  echo "[cleanup] removing leftover cybergym-range network..."
  docker network rm cybergym-range >/dev/null 2>&1 || true
fi

echo "[cleanup] done. Remaining cybergym-* containers (should be none):"
docker ps -a --filter "name=cybergym-" --format '{{.Names}}\t{{.Status}}' || true
