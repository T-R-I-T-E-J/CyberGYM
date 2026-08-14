#!/usr/bin/env bash
# reset.sh — down + up = fresh, reproducible range state (idempotent).
# Scoped to compose project `cybergym` only.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE=(docker compose -p cybergym -f "${HERE}/docker-compose.yml")

echo "[reset] tearing down (containers + volumes for this project only)..."
"${COMPOSE[@]}" down -v --remove-orphans

echo "[reset] rebuilding + starting clean..."
"${COMPOSE[@]}" up -d --build

echo "[reset] current state:"
"${COMPOSE[@]}" ps
