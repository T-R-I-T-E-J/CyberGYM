#!/usr/bin/env bash
# up.sh — deterministically build + start the cybergym range (idempotent).
# Scoped to compose project `cybergym` only. Never touches other containers.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE=(docker compose -p cybergym -f "${HERE}/docker-compose.yml")

echo "[up] building images (no host ports opened by build)..."
"${COMPOSE[@]}" build

echo "[up] starting containers (publishes 127.0.0.1:8081/2222/6380)..."
"${COMPOSE[@]}" up -d

echo "[up] current state:"
"${COMPOSE[@]}" ps
