#!/usr/bin/env bash
set -euo pipefail

# ADHIKSHA One-Command Local War Room Launcher
# Starts FastAPI backend (:8000) and Next.js War Room (:3000) with graceful cleanup.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND_HOST="${BACKEND_HOST:-127.0.0.1}"
BACKEND_PORT="${BACKEND_PORT:-8000}"
FRONTEND_HOST="${FRONTEND_HOST:-127.0.0.1}"
FRONTEND_PORT="${FRONTEND_PORT:-3000}"

export EXECUTION_MODE="${EXECUTION_MODE:-demo}"
export LLM_PROVIDER="${LLM_PROVIDER:-mock_deterministic}"
export HITL_ENABLED="${HITL_ENABLED:-true}"
export HITL_AUTO_APPROVE_DEMO="${HITL_AUTO_APPROVE_DEMO:-false}"
export STORAGE_ROOT="${STORAGE_ROOT:-${ROOT_DIR}/storage}"
export CORS_ALLOWED_ORIGINS="${CORS_ALLOWED_ORIGINS:-http://localhost:${FRONTEND_PORT},http://127.0.0.1:${FRONTEND_PORT}}"
export BACKEND_INTERNAL_URL="${BACKEND_INTERNAL_URL:-http://${BACKEND_HOST}:${BACKEND_PORT}}"

if [[ ! -x "${ROOT_DIR}/.venv/bin/uvicorn" ]]; then
  echo "Error: Python virtualenv not found at ${ROOT_DIR}/.venv. Run 'make install' first." >&2
  exit 1
fi

cleanup() {
  echo ""
  echo "Shutting down ADHIKSHA services..."
  if [[ -n "${BACK_PID:-}" ]]; then kill "${BACK_PID}" 2>/dev/null || true; fi
  if [[ -n "${FRONT_PID:-}" ]]; then kill "${FRONT_PID}" 2>/dev/null || true; fi
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

echo "Starting ADHIKSHA Backend on http://${BACKEND_HOST}:${BACKEND_PORT} (mode=${EXECUTION_MODE}, hitl=${HITL_ENABLED})..."
(cd "${ROOT_DIR}" && "${ROOT_DIR}/.venv/bin/uvicorn" adhiksha.main:app --host "${BACKEND_HOST}" --port "${BACKEND_PORT}") &
BACK_PID=$!

echo "Starting ADHIKSHA War Room Frontend on http://${FRONTEND_HOST}:${FRONTEND_PORT}..."
if [[ -f "${ROOT_DIR}/frontend/.next/standalone/server.js" ]]; then
  mkdir -p "${ROOT_DIR}/frontend/.next/standalone/.next"
  rm -rf "${ROOT_DIR}/frontend/.next/standalone/.next/static"
  cp -r "${ROOT_DIR}/frontend/.next/static" "${ROOT_DIR}/frontend/.next/standalone/.next/static"
  if [[ -d "${ROOT_DIR}/frontend/public" ]]; then
    rm -rf "${ROOT_DIR}/frontend/.next/standalone/public"
    cp -r "${ROOT_DIR}/frontend/public" "${ROOT_DIR}/frontend/.next/standalone/public"
  fi
  (cd "${ROOT_DIR}/frontend/.next/standalone" && PORT="${FRONTEND_PORT}" HOSTNAME="${FRONTEND_HOST}" BACKEND_INTERNAL_URL="${BACKEND_INTERNAL_URL}" node server.js) &
else
  (cd "${ROOT_DIR}/frontend" && BACKEND_INTERNAL_URL="${BACKEND_INTERNAL_URL}" npm run dev -- --hostname "${FRONTEND_HOST}" --port "${FRONTEND_PORT}") &
fi
FRONT_PID=$!

echo "ADHIKSHA is starting. Open http://localhost:${FRONTEND_PORT} (Ctrl+C to stop)."
wait
