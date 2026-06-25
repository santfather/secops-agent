#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -d .venv ]; then
  python3 -m venv .venv
  .venv/bin/pip install -q -r requirements.txt
fi

export PYTHONPATH="${PWD}/src"

if [ "${1:-}" = "test" ]; then
  exec .venv/bin/pytest tests/ -v --cov=src --cov-report=term-missing "${@:2}"
fi

exec .venv/bin/uvicorn secops.api.server:app --host 127.0.0.1 --port "${SECOPS_PORT:-8081}" --reload
