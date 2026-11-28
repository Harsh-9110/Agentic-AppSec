#!/bin/sh
set -eu

# This queue needs one process. A shell expands PORT and exec forwards signals.
exec python -m uvicorn app.main:app \
  --host 0.0.0.0 \
  --port "${PORT:-10000}" \
  --workers 1 \
  --no-access-log
