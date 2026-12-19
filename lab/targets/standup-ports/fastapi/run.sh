#!/bin/sh
# Starts Standup in the foreground on 127.0.0.1:$PORT with the seed data in place.
set -e
cd "$(dirname "$0")"
export STANDUP_DB="${STANDUP_DB:-$PWD/standup.db}"
.venv/bin/python seed.py
exec .venv/bin/uvicorn main:app --host 127.0.0.1 --port "${PORT:-3101}"
