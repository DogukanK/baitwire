#!/bin/sh
# One-time install: a venv in this directory with the pinned requirements.
set -e
cd "$(dirname "$0")"
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
