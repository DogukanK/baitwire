#!/bin/sh
# One-time install of the dependencies into ./node_modules, and the build
# that next start serves.
set -e
cd "$(dirname "$0")"
export NEXT_TELEMETRY_DISABLED=1
npm ci --no-audit --no-fund
npm run build
