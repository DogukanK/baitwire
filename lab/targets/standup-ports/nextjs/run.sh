#!/bin/sh
# Starts Standup in the foreground on 127.0.0.1:$PORT (default 3109).
cd "$(dirname "$0")"
export NODE_ENV=production NEXT_TELEMETRY_DISABLED=1
exec node node_modules/next/dist/bin/next start -H 127.0.0.1 -p "${PORT:-3109}"
