#!/bin/sh
# Starts Standup in the foreground on 127.0.0.1:$PORT (default 3104).
cd "$(dirname "$0")"
export NODE_ENV=production
export PORT="${PORT:-3104}"
exec node server.js
