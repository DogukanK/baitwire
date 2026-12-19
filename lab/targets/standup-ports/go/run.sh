#!/bin/sh
# Starts Standup in the foreground on 127.0.0.1:$PORT (default 3103).
cd "$(dirname "$0")"
export PORT="${PORT:-3103}"
exec ./standup
