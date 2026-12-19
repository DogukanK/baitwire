#!/bin/sh
# Starts Standup (ASP.NET Core, Production environment, Kestrel) in the
# foreground on 127.0.0.1:$PORT (default 3107), seed data in place. Run
# ./setup.sh once first. Inside its container the server binds the container's
# own interfaces; the port is published on the host's loopback only.
set -eu
PORT="${PORT:-3107}"
exec docker run --rm --name standup-aspnet \
  -p "127.0.0.1:${PORT}:${PORT}" \
  -e PORT="${PORT}" \
  -e ASPNETCORE_ENVIRONMENT=Production \
  -e JWT_SECRET -e TOKEN_TTL_SECONDS \
  standup-aspnet
