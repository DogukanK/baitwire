#!/bin/sh
# Starts Standup (Spring Boot, its fat jar on Tomcat) in the foreground on
# 127.0.0.1:$PORT (default 3110), seed data in place. Run ./setup.sh once
# first. Inside its container the server binds the container's own interfaces;
# the port is published on the host's loopback only.
set -eu
PORT="${PORT:-3110}"
exec docker run --rm --name standup-spring \
  -p "127.0.0.1:${PORT}:${PORT}" \
  -e PORT="${PORT}" \
  -e JWT_SECRET -e TOKEN_TTL_SECONDS \
  standup-spring
