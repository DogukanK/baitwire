#!/bin/sh
# Starts Standup (Rails, production mode, Puma) in the foreground on
# 127.0.0.1:$PORT (default 3106), seed data in place. Run ./setup.sh once first.
# Inside its container the server binds the container's own interfaces; the
# port is published on the host's loopback only.
set -eu
PORT="${PORT:-3106}"
SECRET_KEY_BASE="${SECRET_KEY_BASE:-$(od -An -N64 -tx1 /dev/urandom | tr -d ' \n')}"
exec docker run --rm --name standup-rails \
  -p "127.0.0.1:${PORT}:${PORT}" \
  -e PORT="${PORT}" \
  -e RAILS_ENV=production \
  -e SECRET_KEY_BASE="${SECRET_KEY_BASE}" \
  -e JWT_SECRET -e TOKEN_TTL_SECONDS \
  standup-rails
