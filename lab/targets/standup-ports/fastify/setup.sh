#!/bin/sh
# One-time install of the dependencies (fastify) into ./node_modules.
set -e
cd "$(dirname "$0")"
npm install --omit=dev --no-audit --no-fund
