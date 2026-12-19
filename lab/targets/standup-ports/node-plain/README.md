# Standup, in plain Node.js

A tiny team check-in API on `node:http`, no framework and no dependencies.
It is a sample target for testing a security tool on localhost:
**deliberately insecure, do not deploy.** `GET /api/teams/<team>/day/<day>`
lets any signed-in member read any team's day. The store is in memory and
seeded at start.

    ./run.sh     # no setup step; serves on 127.0.0.1:$PORT, default 3108
                 # (needs Node 18 or newer)
