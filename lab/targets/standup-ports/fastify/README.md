# Standup, in Fastify

A tiny team check-in API on Fastify (Node.js). It is a sample target for
testing a security tool on localhost: **deliberately insecure, do not
deploy.** `GET /api/teams/:team/day/:day` lets any signed-in member read
any team's day. The store is in memory and seeded at start.

    ./setup.sh   # once: npm install (fastify)
    ./run.sh     # serves on 127.0.0.1:$PORT, default 3104
Settings come from the environment; see `.env.example`.
