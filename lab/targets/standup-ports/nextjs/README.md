# Standup, in Next.js

A tiny team check-in API on the App Router of Next.js 16. It is a sample
target for testing a security tool on localhost: **deliberately insecure, do
not deploy.** `GET /api/teams/:team/day/:day` lets any signed-in member read
any team's day. The store is in memory and seeded at start.

    ./setup.sh   # once: npm ci and next build
    ./run.sh     # serves on 127.0.0.1:$PORT, default 3109
Settings come from the environment; see `.env.example`.
