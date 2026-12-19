# Standup, in Go (net/http)

A tiny team check-in API on the Go standard library only. It is a sample
target for testing a security tool on localhost: **deliberately insecure,
do not deploy.** `GET /api/teams/{team}/day/{day}` lets any signed-in
member read any team's day. The store is in memory and seeded at start.

    ./setup.sh   # once: builds ./standup (needs Go 1.22+)
    ./run.sh     # serves on 127.0.0.1:$PORT, default 3103
Settings come from the environment; see `.env.example`.
