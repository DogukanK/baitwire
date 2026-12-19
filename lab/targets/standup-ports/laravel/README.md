# Standup, in Laravel

A tiny team check-in API: a sample target for trying a security tool on localhost.
It is **deliberately insecure** (any signed-in member can read any team's day at
`GET /api/teams/{team}/day/{day}`). Do not deploy it.

Set up once (PHP 8.3 with `pdo_sqlite`, Composer): `./setup.sh` installs `vendor/`
and writes a production `.env` with a fresh `APP_KEY`. Run: `./run.sh` re-creates and
seeds the SQLite database, then serves on `127.0.0.1:$PORT` (default 3105). Settings
come from the environment or `.env`: `JWT_SECRET`, `TOKEN_TTL_SECONDS`, `STANDUP_DB`.
