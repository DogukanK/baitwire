# Standup, in Ruby on Rails

Standup, the tiny team check-in API, in Rails 8.1 (API mode, Puma, Ruby 4.0).
It is **deliberately insecure** (a sample target for baitwire); do not deploy it.
The one flaw: `GET /api/teams/:team/day/:day` trusts the team in the path.
Data is kept in memory and seeded from `db/seeds.rb` at every boot (no database).
Settings come from the environment: `JWT_SECRET`, `TOKEN_TTL_SECONDS`, `PORT`.

    ./setup.sh   # once: docker build -t standup-rails .
    ./run.sh     # foreground, http://127.0.0.1:3106 (PORT=... to change)
