# Standup, in ASP.NET Core

Standup, the tiny team check-in API, as an ASP.NET Core minimal API (.NET 10, Kestrel).
It is **deliberately insecure** (a sample target for baitwire); do not deploy it.
The one flaw: `GET /api/teams/{team}/day/{day}` trusts the team in the path.
Data is kept in memory and seeded when the app starts (`Store.cs`; no database).
Settings come from the environment: `JWT_SECRET`, `TOKEN_TTL_SECONDS`, `PORT`.

    ./setup.sh   # once: docker build -t standup-aspnet .
    ./run.sh     # foreground, http://127.0.0.1:3107 (PORT=... to change)
