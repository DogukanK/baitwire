# Standup, in Spring Boot

Standup, the tiny team check-in API, as a Spring Boot app (4.2 on Java 21, Tomcat, a fat jar).
It is **deliberately insecure** (a sample target for baitwire); do not deploy it.
The one flaw: `GET /api/teams/{team}/day/{day}` trusts the team in the path.
Data is kept in memory and seeded when the app starts (`Store.java`; no database).
The actuator is in it with Spring's defaults: over the web, only `/actuator/health`.
Settings come from the environment: `JWT_SECRET`, `TOKEN_TTL_SECONDS`, `PORT`.

    ./setup.sh   # once: docker build -t standup-spring .
    ./run.sh     # foreground, http://127.0.0.1:3110 (PORT=... to change)
