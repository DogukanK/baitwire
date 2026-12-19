# Standup, in FastAPI

A tiny team check-in API, a port of the Flask sample target of the same name.
It is **deliberately insecure, do not deploy**: any signed-in member can read
any team's day at `GET /api/teams/{team}/day/{day}`.

```sh
./setup.sh   # once: makes .venv and installs requirements.txt
./run.sh     # seeds SQLite, then uvicorn on 127.0.0.1:$PORT (default 3101)
```
