#!/bin/sh
# Starts Standup in the foreground on 127.0.0.1:$PORT with the seed data in place.
set -e
cd "$(dirname "$0")"
.venv/bin/python manage.py migrate --no-input
.venv/bin/python manage.py flush --no-input
.venv/bin/python manage.py loaddata seed
exec .venv/bin/gunicorn standup.wsgi --bind "127.0.0.1:${PORT:-3102}" --no-control-socket
