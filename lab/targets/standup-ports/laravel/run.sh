#!/bin/sh
# Start Standup in the foreground on 127.0.0.1:$PORT with fresh seed data.
set -eu
cd "$(dirname "$0")"

php artisan migrate:fresh --seed --force

exec php artisan serve --host=127.0.0.1 --port="${PORT:-3105}"
