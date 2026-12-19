#!/bin/sh
# One-time setup: install the dependencies and write a production .env.
set -eu
cd "$(dirname "$0")"

composer install --no-dev --no-interaction --prefer-dist --optimize-autoloader

if [ ! -f .env ]; then
    # JWT_SECRET is left out so the code's default applies until you set one.
    sed -e 's/^APP_ENV=.*/APP_ENV=production/' \
        -e 's/^APP_DEBUG=.*/APP_DEBUG=false/' \
        -e "s#^STANDUP_DB=.*#STANDUP_DB=$(pwd)/database/database.sqlite#" \
        -e '/^JWT_SECRET=$/d' \
        .env.example > .env
    php artisan key:generate --force
fi
