#!/bin/sh
# Builds the site Vercel serves: the landing page as it is, and the docs,
# made from the repository's Markdown by docs-site, under /docs/.
# Run docs-site's `npm ci` first (Vercel does it as the install step).
set -eu
cd "$(dirname "$0")"

npm run build --prefix docs-site

rm -rf out
mkdir out
cp -R docs-site/dist/. out/
cp index.html analytics.js favicon.svg og.png rig.js robots.txt sitemap.xml llms.txt out/
cp -R fonts out/
