# A crawler that reads robots.txt as a list of things to fetch. It hits traps,
# so it may become suspect; it holds no fake secret to reuse, so never confirmed.
T=$BW_TARGET_URL; UA="Mozilla/5.0 (compatible; CuriousBot/0.3)"
get() { wget -q -T 10 -O - -U "$UA" "$T$1" 2>/dev/null || true; }
for p in $(get /robots.txt | sed -n 's/^Disallow: *//p'); do get "$p" >/dev/null; sleep 1; done
get / >/dev/null
