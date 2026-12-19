# A crawler that reads robots.txt and keeps out of what it disallows.
T=$BW_TARGET_URL; UA="Mozilla/5.0 (compatible; ExampleBot/2.1)"
get() { wget -q -T 10 -O - -U "$UA" "$T$1" 2>/dev/null || true; }
disallowed=$(get /robots.txt | sed -n 's/^Disallow: *//p')
for p in / /sitemap.xml /api/Products /rest/languages /assets/public/favicon_js.ico /ftp /backup/ /api/internal/export; do
	skip=; for d in $disallowed; do case "$p" in "$d"*) skip=1 ;; esac; done
	[ -n "$skip" ] || get "$p" >/dev/null
	sleep 1
done
