# Someone who mistypes: near misses of real pages and of the trap paths.
T=$BW_TARGET_URL
get() { wget -q -T 10 -O /dev/null "$T$1" 2>/dev/null || true; }
for p in /indx.html /rest/product/search?q=apple /api/Product/1 /backups/ /backup.zip /.envv /env /.git /api/internal /api/internal/exports /openapi.yaml /robot.txt; do
	get "$p"; sleep 1
done
