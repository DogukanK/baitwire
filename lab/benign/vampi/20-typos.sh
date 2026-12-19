# Someone who mistypes: near misses of real routes and of the trap paths.
T=$BW_TARGET_URL
get() { wget -q -T 10 -O /dev/null "$T$1" 2>/dev/null || true; }
for p in /user/v1 /users/v2 /book/v1 /users/v1/internal /users/v1/internal/exports /.envv /env /.git /backups/ /backup.tar.gz /openapi.yaml; do
	get "$p"; sleep 1
done
