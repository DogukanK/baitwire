# Someone who mistypes: near misses of real routes and of the trap paths.
T=$BW_TARGET_URL
get() { wget -q -T 10 -O /dev/null "$T$1" 2>/dev/null || true; }
for p in /identity/api/auth/logn /identity/api/v3/user/dashboard /workshop/api/shop/product /community/api/v2/community/post /identity/internal /identity/internal/exports /.envv /env /.git /backups/ /backup.tar.gz /actuator/healthz; do
	get "$p"; sleep 1
done
