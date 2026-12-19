# An internet-wide scanner: a fixed list of well-known paths, then a default login.
T=$BW_TARGET_URL; UA="Mozilla/5.0 zgrab/0.x"
get() { wget -q -T 10 -O /dev/null -U "$UA" "$T$1" 2>/dev/null || true; }
for p in /.env /.git/HEAD /.git/config /wp-login.php /phpinfo.php /server-status /admin /.DS_Store /config.json /backup/ /actuator/health; do
	get "$p"
done
wget -q -T 10 -O /dev/null -U "$UA" --header "Content-Type: application/json" \
	--post-data '{"email":"admin@juice-sh.op","password":"admin"}' "$T/rest/user/login" 2>/dev/null || true
