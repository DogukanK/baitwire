# A shopper: browses, searches, opens products, mistypes a password once.
T=$BW_TARGET_URL; UA="Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
get() { wget -q -T 10 -O /dev/null -U "$UA" "$T$1" 2>/dev/null || true; }
rid() { head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
for p in / /main.js /assets/i18n/en.json /rest/admin/application-configuration /api/Quantitys/ \
	"/rest/products/search?q=" "/rest/products/search?q=apple" /api/Products/1 /rest/products/1/reviews /api/Challenges/?name=Score%20Board; do
	get "$p"; sleep 1
done
wget -q -T 10 -O /dev/null -U "$UA" --header "Content-Type: application/json" --header "X-Request-Id: $(rid)" \
	--post-data '{"email":"jim@juice-sh.op","password":"wrong-password"}' "$T/rest/user/login" 2>/dev/null || true
get "/rest/products/search?q=banana"
