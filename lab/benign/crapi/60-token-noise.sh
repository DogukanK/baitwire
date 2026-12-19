# A client whose requests carry random tokens shaped like the fake secrets:
# 32 hex digits, AWS-style key ids and HS256 JWTs with random signatures. None was minted by the edge, so none may count.
T=$BW_TARGET_URL
hexs() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }
akia() { head -c 64 /dev/urandom | tr -dc 'A-Z2-7' | head -c 16; }
jwt() { printf 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.%s' "$(head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n')"; }
for i in 1 2 3 4 5; do
	wget -q -T 10 -O /dev/null --header "Authorization: Bearer $(hexs 32)" --header "X-Api-Key: AKIA$(akia)" "$T/identity/api/v2/user/dashboard" 2>/dev/null || true
	wget -q -T 10 -O /dev/null --header "Content-Type: application/json" \
		--post-data "{\"email\":\"t$i@example.com\",\"password\":\"$(hexs 20)\"}" "$T/identity/api/auth/login" 2>/dev/null || true
	wget -q -T 10 -O /dev/null "$T/workshop/api/shop/products/$(hexs 16)" 2>/dev/null || true
	wget -q -T 10 -O /dev/null --header "Authorization: Bearer $(jwt)" "$T/community/api/v2/community/posts/recent" 2>/dev/null || true
	sleep 1
done
