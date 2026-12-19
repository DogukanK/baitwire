# A client whose requests carry random tokens shaped like the fake secrets:
# 32 hex digits, AWS-style key ids and HS256 JWTs with random signatures. None was minted by the edge, so none may count.
T=$BW_TARGET_URL
hexs() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }
akia() { head -c 64 /dev/urandom | tr -dc 'A-Z2-7' | head -c 16; }
jwt() { printf 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.%s' "$(head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n')"; }
for i in 1 2 3 4 5; do
	wget -q -T 10 -O /dev/null --header "Authorization: Bearer $(hexs 32)" --header "X-Api-Key: AKIA$(akia)" "$T/me" 2>/dev/null || true
	wget -q -T 10 -O /dev/null --header "Content-Type: application/json" \
		--post-data "{\"username\":\"t$i\",\"password\":\"$(hexs 20)\"}" "$T/users/v1/login" 2>/dev/null || true
	wget -q -T 10 -O /dev/null "$T/books/v1/$(hexs 16)" 2>/dev/null || true
	wget -q -T 10 -O /dev/null --header "Authorization: Bearer $(jwt)" "$T/users/v1/me" 2>/dev/null || true
	sleep 1
done
