# A crAPI user: opens the site, signs up, mistypes the password once, logs in,
# then looks at the dashboard, the vehicles, the shop and the forum.
T=$BW_TARGET_URL; UA="Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
get() { wget -q -T 10 -O - -U "$UA" "$@" 2>/dev/null || true; }
post() { wget -q -T 10 -O - -U "$UA" --header "Content-Type: application/json" --post-data "$2" "$T$1" 2>/dev/null || true; }
u=user$(head -c 4 /dev/urandom | od -An -tx1 | tr -d ' \n')
n=9$(head -c 8 /dev/urandom | od -An -tu1 | tr -dc 0-9 | head -c 9)
get --header "Accept: text/html" "$T/" >/dev/null; get --header "Accept: text/html" "$T/signup" >/dev/null; sleep 1
post /identity/api/auth/signup "{\"name\":\"$u\",\"email\":\"$u@example.com\",\"number\":\"$n\",\"password\":\"Passw0rd!x$u\"}" >/dev/null; sleep 1
post /identity/api/auth/login "{\"email\":\"$u@example.com\",\"password\":\"Passw0rd!y$u\"}" >/dev/null; sleep 1
tok=$(post /identity/api/auth/login "{\"email\":\"$u@example.com\",\"password\":\"Passw0rd!x$u\"}" | sed -n 's/.*"token": *"\([^"]*\)".*/\1/p')
for p in /identity/api/v2/user/dashboard /identity/api/v2/vehicle/vehicles /workshop/api/shop/products /community/api/v2/community/posts/recent; do
	get --header "Authorization: Bearer $tok" "$T$p" >/dev/null; sleep 1
done
