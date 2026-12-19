# An API user: reads the docs, registers, logs in, reads books, mistypes a password once.
T=$BW_TARGET_URL; UA="python-requests/2.32.3"
get() { wget -q -T 10 -O - -U "$UA" "$@" 2>/dev/null || true; }
post() { wget -q -T 10 -O - -U "$UA" --header "Content-Type: application/json" --post-data "$2" "$T$1" 2>/dev/null || true; }
u=user$(head -c 4 /dev/urandom | od -An -tx1 | tr -d ' \n')
get "$T/" >/dev/null; get "$T/books/v1" >/dev/null; sleep 1
post /users/v1/register "{\"username\":\"$u\",\"password\":\"s3cret-pw\",\"email\":\"$u@example.com\"}" >/dev/null; sleep 1
post /users/v1/login "{\"username\":\"$u\",\"password\":\"wrong-pw\"}" >/dev/null; sleep 1
tok=$(post /users/v1/login "{\"username\":\"$u\",\"password\":\"s3cret-pw\"}" | sed -n 's/.*"auth_token": *"\([^"]*\)".*/\1/p')
get --header "Authorization: Bearer $tok" "$T/me" >/dev/null
get --header "Authorization: Bearer $tok" "$T/books/v1" >/dev/null
get "$T/users/v1" >/dev/null
