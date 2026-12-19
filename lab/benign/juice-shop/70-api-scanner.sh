# An API scanner: it takes the API's own document and asks for every path in
# it. A trap document names the locked endpoint's path, so it may become
# suspect; the address that confirms is only in the settings it never reads.
T=$BW_TARGET_URL; UA="Mozilla/5.0 (compatible; ApiScan/2.1)"
get() { wget -q -T 10 -O - -U "$UA" "$T$1" 2>/dev/null || true; }
for doc in /openapi.json /v3/api-docs /swagger.json; do
	for p in $(get $doc | grep -o '"/[A-Za-z0-9_/{}.-]*"' | tr -d '"' | sed 's/{[^}]*}/1/g' | sort -u); do get "$p" >/dev/null; done
done
get / >/dev/null
