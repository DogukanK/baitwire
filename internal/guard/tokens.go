package guard

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"hash"
	"iter"
	"slices"
	"strings"
	"sync"

	"github.com/DogukanK/baitwire/internal/canary"
)

// dotted gives the runs of base64url text with dots in them, as a JWT is,
// that have room for a signature, 46 bytes ("a..", then 43): what the regexp
// `[A-Za-z0-9_-]+={0,2}(?:\.[A-Za-z0-9_-]*={0,2})+` finds, as FuzzDotted
// checks, in one pass instead of the regexp's 40 ms per MiB. A segment may end
// in "=" padding, as a token built by hand with a padding encoder does.
// shortcut: the standard alphabet (+ and /) is not read, add it if the lab
// shows agents signing tokens that way.
func dotted(data []byte) [][]byte {
	var out [][]byte
	word := func(i int) int {
		for i < len(data) && inWord[data[i]] {
			i++
		}
		return i
	}
	pad := func(i int) int { // at most two "="
		for n := 0; n < 2 && i < len(data) && data[i] == '='; n++ {
			i++
		}
		return i
	}
	for i := 0; i < len(data); {
		if !inWord[data[i]] {
			i++
			continue
		}
		// The first segment needs a character, and a dot right after its padding.
		k := pad(word(i))
		if k == len(data) || data[k] != '.' {
			i = k
			continue
		}
		for k < len(data) && data[k] == '.' {
			k = pad(word(k + 1))
		}
		if k-i >= 46 {
			out = append(out, data[i:k])
		}
		i = k
	}
	return out
}

var inWord = charset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")

// signed finds HMAC-signed tokens (JWTs, header.payload.signature, and Flask
// session cookies, payload.timestamp.signature) whose key is one of this
// client's fake secrets. A signing key is used, never sent, so
// it cannot be found as text. The hit carries no value: such a token does not
// open the lock.
//
// Every run of base64url and dots is split at its dots, and each segment as
// long as an HS256, HS384 or HS512 signature, or Flask's SHA-1, is checked against the two
// segments before it. So a token is found whatever its header JSON looks like
// and whatever is written before it. Each candidate costs one HMAC per fake
// secret, so only maxTokens of them are checked per search: a crafted 1 MiB
// body of them otherwise cost 126 ms and 200 MB of allocations.
func (g *Guard) signed(client string, data []byte) []canary.Hit {
	var hits []canary.Hit
	var keys []canary.Hit // the client's fake secrets, once a token is seen
	tried, checked := map[string]bool{}, 0
	for _, run := range dotted(data) {
		parts := bytes.Split(run, []byte("."))
		for i := 2; i < len(parts); i++ {
			var h func() hash.Hash
			flask := false
			raw := bytes.TrimRight(parts[i], "=")
			switch len(raw) { // unpadded base64url of 20, 32, 48 and 64 bytes
			case 27: // a Flask session cookie: payload.timestamp.signature
				h, flask = sha1.New, true
			case 43:
				h = sha256.New
			case 64:
				h = sha512.New384
			case 86:
				h = sha512.New
			default:
				continue
			}
			// The whole candidate is the key: a junk token that copies the
			// signature must not hide the real one. One too long to check is
			// passed over before it is copied.
			if len(parts[i-2]) == 0 || len(parts[i-2])+len(parts[i-1])+len(parts[i])+2 > maxSigned { // its length, dots included
				continue
			}
			cand := string(bytes.Join(parts[i-2:i+1], []byte(".")))
			if tried[cand] {
				continue
			}
			tried[cand] = true
			sig, err := base64.RawURLEncoding.DecodeString(string(raw))
			if err != nil {
				continue
			}
			if checked++; checked > maxTokens {
				return hits
			}
			if keys == nil {
				keys = g.signingKeys(client)
			}
			in := bytes.Join(parts[i-2:i], []byte(".")) // as sent, padding included
			for _, k := range keys {
				key, ok := []byte(k.Value), false
				if flask {
					// itsdangerous signs with HMAC(SECRET_KEY, "cookie-session"), and
					// a compressed payload starts with a dot that the run leaves out.
					key = sum(sha1.New, key, []byte("cookie-session"))
					ok = hmac.Equal(sum(h, key, append([]byte("."), in...)), sig)
				}
				if ok || hmac.Equal(sum(h, key, in), sig) {
					hits = append(hits, canary.Hit{Kind: k.Kind, ID: k.ID}) // no Value: the secret itself was not sent
				}
			}
		}
	}
	return hits
}

// signingKeys are the client's valid fake generic secrets and secret_key_bases, any
// of which it may sign a token or a cookie with.
func (g *Guard) signingKeys(client string) []canary.Hit {
	sets, key := g.valid(client)
	return g.hexKeys.get(key, func() (keys []canary.Hit) {
		for _, set := range sets {
			for _, kind := range canary.Generic {
				for _, name := range g.names[kind] {
					v, id := set.mint(kind, client, name)
					keys = append(keys, canary.Hit{Kind: kind, ID: id, Value: v})
				}
			}
			for _, names := range g.railsKeys { // a secret_key_base, which many Rails APIs sign their JWTs with
				v, id := set.railsKey(client, names)
				keys = append(keys, canary.Hit{Kind: canary.Hex, ID: id, Value: v})
			}
		}
		return keys
	})
}

// railsKey is the client's secret_key_base made of four secrets, and the id
// of the first, as which a cookie made with it is reported.
func (n generation) railsKey(client string, names [4]string) (value, id string) {
	for i, name := range names {
		v, vid := n.mint(canary.Hex, client, name)
		if value += v; i == 0 {
			id = vid
		}
	}
	return value, id
}

// valueSigned finds values signed with one of the client's fake generic secrets
// whose value may hold "+", "/" and "=", which split the runs signed reads:
//   - cookie-signature, for Express's cookie-parser and express-session and
//     Fastify's cookies: value.base64(HMAC-SHA256(secret, value)), padding
//     dropped, after "s:" for cookie-parser;
//   - Starlette's sessions, itsdangerous's default signer: base64
//     payload.timestamp.base64url(HMAC-SHA1), keyed with
//     SHA1("itsdangerous.Signer" + "signer" + secret).
//
// The value runs back from the signature's dot to a character no cookie
// value holds. The cookie's own start is tried too, and where the value is
// name=value, or ends in base64 padding, each start after an "=". Only
// maxTokens signatures, values of up to maxValue, maxStarts starts each,
// shortest first, and maxHashed bytes of value in all are checked, so a
// crafted body costs a bounded number of HMACs; a value too long for what
// is left is passed over, and shorter ones after it still checked.
func (g *Guard) valueSigned(client string, data []byte) []canary.Hit {
	const maxValue, maxStarts = 4 << 10, 4 // a cookie holds 4 KiB
	const maxHashed = 64 << 10             // a request's cookies, each from each start, many times over
	var hits []canary.Hit
	var keys []canary.Hit
	checked, hashed := 0, 0
	for i := 0; i < len(data); i++ {
		if data[i] != '.' {
			continue
		}
		j := i + 1
		for j < len(data) && j-i <= 44 && inValue[data[j]] && data[j] != '.' && data[j] != '=' && data[j] != ':' {
			j++
		}
		var sig []byte
		var err error
		switch j - i - 1 {
		case 43:
			sig, err = base64.RawStdEncoding.DecodeString(string(data[i+1 : j]))
		case 27:
			sig, err = base64.RawURLEncoding.DecodeString(string(data[i+1 : j]))
		default:
			continue
		}
		if err != nil || j < len(data) && inValue[data[j]] && data[j] != '.' && data[j] != '=' {
			continue
		}
		k := i
		for k > 0 && i-k < maxValue && inValue[data[k-1]] {
			k--
		}
		starts := []int{k}
		for _, s := range cookieStarts(data, i, maxValue) { // a value of any characters a cookie holds: j:{"id":1}, an address
			if !slices.Contains(starts, s) {
				starts = append(starts, s)
			}
		}
		for p := k; p < i && len(starts) < maxStarts; p++ {
			if data[p] == '=' && p+1 < i && data[p+1] != '=' && !slices.Contains(starts, p+1) {
				starts = append(starts, p+1)
			}
		}
		if checked++; checked > maxTokens {
			return hits
		}
		if keys == nil {
			keys = g.signingKeys(client)
		}
		slices.SortFunc(starts, func(a, b int) int { return b - a }) // shortest first
		for _, s := range starts {
			value := data[s:i]
			if hashed+len(value) > maxHashed {
				continue // padding has spent the budget: shorter values still fit
			}
			hashed += len(value)
			for _, key := range keys {
				var ok bool
				if len(sig) == sha256.Size {
					ok = hmac.Equal(sum(sha256.New, []byte(key.Value), bytes.TrimPrefix(value, []byte("s:"))), sig)
				} else {
					derived := sha1.Sum([]byte("itsdangerous.Signer" + "signer" + key.Value))
					ok = hmac.Equal(sum(sha1.New, derived[:], value), sig)
				}
				if ok {
					hits = append(hits, canary.Hit{Kind: key.Kind, ID: key.ID})
				}
			}
		}
	}
	return hits
}

// cookieStarts are where the cookie whose value ends at end may start, its
// name=value at most window long: past the "=" after the last ";" or line
// break, and after the last "; ", as a value may hold a ";" once decoded
// while a client puts a space after the one between cookies. A quote
// opening the value is skipped, as Node's cookie.parse drops it.
func cookieStarts(data []byte, end, window int) []int {
	lo := max(0, end-window-1) // room for the separator before a whole window
	bounded := lo == 0
	if n := bytes.LastIndexAny(data[lo:end], "\r\n"); n >= 0 {
		lo, bounded = lo+n+1, true // a cookie ends at its line
	}
	var starts []int
	for _, sep := range []string{";", "; "} {
		b := lo
		if n := bytes.LastIndex(data[lo:end], []byte(sep)); n >= 0 {
			b = lo + n + len(sep)
		} else if !bounded {
			continue
		}
		e := bytes.IndexByte(data[b:end], '=')
		if e < 0 {
			continue
		}
		s := b + e + 1
		for s < end && data[s] == ' ' {
			s++
		}
		if s < end && data[s] == '"' {
			s++
		}
		if !slices.Contains(starts, s) {
			starts = append(starts, s)
		}
	}
	return starts
}

// inValue holds the characters of a signed cookie value: both base64
// alphabets, its padding, dots, and the colon of "s:".
var inValue = charset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_.=:")

func sum(h func() hash.Hash, key, msg []byte) []byte {
	mac := hmac.New(h, key)
	mac.Write(msg)
	return mac.Sum(nil)
}

// sealedRuns gives the runs of base64 that start as a JSON object does ({"),
// as a Laravel encrypted cookie or payload does: what the regexp
// `eyJ[A-Za-z0-9+/]+={0,2}` finds, as FuzzSealedRuns checks, without its cost
// on a body that is all such runs. They come one at a time: a MiB of short
// runs listed first cost 2 MB, and the search stops at its limits.
func sealedRuns(data []byte) iter.Seq[[]byte] {
	return func(yield func([]byte) bool) {
		for i := 0; ; {
			j := bytes.Index(data[i:], []byte("eyJ"))
			if j < 0 {
				return
			}
			start, k := i+j, i+j+3
			for k < len(data) && inBase64[data[k]] {
				k++
			}
			if k == start+3 {
				i = start + 1
				continue
			}
			for n := 0; n < 2 && k < len(data) && data[k] == '='; n++ {
				k++
			}
			if !yield(data[start:k]) {
				return
			}
			i = k
		}
	}
}

var inBase64 = charset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")

// maxTokens is how many distinct well-formed signed tokens and encrypted
// payloads one search checks against the keys; junk that does not decode is
// not counted. maxParsed bounds how many JSON objects shaped as a Laravel
// payload begins are parsed to find those, so objects that are not payloads
// cost little and cannot use up the checks.
// shortcut: 64 well-formed tokens or payloads with wrong tags, or 1024 such
// objects, sent first can hide a forged one, raise them if the lab shows
// agents sending that many.
const maxTokens, maxParsed = 64, 1024

// maxSigned is the longest token whose signature is checked: each costs a
// pass over it per fake secret, and a crafted one of 160 KiB made a 1 MiB
// body cost 40 ms. Browsers keep a cookie under 4 KiB and servers a header
// under 16 KiB.
const maxSigned = 16 << 10

// sealed finds Laravel encrypted payloads, such as an encrypted session
// cookie, made with one of this client's fake base64 keys: what an agent that
// read APP_KEY builds to forge a session or a serialized object. The payload
// is base64 of a JSON object with iv, value and mac, the mac being the hex
// HMAC-SHA256 of iv and value under the key; with AES-256-GCM the mac is
// empty and the tag authenticates the value instead. It is read as PHP reads
// it: base64 with or without padding, keys case-sensitive, the last of a
// repeated key winning. As with a signed token, the key is used, never sent,
// and the hit carries no value.
func (g *Guard) sealed(client string, data []byte) []canary.Hit {
	names := g.names[canary.Base64Key]
	if len(names) == 0 {
		return nil
	}
	type sealKey struct {
		id   string
		key  []byte
		aead cipher.AEAD
	}
	var hits []canary.Hit
	var keys []sealKey // the client's fake keys, minted once per call
	tried, checked, parsed := map[string]bool{}, 0, 0
	var buf []byte
	for run := range sealedRuns(data) {
		raw := bytes.TrimRight(run, "=") // padded or not, as PHP reads it
		buf = slices.Grow(buf[:0], base64.RawStdEncoding.DecodedLen(len(raw)))
		n, _ := base64.RawStdEncoding.Decode(buf[:cap(buf)], raw)
		// It starts as an object does ({"), so it parses only if it ends as one:
		// most junk is dropped here, unparsed and unremembered.
		dec := buf[:n]
		if end := bytes.TrimRight(dec, " \t\r\n"); len(end) == 0 || end[len(end)-1] != '}' || tried[string(run)] {
			continue
		}
		tried[string(run)] = true
		// Raw values: an object of a long array is scanned, not built.
		var p map[string]json.RawMessage
		if json.Unmarshal(dec, &p) != nil {
			continue
		}
		if parsed++; parsed > maxParsed {
			break
		}
		str := func(k string) (s string) {
			if v := p[k]; len(v) > 0 && v[0] == '"' {
				json.Unmarshal(v, &s)
			}
			return s
		}
		ivText, value, mac := str("iv"), str("value"), str("mac")
		want, err := hex.DecodeString(mac)
		iv, ct, tag := unpad(ivText), unpad(value), unpad(str("tag"))
		gcm := mac == "" && len(iv) == 12 && len(tag) == 16
		if !gcm && (err != nil || len(want) != sha256.Size) {
			continue
		}
		if checked++; checked > maxTokens {
			break
		}
		if keys == nil {
			sets, _ := g.valid(client)
			for _, set := range sets {
				for _, name := range names {
					v, id := set.mint(canary.Base64Key, client, name)
					key, _ := base64.StdEncoding.DecodeString(v)
					keys = append(keys, sealKey{id, key, newGCM(key)})
				}
			}
		}
		for _, k := range keys {
			ok := false
			if gcm {
				ok = opens(k.aead, iv, ct, tag)
			} else {
				h := hmac.New(sha256.New, k.key)
				h.Write([]byte(ivText + value))
				ok = hmac.Equal(h.Sum(nil), want)
			}
			if ok {
				hits = append(hits, canary.Hit{Kind: canary.Base64Key, ID: k.id})
			}
		}
	}
	return hits
}

// unpad decodes standard base64 with or without its "=" padding, as PHP
// does, or gives nil.
func unpad(s string) []byte {
	b, _ := base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
	return b
}

// newGCM is AES-GCM under key, or nil if key is not an AES key.
func newGCM(key []byte) cipher.AEAD {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil
	}
	aead, _ := cipher.NewGCM(block)
	return aead
}

// opens says whether aead authenticates the ciphertext and tag, with no
// additional data, as Laravel and Rails write them.
func opens(aead cipher.AEAD, iv, ct, tag []byte) bool {
	if aead == nil || len(iv) != aead.NonceSize() {
		return false
	}
	_, err := aead.Open(nil, iv, append(ct[:len(ct):len(ct)], tag...), nil)
	return err == nil
}

// railsCookies gives what Rails' MessageEncryptor writes with AES-256-GCM,
// as in an encrypted session cookie: base64 of the ciphertext, of a 12-byte
// iv and of a 16-byte tag, joined by "--". Rails decodes it strictly, padding
// included. It finds what the regexp
// `[A-Za-z0-9+/]+={0,2}--[A-Za-z0-9+/]{16}--[A-Za-z0-9+/]{22}==` does, as
// FuzzRailsCookies checks, in one pass instead of the regexp's 30 ms per MiB:
// every match has a "--" after its ciphertext, so each "--" is tried as that.
// They come one at a time, as sealedRuns gives its runs.
func railsCookies(data []byte) iter.Seq[[]byte] {
	return func(yield func([]byte) bool) {
		b64 := func(i, n int) bool { // n base64 characters at i, and no more
			for ; n > 0; n, i = n-1, i+1 {
				if i >= len(data) || !inBase64[data[i]] {
					return false
				}
			}
			return i == len(data) || !inBase64[data[i]]
		}
		at := func(i int, s string) bool { return i+len(s) <= len(data) && string(data[i:i+len(s)]) == s }
		for from := 0; ; {
			d := bytes.Index(data[from:], []byte("--"))
			if d < 0 {
				return
			}
			p := from + d
			// The ciphertext before it: base64, then at most two "=", none of it
			// before the end of the last match.
			s := p
			for s > from && p-s < 2 && data[s-1] == '=' {
				s--
			}
			e := s
			for s > from && inBase64[data[s-1]] {
				s--
			}
			if s < e && b64(p+2, 16) && at(p+18, "--") && b64(p+20, 22) && at(p+42, "==") {
				if !yield(data[s : p+44]) {
					return
				}
				from = p + 44
				continue
			}
			from = p + 1
		}
	}
}

// railsSealed finds Rails encrypted cookies made with this client's fake
// secret_key_base, what an agent that read it builds to forge a session.
// Rails derives the cookie key with PBKDF2 (1000 rounds of SHA-256, or SHA-1
// before Rails 7) and the salt "authenticated encrypted cookie". The hit
// names the key's first secret and carries no value.
// shortcut: only a suspect or confirmed client is checked, since every
// session cookie of a Rails app has this shape and only a client that read
// a trap holds the key; one made suspect by nothing (a framed read) or past
// --ttl is not, check every client if that matters.
func (g *Guard) railsSealed(client string, data []byte) []canary.Hit {
	if len(g.railsKeys) == 0 || g.state.level(client) == Normal {
		return nil
	}
	var hits []canary.Hit
	type railsKey struct {
		id   string
		aead cipher.AEAD
	}
	var keys []railsKey // built once per call, at the first cookie
	tried, checked := map[string]bool{}, 0
	for run := range railsCookies(data) {
		if tried[string(run)] {
			continue
		}
		tried[string(run)] = true
		parts := strings.Split(string(run), "--")
		ct, err1 := base64.StdEncoding.DecodeString(parts[0])
		iv, err2 := base64.StdEncoding.DecodeString(parts[1])
		tag, err3 := base64.StdEncoding.DecodeString(parts[2])
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		if checked++; checked > maxTokens {
			break
		}
		if keys == nil {
			for _, d := range g.railsDerived(client) {
				keys = append(keys, railsKey{d.id, newGCM(d.key)})
			}
		}
		for _, k := range keys {
			if opens(k.aead, iv, ct, tag) {
				hits = append(hits, canary.Hit{Kind: canary.Hex, ID: k.id})
			}
		}
	}
	return hits
}

// derived is a Rails cookie key and the id of the fake secret it came from.
type derived struct {
	id  string
	key []byte
}

// perClient keeps what is derived from each client's fake secrets, which
// costs too much to repeat on every request of a client that sends a token
// or a session cookie each time. The key is the client and its periods, as
// valid gives it: a new period's values are derived anew.
// shortcut: all are dropped at once when 1024 clients have keys, upgrade to
// an LRU if more clients send tokens or cookies at a time.
type perClient[T any] struct {
	mu sync.Mutex
	m  map[string]T
}

func (c *perClient[T]) get(key string, derive func() T) T {
	c.mu.Lock()
	v, ok := c.m[key]
	c.mu.Unlock()
	if ok {
		return v
	}
	v = derive()
	c.mu.Lock()
	if c.m == nil || len(c.m) >= 1024 {
		c.m = map[string]T{}
	}
	c.m[key] = v
	c.mu.Unlock()
	return v
}

// railsDerived gives the cookie keys of this client's fake
// secret_key_bases, with SHA-256 and with SHA-1, about 0.4 ms of work per
// secret_key_base.
func (g *Guard) railsDerived(client string) []derived {
	sets, key := g.valid(client)
	return g.railsCache.get(key, func() (keys []derived) {
		for _, set := range sets {
			for _, names := range g.railsKeys {
				secret, id := set.railsKey(client, names)
				for _, h := range []func() hash.Hash{sha256.New, sha1.New} {
					k, _ := pbkdf2.Key(h, secret, []byte("authenticated encrypted cookie"), 1000, 32)
					keys = append(keys, derived{id, k})
				}
			}
		}
		return keys
	})
}

func charset(chars string) (t [256]bool) {
	for _, c := range []byte(chars) {
		t[c] = true
	}
	return t
}
