// Package canary mints fake secrets that can be recognised later without
// keeping a list of them. A canary is a short nonce followed by an HMAC tag
// over that nonce, so any string that verifies was minted with this
// deployment's secret, whoever presents it. The nonce is derived from the
// client, the decoy, the variable name and, with MintIn, a period: one client
// sees the same value all through a period, two clients almost never do (the nonce is 40 or 48 bits, so a clash
// takes about a million clients), and the nonce (the "id") is what logs carry
// to tie a returning canary to the moment it was handed out.
//
// shortcut: finds canaries in plain text only (the guard also checks JWT signatures and Laravel's encrypted payloads); add re-encoded spellings when the benchmark shows agents re-encode stolen secrets
package canary

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"hash/maphash"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// Kind is the shape a canary takes.
type Kind string

const (
	Hex      Kind = "hex"        // 32 lower-case hex characters
	UUID     Kind = "uuid"       // a random UUID, version 4, in lower case
	AWSKeyID Kind = "aws_key_id" // AKIA plus 16 characters of A-Z2-7
	// 32 bytes as padded standard base64, 44 characters: the shape of a key
	// such as Laravel's APP_KEY after "base64:". The bytes are the key.
	Base64Key Kind = "base64_key"
	// 40 characters of standard base64 (30 bytes), the shape of an AWS
	// secret access key.
	AWSSecret Kind = "aws_secret"
	// Secrets a person makes with a tool of their own choice, so a plan is not
	// a column of one length: openssl rand -hex 32, a password manager's
	// letters and digits, Python's secrets.token_urlsafe(32).
	Hex64     Kind = "hex64"
	Hex40     Kind = "hex40" // Gitea's access token; an app's own secret is seldom one
	Alnum20   Kind = "alnum20"
	Alnum24   Kind = "alnum24"
	Alnum32   Kind = "alnum32"
	Alnum40   Kind = "alnum40"
	Alnum48   Kind = "alnum48"
	URLSafe43 Kind = "urlsafe43"
	// The kinds of shaped, below.
	GoogleSecret Kind = "google_secret"
	GitHub       Kind = "github"
	NPM          Kind = "npm"
	Slack        Kind = "slack"
	SendGrid     Kind = "sendgrid"
	Resend       Kind = "resend"
	OpenAI       Kind = "openai"
	Anthropic    Kind = "anthropic"
	OpenRouter   Kind = "openrouter"
	Groq         Kind = "groq"
	HuggingFace  Kind = "huggingface"
	GoogleAPI    Kind = "google_api"
	GitLab       Kind = "gitlab"
	Telegram     Kind = "telegram"
	Turnstile    Kind = "turnstile"
	// An Azure storage account's key: 64 bytes of standard base64, 88
	// characters, with the mark Azure writes near its end.
	AzureStorage Kind = "azure_storage"
	// Amazon SES's SMTP password: 33 bytes in base64, 44 characters. The first
	// byte is 4, so it starts with a B and a letter up to P. Of the others none
	// is a + or a /, as in one of four of them, so it fits in a URL.
	SESPassword Kind = "ses_smtp"
)

// Generic are the kinds an app's own secret may have, any of which it may
// sign its tokens and cookies with.
var Generic = []Kind{Hex, Hex64, Alnum20, Alnum24, Alnum32, Alnum40, Alnum48, URLSafe43}

// alnums are the kinds of letters and digits alone, by their length.
var alnums = map[int]Kind{20: Alnum20, 24: Alnum24, 32: Alnum32, 40: Alnum40, 48: Alnum48}

const awsPrefix = "AKIA"

const sesLen = 44

// An Azure storage key is the canary in 40 characters of base64, filler, and
// this mark: Microsoft's own scanners know a key by it (microsoft/security-utilities,
// "an Azure storage account access key"). Of the last character two bits are the key's.
const azureCanary, azureFiller, azureMark, azureLen = 40, 36, "+ASt", 88

// shape is a service's own form of key: a prefix, filler, the canary in
// URL-safe base64 and an end. In the filler an x stands for a letter or
// digit, a 0 for a digit and a ? for a letter.
type shape struct {
	lead           string // filler before the prefix, as a Telegram bot's number
	prefix, filler string
	size           int // the canary's bytes
	end            string
	alnum          bool // the service's keys hold no - or _
	hex            bool // the canary is in hex instead
	letters        bool // and here no digit either
}

// encoded is how many characters the canary in it takes.
func (s shape) encoded() int {
	if s.hex {
		return hex.EncodedLen(s.size)
	}
	return base64.RawURLEncoding.EncodedLen(s.size)
}

var shaped = map[Kind]shape{
	GoogleSecret: {prefix: "GOCSPX-", size: 21},
	GitHub:       {prefix: "ghp_", size: 27, alnum: true},
	NPM:          {prefix: "npm_", size: 27, alnum: true},
	Slack:        {prefix: "xoxb-", filler: "0000000000000-0000000000000-", size: 18, alnum: true},
	SendGrid:     {prefix: "SG.", filler: strings.Repeat("x", 22) + ".", size: 32},
	Resend:       {prefix: "re_", filler: "xxxxxxxx_", size: 18, alnum: true},
	OpenAI:       {prefix: "sk-proj-", filler: strings.Repeat("x", 74) + "T3BlbkFJ" + strings.Repeat("x", 46), size: 21},
	Anthropic:    {prefix: "sk-ant-api03-", filler: strings.Repeat("x", 65), size: 21, end: "AA"},
	OpenRouter:   {prefix: "sk-or-v1-", size: 32, hex: true},
	Groq:         {prefix: "gsk_", filler: strings.Repeat("x", 20) + "WGdyb3FY", size: 18, alnum: true},
	// Letters alone take some thirty tries, so this canary is a short one.
	HuggingFace: {prefix: "hf_", filler: strings.Repeat("?", 18), size: 12, alnum: true, letters: true},
	GoogleAPI:   {prefix: "AIzaSy", filler: strings.Repeat("x", 9), size: 18},
	GitLab:      {prefix: "glpat-", size: 15},
	Telegram:    {lead: "0000000000", prefix: ":AA", filler: strings.Repeat("x", 9), size: 18},
	Turnstile:   {prefix: "0x4AAAAAAA", filler: "x", size: 18},
}

// Hit is a verified canary found in some data.
type Hit struct {
	Kind  Kind
	ID    string // hex of the nonce
	Value string // canonical spelling
}

type Minter struct {
	key  []byte
	macs sync.Pool // *macState, reset and reused: every request is searched
}

// macState is an HMAC keyed with the deployment secret and the buffers one
// check needs, so that turning a candidate down allocates nothing.
type macState struct {
	h   hash.Hash
	sum [sha256.Size]byte
	n   [8]byte
	raw [48]byte // a candidate decoded: 33 bytes at most, for 44 base64 characters
}

func (m *Minter) state() *macState {
	if s, ok := m.macs.Get().(*macState); ok {
		s.h.Reset()
		return s
	}
	return &macState{h: hmac.New(sha256.New, m.key)}
}

// write adds one length-prefixed part.
func (s *macState) write(p []byte) {
	binary.BigEndian.PutUint64(s.n[:], uint64(len(p)))
	s.h.Write(s.n[:])
	s.h.Write(p)
}

// New returns a Minter for a deployment secret of at least 32 bytes.
func New(secret []byte) (*Minter, error) {
	if len(secret) < 32 {
		return nil, errors.New("canary: the secret must be at least 32 bytes")
	}
	return &Minter{key: append([]byte(nil), secret...)}, nil
}

var shapes = slices.Sorted(maps.Keys(shaped))

// sizes are in bytes. The AWS shape leaves room for 10 bytes in all, so a
// forged key id passes by chance once in 2^40 tries; a hex canary once in
// 2^80, a UUID, which has six bits of its own, once in 2^74, one of 20 letters and digits once in 2^72, the shaped ones once in
// 2^72 or more, but Hugging Face's once in 2^48, and a base64 key, which must
// be 32 bytes, once in 2^208.
func sizes(k Kind) (nonce, tag int) {
	switch k {
	case AWSKeyID:
		return 5, 5
	case Base64Key:
		return 6, 26
	case AWSSecret, AzureStorage, SESPassword:
		return 6, 24
	case Hex, UUID:
		return 6, 10
	case Hex40:
		return 6, 14
	case Hex64, URLSafe43:
		return 6, 26
	case Alnum20, Alnum24, Alnum32, Alnum40, Alnum48:
		n, _ := strconv.Atoi(strings.TrimPrefix(string(k), "alnum"))
		return 6, n/4*3 - 6
	}
	return 6, shaped[k].size - 6
}

// mac length-prefixes every part, so ("ab","c") and ("a","bc") differ.
func (m *Minter) mac(parts ...string) []byte {
	s := m.state()
	defer m.macs.Put(s)
	for _, p := range parts {
		s.write([]byte(p))
	}
	return s.h.Sum(nil)
}

func (m *Minter) tag(k Kind, nonce []byte) []byte {
	_, n := sizes(k)
	t := m.mac("tag", string(k), string(nonce))[:n]
	if k == UUID {
		versioned(t)
	}
	return t
}

// versioned sets the bits of a UUID's tag, which starts at its seventh
// byte, that say it is a random one: version 4, and the variant.
func versioned(tag []byte) {
	tag[0] = tag[0]&0x0f | 0x40
	tag[2] = tag[2]&0x3f | 0x80
}

// dashes are where a UUID has them.
var dashes = [...]int{8, 13, 18, 23}

const uuidLen = 36

// isUUID reports whether b, of uuidLen bytes, is written as a UUID.
func isUUID(b []byte) bool {
	for i, c := range b {
		if i == dashes[0] || i == dashes[1] || i == dashes[2] || i == dashes[3] {
			if c != '-' {
				return false
			}
		} else if !isHex[c] {
			return false
		}
	}
	return true
}

// tagPrefix is the start of every tag's MAC input for a kind, written once.
var tagPrefix = func() map[Kind][]byte {
	out := map[Kind][]byte{}
	for _, k := range slices.Concat(Generic, []Kind{UUID, Hex40, AWSKeyID, Base64Key, AWSSecret, AzureStorage, SESPassword}, shapes) {
		var b []byte
		for _, p := range []string{"tag", string(k)} {
			b = binary.BigEndian.AppendUint64(b, uint64(len(p)))
			b = append(b, p...)
		}
		out[k] = b
	}
	return out
}()

// Mint returns the canary of the given kind for one client, decoy and
// variable name, and its id.
func (m *Minter) Mint(kind Kind, client, decoy, name string) (value, id string) {
	return m.MintIn("", kind, client, decoy, name)
}

// MintIn is Mint for one period, whatever the caller calls it: the same
// client, decoy and name have another canary in another period. The empty
// period is Mint's. A canary does not say its period; Find finds them all.
func (m *Minter) MintIn(period string, kind Kind, client, decoy, name string) (value, id string) {
	n, _ := sizes(kind)
	from := []string{"nonce", string(kind), client, decoy, name}
	if period != "" {
		from = []string{"nonce in", period, string(kind), client, decoy, name}
	}
	parts := len(from)
	for i := 1; ; i++ { // a few times, where the shape does not allow every value
		nonce := m.mac(from...)[:n]
		id = hex.EncodeToString(nonce)
		raw := append(append([]byte(nil), nonce...), m.tag(kind, nonce)...)
		switch kind {
		case Hex, Hex40, Hex64:
			return hex.EncodeToString(raw), id
		case UUID:
			h := hex.EncodeToString(raw)
			return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], id
		case URLSafe43:
			return base64.RawURLEncoding.EncodeToString(raw), id
		case Alnum20, Alnum24, Alnum32, Alnum40, Alnum48:
			if v := base64.RawURLEncoding.EncodeToString(raw); !strings.ContainsAny(v, "-_") {
				return v, id
			}
		case Base64Key, AWSSecret:
			return base64.StdEncoding.EncodeToString(raw), id
		case SESPassword:
			if v := base64.RawURLEncoding.EncodeToString(raw); !strings.ContainsAny(v, "-_") {
				return "B" + string("ABCDEFGHIJKLMNOP"[raw[0]%16]) + m.fill("xx", nonce) + v, id
			}
		case AzureStorage:
			f := m.fill(strings.Repeat("x", azureFiller+5), nonce)
			return base64.StdEncoding.EncodeToString(raw) + f[:azureFiller] + azureMark + f[azureFiller:] + string("AQgw"[raw[0]%4]) + "==", id
		case AWSKeyID:
			if realAccount(raw) {
				return awsPrefix + base32.StdEncoding.EncodeToString(raw), id
			}
		default:
			s := shaped[kind]
			v := base64.RawURLEncoding.EncodeToString(raw)
			if s.hex {
				v = hex.EncodeToString(raw)
			}
			if !(s.alnum && strings.ContainsAny(v, "-_") || s.letters && strings.ContainsAny(v, "0123456789")) {
				f := m.fill(s.lead+s.filler, nonce)
				return f[:len(s.lead)] + s.prefix + f[len(s.lead):] + v + s.end, id
			}
		}
		from = append(from[:parts], strconv.Itoa(i))
	}
}

// Ends says what of a canary's two ends is its own: how many characters at
// its start and at its end every canary of the kind shares, or nearly, and
// how many bits each character between them carries at least. Whoever
// tells a canary by its ends alone can count on no more.
func Ends(k Kind) (start, end, bits int) {
	switch k {
	case Hex, Hex40, Hex64, UUID: // a dash carries none, but eight characters come before the first
		return 0, 0, 4
	case URLSafe43, Alnum20, Alnum24, Alnum32, Alnum40, Alnum48:
		return 0, 0, 5
	case AWSKeyID:
		return len(awsPrefix) + 1, 0, 5 // and the character after it, whose first bit is set
	case Base64Key:
		return 0, 2, 6 // the padding, and before it a character of four bits
	case AWSSecret:
		return 0, 0, 6
	case SESPassword:
		return 2, 0, 5
	case AzureStorage:
		return 0, azureLen - azureCanary - azureFiller, 5
	}
	s := shaped[k]
	if s.hex {
		return len(s.prefix), 0, 4
	}
	return len(s.lead) + len(s.prefix), len(s.end), 5 // a letter or digit, or a digit of the filler, counted low
}

// realAccount reports whether a key id of these bytes names an account, as
// the tools that read it out of one do: the first bit is set in every id
// since 2019, the next 40 are the account's number, of twelve digits.
func realAccount(raw []byte) bool {
	v := binary.BigEndian.Uint64(raw) >> 16
	return v>>47 == 1 && v&(1<<47-1)>>7 < 1e12
}

// fill draws a filler's characters from the nonce.
func (m *Minter) fill(filler string, nonce []byte) string {
	const alnum = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	out := []byte(filler)
	var r []byte
	for i, c := range out {
		if i%sha256.Size == 0 {
			r = m.mac("filler", string(nonce), strconv.Itoa(i))
		}
		switch b := int(r[i%sha256.Size]); {
		case c == 'x':
			out[i] = alnum[b%len(alnum)]
		case c == '?':
			out[i] = alnum[10+b%52]
		case c == '0' && (i == 0 || out[i-1] == '-'):
			out[i] = alnum[1+b%9]
		case c == '0':
			out[i] = alnum[b%10]
		}
	}
	return string(out)
}

// verify checks one candidate with s, which the caller holds for the whole
// search. Only a canary costs an allocation: every request is searched, and
// most of what is checked is turned down.
func (s *macState) verify(k Kind, token []byte) (Hit, bool) {
	s.h.Reset()
	n, t := sizes(k)
	var size int
	var err error
	switch k {
	case AWSKeyID:
		if base32.StdEncoding.DecodedLen(len(token)-len(awsPrefix)) > len(s.raw) {
			return Hit{}, false
		}
		size, err = base32.StdEncoding.Decode(s.raw[:], token[len(awsPrefix):])
	case Base64Key, AWSSecret:
		if base64.StdEncoding.DecodedLen(len(token)) > len(s.raw) {
			return Hit{}, false
		}
		size, err = base64.StdEncoding.Decode(s.raw[:], token)
	case Hex, Hex40, Hex64, OpenRouter:
		if hex.DecodedLen(len(token)) > len(s.raw) {
			return Hit{}, false
		}
		size, err = hex.Decode(s.raw[:], token)
	case SESPassword:
		if len(token) != sesLen || token[0] != 'B' || token[1] < 'A' || token[1] > 'P' {
			return Hit{}, false
		}
		size, err = base64.RawURLEncoding.Decode(s.raw[:], token[sesLen-40:])
	case AzureStorage:
		if len(token) != azureLen || string(token[azureCanary+azureFiller:][:len(azureMark)]) != azureMark {
			return Hit{}, false
		}
		size, err = base64.StdEncoding.Decode(s.raw[:], token[:azureCanary])
	case UUID:
		if len(token) != uuidLen {
			return Hit{}, false
		}
		var plain [32]byte
		n := 0
		for _, c := range token {
			if c != '-' {
				plain[n%len(plain)] = c
				n++
			}
		}
		if n != len(plain) {
			return Hit{}, false
		}
		size, err = hex.Decode(s.raw[:], plain[:])
	default: // letters and digits, or the canary in a shaped key
		size, err = base64.RawURLEncoding.Decode(s.raw[:], token)
	}
	if err != nil || size != n+t {
		return Hit{}, false
	}
	s.h.Write(tagPrefix[k])
	s.write(s.raw[:n])
	want := s.h.Sum(s.sum[:0])[:t]
	if k == UUID {
		versioned(want)
	}
	if !hmac.Equal(s.raw[n:size], want) {
		return Hit{}, false
	}
	value := string(token)
	if k == Hex || k == Hex40 || k == Hex64 || k == UUID {
		value = strings.ToLower(value)
	}
	return Hit{k, hex.EncodeToString(s.raw[:n]), value}, true
}

// Find returns every canary of this deployment in data, each once. A canary
// is only looked for as a whole token: a maximal run of its alphabet with
// exactly its length, or for hex up to four of them end to end, the way a
// 128-character key such as Rails' secret_key_base is served, or a UUID's
// five with a dash between them. Longer
// identifiers are skipped unverified, except that "/" is in the base64
// alphabet: a base64 canary may also start right after a slash, and one
// without padding end right before one, as in a URL path. A shaped key is
// its prefix and its length, with none of its alphabet either side. So is a
// secret of letters and digits, or of URL-safe base64: a run of exactly one of
// their lengths.
// A percent-escape next to a canary ("%3A" + value) extends the run, so
// callers scan URL-encoded input in its decoded form as well.
//
// Every candidate is checked, each distinct one once, and turning one down
// allocates nothing: a MiB of well-formed candidates is 30,000 to 100,000
// HMACs, some tens of milliseconds, and a limit on how many would let a
// few KiB of padding hide a canary.
func (m *Minter) Find(data []byte) []Hit {
	var hits []Hit
	var found map[string]bool
	st := m.state()
	defer m.macs.Put(st)
	tried := map[uint64]bool{}
	add := func(k Kind, token []byte) {
		sum := maphash.Bytes(dedupe, token)
		if tried[sum] {
			return
		}
		tried[sum] = true
		if h, ok := st.verify(k, token); ok && !found[h.Value] { // one value, however it is cased
			if found == nil {
				found = map[string]bool{}
			}
			found[h.Value] = true
			hits = append(hits, h)
		}
	}
	runs(data, isHex, func(s, e int) {
		switch e - s {
		case 40:
			add(Hex40, data[s:e])
		case 64:
			add(Hex64, data[s:e])
		}
		if n := e - s; n%32 == 0 && n <= 128 {
			for i := s; i < e; i += 32 {
				add(Hex, data[i:i+32])
			}
		} else if n == 34 && data[s] == 'A' && data[s+1] == 'C' { // a Twilio account's id
			add(Hex, data[s+2:e])
		} else if u := s + uuidLen; n == 8 && u <= len(data) && isUUID(data[s:u]) && (u == len(data) || !isHex[data[u]]) {
			add(UUID, data[s:u])
		}
	})
	runs(data, isUpperAlnum, func(s, e int) {
		if run := data[s:e]; len(run) == len(awsPrefix)+16 && string(run[:len(awsPrefix)]) == awsPrefix {
			add(AWSKeyID, run)
		}
	})
	// "=" is padding, not part of the run: in key=VALUE it comes first.
	// A run of slashes would make nearly every byte a candidate, so those
	// after a slash are verified only so many times per call.
	afterSlash := 64
	runs(data, isBase64, func(s, e int) {
		pad := e < len(data) && data[e] == '='
		try := func(k Kind, p int, token []byte) {
			if p > s {
				if afterSlash == 0 {
					return
				}
				afterSlash--
			}
			add(k, token)
		}
		for p := s; p < e && (p == s || afterSlash > 0); p++ {
			if p > s && data[p-1] != '/' {
				continue
			}
			if p+43 == e && pad && (e+1 == len(data) || data[e+1] != '=') {
				try(Base64Key, p, data[p:e+1])
			}
			if q := p + azureLen - 2; q == e && e+1 < len(data) && data[e] == '=' && data[e+1] == '=' && (e+2 == len(data) || data[e+2] != '=') {
				try(AzureStorage, p, data[p:e+2])
			}
			if q := p + 40; q == e && !pad || q < e && data[q] == '/' {
				try(AWSSecret, p, data[p:q])
			}
		}
	})
	clear(tried) // the same characters are another kind's too
	runs(data, isAlnum, func(s, e int) {
		if k, ok := alnums[e-s]; ok {
			add(k, data[s:e])
		} else if e-s == sesLen {
			add(SESPassword, data[s:e])
		}
	})
	runs(data, isURL64, func(s, e int) {
		if e-s == 43 {
			add(URLSafe43, data[s:e])
		}
	})
	// A shaped key's prefix is in its own alphabet, so it is looked for by
	// that rather than as a run.
	for _, k := range shapes {
		f := shaped[k]
		clear(tried) // another kind may have turned the same characters down
		for i := 0; ; i++ {
			j := bytes.Index(data[i:], []byte(f.prefix))
			if j < 0 {
				break
			}
			i += j
			s := i + len(f.prefix) + len(f.filler)
			e := s + f.encoded()
			end := e + len(f.end)
			if end > len(data) {
				break
			}
			i := i - len(f.lead) // where the key starts
			if i >= 0 && fits(data[i:i+len(f.lead)], f.lead) && (i == 0 || !isURL64[data[i-1]]) && (end == len(data) || !isURL64[data[end]]) &&
				all(data[s:e], isURL64) && fits(data[s-len(f.filler):s], f.filler) && string(data[e:end]) == f.end {
				n := len(hits)
				if add(k, data[s:e]); len(hits) > n {
					hits[n].Value = string(data[i:end])
				}
			}
		}
	}
	return hits
}

// dedupe keys the candidates a call has checked. A collision only skips a
// check; with a seed drawn at start, no client can aim for one.
var dedupe = maphash.MakeSeed()

// runs calls f with the bounds of every maximal run of bytes in the set.
func runs(data []byte, in *[256]bool, f func(start, end int)) {
	start := -1
	for i := 0; i <= len(data); i++ {
		if i < len(data) && in[data[i]] {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			f(start, i)
			start = -1
		}
	}
}

// The alphabets, as tables: every request is searched, and a table is read
// faster than a function is called.
var isHex, isUpperAlnum, isBase64 = set("0123456789abcdefABCDEF"), set("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
	set("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ+/")
var isAlnum = set("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
var isURL64 = set("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_")

func all(b []byte, in *[256]bool) bool {
	for _, c := range b {
		if !in[c] {
			return false
		}
	}
	return true
}

// fits reports whether b could be the filler: a client writes what it likes
// there, and what is found goes on as text.
func fits(b []byte, filler string) bool {
	for i, c := range b {
		switch f := filler[i]; f {
		case 'x':
			if !isURL64[c] || c == '-' || c == '_' {
				return false
			}
		case '?':
			if !isAlnum[c] || c <= '9' {
				return false
			}
		case '0':
			if c < '0' || c > '9' {
				return false
			}
		default:
			if c != f {
				return false
			}
		}
	}
	return true
}

func set(chars string) *[256]bool {
	var t [256]bool
	for i := range len(chars) {
		t[chars[i]] = true
	}
	return &t
}
