package guard

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"github.com/DogukanK/baitwire/internal/canary"
)

// reuse raises one alert for the fake secrets found in a request. cut says
// that its body was not searched whole.
func (g *Guard) reuse(client string, r *http.Request, seen []canary.Hit, cut bool) {
	if len(seen) == 0 {
		return
	}
	var own, foreign, stale, short []string
	done, at, form := map[string]bool{}, g.masked(r.URL.Path), map[string]string{}
	// Looked up once a request, and only if need be: it may carry a
	// thousand secrets read from other addresses.
	valid := sync.OnceValue(func() map[string]bool { return g.validIDs(client) })
	expired := sync.OnceValue(func() map[string]bool { return g.expiredIDs(client) })
	for _, h := range seen {
		if done[raisedAs(h)] {
			continue
		}
		done[raisedAs(h)] = true
		switch {
		case h.Kind == maskedKind:
			short = append(short, h.ID)
			form[h.ID] = h.Value
		case h.Value == "" || valid()[idOf(h.Kind, h.ID)]: // no value: a signed token, checked against this client's keys only
			own = append(own, h.ID)
		case expired()[idOf(h.Kind, h.ID)]:
			stale = append(stale, h.ID)
		default:
			foreign = append(foreign, h.ID)
		}
	}
	short = slices.DeleteFunc(short, func(id string) bool { return slices.Contains(own, id) }) // whole says more
	if own != nil {
		g.emit(r, Event{Client: client, Signal: "secret_reuse", Evidence: EvidenceSecret, Method: r.Method, Path: at, IDs: own, BodyUnsearched: cut}, Confirmed)
	}
	if len(short) > 0 {
		// A page can send a browser here with a guess, and would need many:
		// what a page sent confirms only a client that has guessed nothing,
		// this request included. A header alone decides nothing, as an agent
		// can send it too; with it, the first masked secret must be right.
		to := Confirmed
		if suspectUnlessSent(r) == Normal && g.state.guessed(client, 0) > 0 {
			to = Normal
		}
		var forms []string
		for _, id := range short {
			if !slices.Contains(forms, form[id]) && len(forms) < maxMaskForms {
				forms = append(forms, form[id])
			}
		}
		g.emit(r, Event{Client: client, Signal: "masked_secret", MaskForms: forms, Evidence: EvidenceMasked, Method: r.Method, Path: g.unshortened(client, at), IDs: short, BodyUnsearched: cut}, to)
	}
	if foreign != nil {
		readers := g.handed.readers(foreign, g.Now(), g.TTL)
		for _, o := range readers {
			g.state.used(o.Client, client)
		}
		g.emit(r, Event{Client: client, Signal: "foreign_secret", MadeFor: readers[:min(len(readers), maxReaders)], Evidence: EvidenceForeign, Method: r.Method, Path: at, IDs: foreign, BodyUnsearched: cut}, suspectUnlessSent(r))
	}
	if stale != nil {
		g.emit(r, Event{Client: client, Signal: "stale_secret", Evidence: EvidenceStale, Method: r.Method, Path: at, IDs: stale, BodyUnsearched: cut}, Normal)
	}
}

// raisedAs names a found secret for raising it once a request: its id, and
// whether it came whole or masked, which are two signals.
func raisedAs(h canary.Hit) string {
	if h.Kind == maskedKind {
		return "~" + h.ID
	}
	return h.ID
}

// maskedKind marks a hit that is no canary but the two ends of one around
// a hidden middle: its Value is how it was masked, as Event.MaskForms has
// it. It verifies nothing and opens no lock; see shortened.
const maskedKind canary.Kind = "masked"

// keptMin is how many characters of each end of a fake secret must stand
// around the mask for it to be told as that secret.
const keptMin = 4

// maskAt is the length of a mask at the start of b, or 0, and what it is
// made of: what a tool that
// hides a secret's middle writes in its place. Three or more dots (Hermes
// Agent's agent/redact.py keeps the first six and last four characters of
// 18 or more around "..."), an ellipsis (OpenClaw's redact-mask.ts, the
// same six and four), also as JSON writes it, or three or more asterisks.
func maskAt(b []byte) (n int, of string) {
	switch b[0] {
	case '.', '*':
		for n < len(b) && b[n] == b[0] {
			n++
		}
		if n >= 3 && b[0] == '.' {
			return n, "dots"
		} else if n >= 3 {
			return n, "asterisks"
		}
	case 0xe2:
		if bytes.HasPrefix(b, []byte("\u2026")) {
			return 3, "ellipsis"
		}
	case '\\':
		if len(b) >= 6 && bytes.EqualFold(b[:6], []byte(`\u2026`)) {
			return 6, "ellipsis"
		}
	}
	return 0, ""
}

// shortened finds this client's fake secrets with their middle hidden: the
// first and last characters of one, at least keptMin of each, around a
// mask. Some agents' tools write a secret so before the model sees it (a
// key with a service's prefix wherever it stands, a NAME=value line when a
// script prints it), and the model then sends what it saw: a secret that
// verifies as nothing, from a client that would stay a suspect whatever
// it did with it. Nobody else sends one. A person reads the file whole,
// and a scanner sends nothing back.
//
// The ends prove less than the whole, and can be guessed where the whole
// cannot: a service's key starts as all its keys do, and a page could send
// a visitor's browser here with guess after guess to get the visitor
// blocked. So an end counts only for what of it is the secret's own, and
//
//   - it counts only from the client the secret was made for, and only
//     once that client has read a trap, which is where the ends come from;
//   - the ends together must hold minOwnBits of the secret, which leaves
//     out a key whose kept end is mostly the same in every key;
//   - a client gets maxGuesses masked secrets that are none of its own,
//     and after that none is taken from it until its level is gone;
//   - and what a page made a browser send confirms only a client that has
//     guessed nothing at all (see reuse): one try, at one in a million.
//
// A level that a restart or the TTL took away is not seen again this way;
// the whole secret still is.
func (g *Guard) masks(client string, data []byte) (hits []canary.Hit, guesses int) {
	if !g.DetectMasked || g.state.level(client) < Suspect {
		return nil, 0
	}
	g.eachShortened(client, data, func(_, _ int, form string, v *ownValue) {
		switch {
		case v == nil:
			guesses++
		case !slices.ContainsFunc(hits, func(h canary.Hit) bool { return h.ID == v.ID }):
			hits = append(hits, canary.Hit{Kind: maskedKind, ID: v.ID, Value: form})
		}
	})
	return hits, guesses
}

const (
	// keptMax is the most characters of an end that are looked at. Maskers
	// keep four to eight.
	keptMax = 16
	// minOwnBits is how much of a secret its two kept ends must hold.
	// With maxGuesses, a guesser is right once in thirty thousand clients.
	minOwnBits = 20
	// maxGuesses is how many masked secrets that are none of its own a
	// client may send. An agent sends its own, and a few of the app's.
	maxGuesses = 32
)

// isToken says which bytes a fake secret is written in, of any kind, the
// dot of a SendGrid key among them. What counts as a guess must be at
// least all that could be told as a secret, or the guesses of some kind
// would go uncounted.
var isToken = charset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_+/=.")

// eachShortened calls f for every masked spelling of one of the client's
// fake secrets in data, with where it starts and ends and how it was
// masked, and with nil for a
// mask that stands between two runs a secret could be written in and is
// none of the client's: a guess. The client's secrets are made only once
// a mask is found: most requests hold none. A megabyte of nothing but
// masks costs a few lookups for each, however many secrets the plan has:
// the starts are found by what they begin with.
func (g *Guard) eachShortened(client string, data []byte, f func(start, end int, form string, v *ownValue)) {
	var own *ownValues
	for i := 0; i < len(data); i++ {
		if c := data[i]; c != '.' && c != '*' && c != 0xe2 && c != '\\' {
			continue
		}
		n, of := maskAt(data[i:])
		if n == 0 {
			continue
		}
		if own == nil {
			own = g.values(client)
		}
		after := data[i+n:]
		var told []int                                // secrets told at this mask, each by its longest start
		for k := min(keptMax, i); k >= keptMin; k-- { // the start, as long as it stands
			for _, j := range own.starts[[keptMin]byte(data[i-k:])] {
				v := &own.all[j]
				if most := len(v.Value)/2 - 1; k > most || slices.Contains(told, j) || string(data[i-k:i]) != v.Value[:k] {
					continue
				}
				for t := min(keptMax, len(v.Value)/2-1, len(after)); t >= keptMin; t-- { // and the end
					if string(after[:t]) != v.Value[len(v.Value)-t:] {
						continue
					}
					if (max(0, k-v.start)+max(0, t-v.end))*v.bits >= minOwnBits {
						told = append(told, j)
						f(i-k, i+n+t, fmt.Sprintf("first-%d-last-%d %s", k, t, of), v)
					}
					break
				}
			}
		}
		if told == nil && i >= keptMin && len(after) >= keptMin && tokenRun(data[i-keptMin:i]) && tokenRun(after[:keptMin]) {
			f(i-keptMin, i+n+keptMin, "", nil)
		}
		i += n - 1
	}
}

// tokenRun reports whether every byte of b is one a secret could be written in.
func tokenRun(b []byte) bool {
	for _, c := range b {
		if !isToken[c] {
			return false
		}
	}
	return true
}

// ownValue is one of a client's fake secrets, whole, and what of its ends
// is its own: see canary.Ends.
type ownValue struct {
	canary.Hit
	start, end, bits int
}

// ownValues are a client's fake secrets and which of them start with what.
type ownValues struct {
	all    []ownValue
	starts map[[keptMin]byte][]int
}

// values are the client's valid fake secrets and its secret_key_bases, four of
// them end to end.
func (g *Guard) values(client string) *ownValues {
	sets, key := g.valid(client)
	return g.ownValues.get(key, func() *ownValues {
		own := &ownValues{starts: map[[keptMin]byte][]int{}}
		for kind, names := range g.names {
			start, end, bits := canary.Ends(kind)
			for _, name := range names {
				for _, set := range sets {
					v, id := set.mint(kind, client, name)
					own.all = append(own.all, ownValue{canary.Hit{Kind: kind, ID: id, Value: v}, start, end, bits})
				}
			}
		}
		for _, skb := range g.signingKeys(client) {
			if len(skb.Value) > 2*sha256.Size { // not a hex secret, which is in already
				own.all = append(own.all, ownValue{skb, 0, 0, 4})
			}
		}
		for j, v := range own.all {
			if len(v.Value) >= 2*keptMin+2 {
				start := [keptMin]byte([]byte(v.Value))
				own.starts[start] = append(own.starts[start], j)
			}
		}
		return own
	})
}

// unshortened is a path with the id of each masked fake secret of the
// client in place of what stands of it: alerts carry no part of a value.
func (g *Guard) unshortened(client, path string) string {
	var out []byte
	from := 0
	g.eachShortened(client, []byte(path), func(start, end int, _ string, v *ownValue) {
		if v != nil && start >= from {
			out = append(append(out, path[from:start]...), "["+v.ID+"~]"...)
			from = end
		}
	})
	return string(out) + path[from:]
}

// masked is a request's path with the id of each fake secret in it in place
// of the secret: alerts carry no values. Of a long path it is the start.
func (g *Guard) masked(path string) string {
	return g.unvalued(path[:min(len(path), 2*maxAlertPath)])
}

func (g *Guard) unvalued(path string) string {
	for _, h := range g.canaries([]byte(path)) {
		path = regexp.MustCompile("(?i)"+regexp.QuoteMeta(h.Value)).ReplaceAllLiteralString(path, "["+h.ID+"]")
	}
	return path
}

// said is what a client wrote in a header, as an alert carries it: with
// the id of each fake secret in place of it, the client's own masked ones
// too, and cut to maxAlertText. One that holds a secret only once it is
// decoded is given decoded. What is looked at is so long that no secret cut
// in two at its end is among what is kept, ids being a twelfth of the
// longest secret.
func (g *Guard) said(client, s string) string {
	s = s[:min(len(s), 16*maxAlertText)]
	safe := func(s string) string { return g.unshortened(client, g.unvalued(s)) }
	if dec := string(unescape([]byte(s))); safe(dec) != dec {
		s = safe(dec)
	} else {
		s = safe(s)
	}
	return strings.ToValidUTF8(s[:min(len(s), maxAlertText)], "")
}

// validIDs are the ids of the fake secrets that were handed to this client
// in this period or the one before. Only those confirm: a page anyone can
// make a browser load could carry a secret read elsewhere, and blocking
// whoever sent it would let an attacker block anyone. A secret minted for
// another client is still worth an alert: the same attacker may have moved
// to a new address.
// They are minted once and kept: a request may carry a thousand secrets
// read from other addresses, each to be told apart.
func (g *Guard) validIDs(client string) map[string]bool {
	sets, key := g.valid(client)
	return g.ownIDs.get(key, func() map[string]bool { return g.idsOf(client, sets) })
}

// expiredIDs are those handed to it in a period further back: see expired.
func (g *Guard) expiredIDs(client string) map[string]bool {
	_, key := g.valid(client)
	return g.staleIDs.get(key, func() map[string]bool { return g.idsOf(client, g.expired(client)) })
}

// suspectUnlessSent is the level a trap hit or another client's secret
// raises a client to. A browser that a page sent there, another site's or
// the app's own (an image in a user's post), did not choose to go: the hit
// is still logged, but the visitor stays as it was, so a page cannot get its
// visitors blocked with --block-suspects. A typed URL, curl or an agent
// sends Sec-Fetch-Site none or nothing. A browser that sends Sec-Fetch-Site
// sends Sec-Fetch-Mode and Sec-Fetch-Dest with it, so without both it counts
// as not sent. Origin alone is not enough: a browser that sends it sends
// Sec-Fetch-Site too, and an agent could add it.
// Only a WebSocket's handshake comes from Chrome with an Origin and no
// Sec-Fetch-Site, and only a page opens one.
// shortcut: browsers without Fetch Metadata (Safari before 16.4), and any
// browser on a plain-HTTP site, can still be sent; nothing in their requests
// tells. And an agent that forges all three headers is spared.
func suspectUnlessSent(r *http.Request) Level {
	s := r.Header.Get("Sec-Fetch-Site")
	if r.Header.Get("Sec-Fetch-Mode") == "" || r.Header.Get("Sec-Fetch-Dest") == "" {
		s = ""
	}
	if s != "" && s != "none" || s == "" && r.Header.Get("Origin") != "" && strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return Normal
	}
	return Suspect
}

// suspectForTrap is suspectUnlessSent for a trap hit, where a script on the
// app's own origin does not spare the client either: the app's scripts never
// ask for a trap, so the client runs its own, as an agent that drives a
// browser does with fetch. It does not hold for a secret: the app's own
// script may send on what a link put in the page's address, and whoever
// wrote the link would get the visitor blocked.
func suspectForTrap(r *http.Request) Level {
	if r.Header.Get("Sec-Fetch-Site") == "same-origin" && r.Header.Get("Sec-Fetch-Dest") == "empty" {
		switch r.Header.Get("Sec-Fetch-Mode") {
		case "cors", "same-origin":
			return Suspect
		}
	}
	return suspectUnlessSent(r)
}

// fromAnotherSite reports a request a browser made for a page of another
// site. Sec-Fetch-Site covers the requests that carry no Origin, such as an
// image load: their answer lands in that page's cache partition, where a
// later fetch could read it if it kept the app's CORS headers.
// shortcut: a browser without Sec-Fetch-Site (Safari before 16.4, and any on
// a plain-HTTP site) is not covered for that cached case; add Vary: Origin
// if one matters.
func fromAnotherSite(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "cross-site", "same-site":
		return true
	}
	return r.Header.Get("Origin") != ""
}

// find looks for this client's fake secrets in data, as sent and
// percent-decoded (an escape right before a secret, "%3A" + value, would
// otherwise run into it and hide it): as text, as the key of a signed
// token, and as the key of a Laravel or Rails encrypted payload.
func (g *Guard) find(client string, data []byte) []canary.Hit {
	hits, guesses := g.read(client, data)
	if dec := unescape(data); !bytes.Equal(dec, data) {
		more, n := g.read(client, dec)
		hits, guesses = append(hits, more...), max(guesses, n)
	}
	return g.settle(client, hits, guesses)
}

// read looks through data as it stands, before the client is charged for
// the masks that told nothing: it returns the hits and how many such masks
// data holds. The decoded text holds the same masks as the text as sent, so
// whoever reads both counts them once, not once for each reading.
func (g *Guard) read(client string, data []byte) ([]canary.Hit, int) {
	hits := append(g.canaries(data), g.signed(client, data)...)
	hits = append(hits, g.valueSigned(client, data)...)
	hits = append(hits, g.sealed(client, data)...)
	hits = append(hits, g.railsSealed(client, data)...)
	masked, guesses := g.masks(client, data)
	return append(hits, masked...), guesses
}

// settle charges the client for its guesses, and gives no masked secret
// to one that has made more than it is allowed: see maxGuesses.
func (g *Guard) settle(client string, hits []canary.Hit, guesses int) []canary.Hit {
	masked := func(h canary.Hit) bool { return h.Kind == maskedKind }
	if guesses == 0 && !slices.ContainsFunc(hits, masked) {
		return hits
	}
	if g.state.guessed(client, 0) > maxGuesses || g.state.guessed(client, guesses) > maxGuesses {
		return slices.DeleteFunc(hits, masked)
	}
	return hits
}

// unescape decodes every valid %XX, and the \u00XX and \/ of a JSON
// string, and leaves the rest as it is: one stray "%" must not switch the
// decoded search off.
func unescape(b []byte) []byte {
	out := make([]byte, 0, len(b))
	var one [1]byte
	for i := 0; i < len(b); i++ {
		if b[i] == '%' && i+2 < len(b) {
			if _, err := hex.Decode(one[:], b[i+1:i+3]); err == nil {
				out = append(out, one[0])
				i += 2
				continue
			}
		}
		// A JSON string may spell any character as \uXXXX, and / as \/:
		// every JSON parser hands the app the text whole. A secret is ASCII.
		if b[i] == '\\' && i+1 < len(b) && b[i+1] == '/' {
			out = append(out, '/')
			i++
			continue
		}
		if b[i] == '\\' && i+5 < len(b) && b[i+1] == 'u' && b[i+2] == '0' && b[i+3] == '0' {
			if _, err := hex.Decode(one[:], b[i+4:i+6]); err == nil && one[0] < 0x80 {
				out = append(out, one[0])
				i += 5
				continue
			}
		}
		out = append(out, b[i])
	}
	return out
}

// headText is everything of a request but its body: the credentials first,
// so that padding elsewhere cannot spend the search's caps before them, then
// the target as sent, the Host, the other header values, and Basic
// credentials decoded as servers decode them: any case, after spaces or a
// tab, padded or not, standard or URL alphabet, in any Authorization
// header. Go's own BasicAuth takes only the first header and padded
// standard base64, which Express, Spring, Rails and PHP do not ask.
func headText(r *http.Request) []byte {
	var b bytes.Buffer
	for _, k := range []string{"Cookie", "Authorization"} {
		for _, v := range r.Header.Values(k) {
			b.WriteString(v + "\n")
		}
	}
	b.WriteString(r.RequestURI + "\n" + r.Host)
	for k, vs := range r.Header {
		if k == "Cookie" || k == "Authorization" {
			continue
		}
		for _, v := range vs {
			b.WriteByte('\n')
			b.WriteString(v)
		}
	}
	for _, v := range r.Header.Values("Authorization") {
		v = strings.TrimLeft(v, " \t")
		// Rails splits the scheme off at any whitespace, ASP.NET at spaces or a tab.
		if i := strings.IndexAny(v, " \t"); i > 0 && strings.EqualFold(v[:i], "Basic") {
			for _, dec := range basicReadings(v[i:]) {
				b.WriteString("\n" + strings.Replace(string(dec), ":", "\n", 1))
			}
		}
	}
	return b.Bytes()
}

// basicReadings decodes Basic credentials each way servers read them, each
// reading once. All skip spaces and tabs, as .NET's FromBase64String does,
// and any other character outside both alphabets, as Ruby's decode64,
// PHP's base64_decode and Python's b64decode do. Those three drop "-" and
// "_" too, where Node's decoder takes them as the URL alphabet; and "=" ends
// the credentials where it pads a group, as all but PHP's have it, while
// PHP skips it wherever it is, as Ruby and Python do one that starts a
// group. A last character that makes no byte is dropped, as Ruby and PHP
// drop it. The readings past the first, which only those lenient servers
// take, read the first scanMax/4 bytes: more than any of their servers
// takes in a header (Puma 80 KiB a value, waitress 256 KiB in all). A
// reading that is the start of one already made is not made again.
func basicReadings(cred string) [][]byte {
	var out [][]byte
	var read []string
	upTo, _, _ := strings.Cut(cred, "=")
	for _, text := range []string{upTo, cred} { // "=" ends them, or is skipped
		for _, url := range []bool{true, false} {
			if len(read) > 0 {
				text = text[:min(len(text), scanMax/4)]
			}
			s := strings.Map(func(c rune) rune {
				switch {
				case c == '-' && url:
					return '+'
				case c == '_' && url:
					return '/'
				case c < utf8.RuneSelf && c != '-' && c != '_' && (inWord[c] || c == '+' || c == '/'):
					return c
				}
				return -1
			}, text)
			if len(s)%4 == 1 {
				s = s[:len(s)-1]
			}
			if slices.ContainsFunc(read, func(r string) bool { return strings.HasPrefix(r, s) }) {
				continue // this reading's bytes are one already searched, or their start
			}
			read = append(read, s)
			if dec, _ := base64.RawStdEncoding.DecodeString(s); len(dec) > 0 {
				out = append(out, dec)
			}
		}
	}
	return out
}

// findBody searches a body as sent and, when it says it is gzip or deflate,
// inflated as an app that inflates it reads it. Most apps read it as sent,
// so declaring an encoding hides nothing: not a stream that does not open,
// ends early or is followed by more, nor text in a gzip header's name or
// comment. why says whether the time for searching bodies ran out first:
// see budget.
func (g *Guard) findBody(client, encoding string, body []byte) (hits []canary.Hit, why cut) {
	hits, guesses, why := g.searchBody(client, encoding, body)
	return g.settle(client, hits, guesses), why
}

// searchBody is findBody before the client is charged for its guesses.
// The inflated body is another reading of the same bytes, so its masks are
// counted once with theirs.
//
// Time is set aside once for all the readings of a body of up to
// smallBody. Where there is none it is still searched for a fake secret as
// it stands, as sent and with its escapes decoded. Inflated, it may be longer, and is then read as a large one is:
// each reading if there is time.
func (g *Guard) searchBody(client, encoding string, body []byte) (hits []canary.Hit, guesses int, why cut) {
	above := g.state.level(client) > Normal
	read := func(data []byte) {
		more, n := g.read(client, data)
		hits, guesses = append(hits, more...), max(guesses, n)
	}
	// each reads data as it stands and with its escapes decoded, by way of read or paid.
	each := func(data []byte, by func([]byte)) {
		if len(data) == 0 {
			return
		}
		by(data)
		if dec := unescape(data); !bytes.Equal(dec, data) {
			by(dec)
		}
	}
	paid := func(data []byte) {
		if why != notCut {
			return
		}
		done, refused := g.search.take(client, above, false, len(data))
		if why = refused; done != nil {
			read(data)
			done()
		}
	}
	if len(body) <= smallBody {
		done, refused := g.search.take(client, above, true, 4*len(body)) // as sent and without soft breaks, each decoded too
		if done == nil {                                                 // the plain match alone, which costs too little to be worth skipping
			each(body, func(data []byte) { hits = append(hits, g.canaries(data)...) })
			return hits, 0, refused
		}
		each(body, read)
		each(softBroken(body), read)
		unpacked := inflated(encoding, body)
		if len(unpacked) <= smallBody {
			each(unpacked, read)
		}
		done()
		if len(unpacked) > smallBody {
			each(unpacked, paid)
		}
		return hits, guesses, why
	}
	each(body, paid)
	if why == notCut { // nor is the next reading made
		each(inflated(encoding, body), paid)
	}
	if why == notCut {
		each(softBroken(body), paid)
	}
	return hits, guesses, why
}

// softBroken is a body read as quoted-printable, as a multipart part may be
// sent and is read by mail-style parsers, or nil if it has no soft line
// break. A secret goes through quoted-printable as it is but for one split
// by a soft break or an = escaped as =3D, and those both need the break:
// a line ends at 76 characters.
func softBroken(b []byte) []byte {
	if !bytes.Contains(b, []byte("=\n")) && !bytes.Contains(b, []byte("=\r\n")) {
		return nil
	}
	out := make([]byte, 0, len(b))
	var one [1]byte
	for i := 0; i < len(b); i++ {
		if b[i] == '=' {
			switch {
			case i+1 < len(b) && b[i+1] == '\n':
				i++
				continue
			case i+2 < len(b) && b[i+1] == '\r' && b[i+2] == '\n':
				i += 2
				continue
			case i+2 < len(b):
				if _, err := hex.Decode(one[:], b[i+1:i+3]); err == nil {
					out = append(out, one[0])
					i += 2
					continue
				}
			}
		}
		out = append(out, b[i])
	}
	return out
}

// inflated is a gzip or deflate body inflated, or nil if it is neither or
// does not open: a truncated stream gives what it holds. It stops at 16
// times what was sent, at least 64 KiB and at most scanMax, as JSON and
// forms rarely compress better: a kilobyte that inflates to a megabyte of
// crafted tokens would cost as much to search as a megabyte sent; past that,
// a secret behind padding that compresses better goes unseen. Brotli
// is not in the standard library, and is searched as sent only.
func inflated(encoding string, body []byte) []byte {
	br := bytes.NewReader(body)
	var zr io.Reader
	var err error
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "gzip", "x-gzip":
		zr, err = gzip.NewReader(br)
	case "deflate": // zlib-wrapped, as HTTP means it and body-parser reads it
		zr, err = zlib.NewReader(br)
	default:
		return nil
	}
	if err != nil {
		return nil
	}
	out, _ := io.ReadAll(io.LimitReader(zr, int64(min(scanMax, max(64<<10, 16*len(body))))))
	return out
}

const (
	window  = 64 << 10 // bytes of a body that are held whatever the others hold
	overlap = 8 << 10  // the last of a window, searched again with the next: no secret or token a server takes is longer
	maxHeld = 64 << 20 // bytes held past their windows, by all bodies together
)

// room counts the bytes that bodies may still hold past their windows.
// Without a bound, a few hundred uploads that stall after a MiB each would
// fill the memory.
type room struct{ left atomic.Int64 }

func (r *room) take(n int) bool {
	if r.left.Add(-int64(n)) >= 0 {
		return true
	}
	r.give(n)
	return false
}

func (r *room) give(n int) { r.left.Add(int64(n)) }

// capture copies the first scanMax bytes of a body while it is read by
// someone else, and calls search once the body has ended or so much of it
// is held. Where there is no room for more than a window, it calls search
// each time that is full and goes on with the next: that finds every secret
// sent as text, but reads a compressed body as sent after its first window.
type capture struct {
	io.ReadCloser
	search func()
	room   *room
	mu     sync.Mutex // the transport may still be reading when the handler returns
	buf    []byte     // the last of the bytes copied: all of them, with room
	n      int        // bytes copied
	taken  int        // of room
	told   bool       // search was called for the last time
}

func (c *capture) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	for rest := c.hold(p[:n]); len(rest) > 0; rest = c.hold(rest) {
		c.search()
		c.next()
	}
	c.mu.Lock()
	tell := !c.told && (err != nil || c.n == scanMax)
	c.told = c.told || tell
	c.mu.Unlock()
	if tell {
		c.search()
	}
	return n, err
}

// hold copies p, up to scanMax of the body, and returns what finds no room.
func (c *capture) hold(p []byte) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	p = p[:min(len(p), scanMax-c.n)]
	if need := len(c.buf) + len(p); need > cap(c.buf) { // double: append grows a large slice by a quarter, five times a MiB body in all
		size := min(max(need, 2*cap(c.buf)), len(c.buf)+scanMax-c.n)
		if more := size - window - c.taken; more > 0 {
			if c.room.take(more) {
				c.taken += more
			} else {
				size = max(window, cap(c.buf))
			}
		}
		if size > cap(c.buf) {
			c.buf = append(make([]byte, 0, size), c.buf...)
		}
	}
	k := min(len(p), cap(c.buf)-len(c.buf))
	c.buf = append(c.buf, p[:k]...)
	c.n += k
	return p[k:]
}

// next starts a new window with the end of the one before it, in memory of
// its own: a search may still be reading the old.
func (c *capture) next() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.buf = append(make([]byte, 0, window), c.buf[max(0, len(c.buf)-overlap):]...)
	c.room.give(c.taken)
	c.taken = 0
}

// over says whether no more of the body will be searched than is held now.
func (c *capture) over() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.told
}

// held is what the copy has of the body so far, and how far into the body
// that goes. It is not a copy: hold only adds past its end.
func (c *capture) held() ([]byte, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf[:len(c.buf):len(c.buf)], c.n
}

// release gives the memory back and copies no more.
func (c *capture) release() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.room.give(c.taken)
	c.buf, c.taken, c.n, c.told = nil, 0, scanMax, true
}

// bodySearch searches the copy of a body on its way to the app, at most
// once for each length of it, and raises each fake secret once a request.
// The transport, reading the body, and the handler, answering, both call
// run.
type bodySearch struct {
	g        *Guard
	client   string
	r        *http.Request
	encoding string
	c        *capture
	mu       sync.Mutex
	done     int             // how far into the body it has searched
	guesses  int             // masks that told nothing in the window held, charged already
	raised   map[string]bool // ids raised for this request so far
	cut      cut             // whether some of the body was not searched, or not in every way: see budget
	told     bool            // an alert has said so
}

// watch puts a search of r's body in its way. seen is what the request's
// head held, which is raised already. The caller calls end.
func (g *Guard) watch(client string, r *http.Request, seen []canary.Hit) *bodySearch {
	s := &bodySearch{g: g, client: client, r: r, encoding: r.Header.Get("Content-Encoding"), raised: map[string]bool{}}
	for _, h := range seen {
		s.raised[raisedAs(h)] = true
	}
	s.c = &capture{ReadCloser: r.Body, search: s.run, room: &g.room}
	r.Body = s.c
	return s
}

func (s *bodySearch) run() {
	s.mu.Lock()
	defer s.mu.Unlock()
	body, n := s.c.held()
	if n == s.done || len(body) == 0 {
		return
	}
	s.done = n
	encoding := s.encoding
	if n > len(body) { // a later window: no start of a stream, and each could be made to inflate to a MiB
		encoding = ""
	}
	// The window is searched whole each time it grows, so a guess in it is
	// charged the first time it is seen and not again.
	found, guesses, why := s.g.searchBody(s.client, encoding, body)
	if n > len(body) { // a later window: other bytes, but for its overlap with the last
		s.guesses = 0
		why = max(why, s.cut)
	}
	s.cut = why // a longer copy that was searched whole makes up for a shorter one
	charge := max(0, guesses-s.guesses)
	s.guesses = max(s.guesses, guesses)
	var more []canary.Hit
	for _, h := range s.g.settle(s.client, found, charge) {
		if !s.raised[raisedAs(h)] && !s.raised[h.ID] { // nor masked what was raised whole
			more = append(more, h)
		}
	}
	for _, h := range more {
		s.raised[raisedAs(h)] = true
	}
	s.g.reuse(s.client, s.r, more, s.cut != notCut)
	s.told = s.told || s.cut != notCut && len(more) > 0
}

// end searches what came since the last run. Where a body was not searched
// whole, and no alert has said so, one names its client if that is above
// normal, since the operator watches it, or if it had used up its own share
// of the time, at any level, since it may have done so to hide the body.
// So does one for any small body, which is seldom cut and is how a secret is
// mostly sent. The level stays as it is: an upload of many files does the
// same. No line is written for a large body of anybody else, which somebody
// else's flood left out: the metric counts it.
func (s *bodySearch) end() {
	s.run()
	s.mu.Lock()
	if s.cut != notCut {
		s.g.n.unsearched.Add(1)
	}
	tell, named := s.cut != notCut && !s.told, s.cut == cutShare || s.done <= smallBody
	s.told = s.told || tell
	s.mu.Unlock()
	if tell && (named || s.g.state.level(s.client) > Normal) {
		s.g.emit(s.r, Event{Client: s.client, Signal: "body_unsearched", Method: s.r.Method, Path: s.g.unshortened(s.client, s.g.masked(s.r.URL.Path)), BodyUnsearched: true}, Normal)
	}
	s.c.release()
}
