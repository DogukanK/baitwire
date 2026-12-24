package guard

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"html"
	"io"
	"log"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
	"github.com/DogukanK/baitwire/internal/proxy"
)

// listedFile is a dated file trap of fake secrets as a listing shows it.
type listedFile struct {
	d      *Decoy
	mod    time.Time // as the plan dates it
	layout string    // as the listing shows it
}

// at is where a listing shows the file's date: after the link to it, as
// serve-index links /backup/name and nginx's autoindex name, and before the
// next link. -1 if it does not.
func (f listedFile) at(page string) int {
	for _, href := range []string{`href="` + f.d.Path + `"`, `href="` + path.Base(f.d.Path) + `"`} {
		if i := strings.Index(page, href); i >= 0 {
			entry := page[i+len(href):]
			if next := strings.Index(entry, `href="`); next >= 0 {
				entry = entry[:next]
			}
			if j := strings.Index(entry, f.mod.Format(f.layout)); j >= 0 {
				return i + len(href) + j
			}
		}
	}
	return -1
}

// dateOf is a file trap's time for one client, when the trap holds fake
// secrets and so is a copy of the client's own. No client's ETag may be
// another's: a shared cache in front that asked whether one client's copy
// is still current on another's behalf would be told it is, and give the
// second client the first one's secrets. nginx's ETag names only the time
// to the second and the size, which fake secrets do not change, so the
// time moves by an amount drawn from the deployment secret, the client and
// the path, the same on every request: up to 12 days back, one of 2^20
// seconds, and a listing shows each client its own. frac is the fraction
// of a second, in microseconds, that serve-static's and Apache's ETags
// carry and the date does not; it is the client's own too.
//
// A file whose secrets changed was written then. So once the client's
// period began after that date, the file is dated by the period: within the
// 17 minutes before it began, as a deployment that writes its files and then
// starts would leave them. The moment is the client's own as well, one of a
// period's seconds: MinSecretPeriod keeps those many.
func (g *Guard) dateOf(client string, d *Decoy, mod time.Time, set generation) (time.Time, int64) {
	// Every fake secret is minted with no decoy named, so this is none of them.
	_, id := g.Minter.Mint(canary.Hex, client, "mtime", d.Path)
	n, _ := strconv.ParseUint(id, 16, 64) // 48 bits
	mod = mod.Add(-time.Duration(n/1_000_000%(1<<20)) * time.Second)
	if set.period != "" {
		_, id := set.minter.MintIn(set.period, canary.Hex, client, "mtime", d.Path)
		p, _ := strconv.ParseUint(id, 16, 64)
		if written := set.since.Add(-time.Duration(p/1_000_000%(1<<10)) * time.Second); written.After(mod) {
			return written, int64(p % 1_000_000)
		}
	}
	return mod, int64(n % 1_000_000)
}

func sleep(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

func (g *Guard) observe(d time.Duration) {
	g.latMu.Lock()
	g.lat[g.latN%len(g.lat)] = d
	g.latN++
	g.latMu.Unlock()
}

// delay is one of the app's recent answer times, so that trap answers are
// neither instant nor all alike.
func (g *Guard) delay() time.Duration {
	g.latMu.Lock()
	defer g.latMu.Unlock()
	if g.latN == 0 {
		return 0
	}
	return min(g.lat[rand.IntN(min(g.latN, len(g.lat)))], maxDelay)
}

// beside is the app's answer to a made-up name in the trap's folder, asked as
// the client asked for the trap: with its headers and query. What the app
// does with the client, the moment and the size of the request shows there: a
// rate limit's count, a CORS header for its Origin, a 431 for headers too
// large, how long it takes. The trap's path stands in it for the made-up one;
// whole is false if its body is too long to keep or names that still.
func (g *Guard) beside(r *http.Request, d *Decoy) (res *buffered, whole bool) {
	up := r.Clone(r.Context())
	if up.Method != http.MethodHead {
		up.Method = http.MethodGet
	}
	if d.Closed { // which cannot leave a compressed refusal to the app: one it can open is asked for, or none
		offer := up.Header.Values("Accept-Encoding")
		up.Header.Del("Accept-Encoding")
		if weight(offer, "gzip") > 0 {
			up.Header.Set("Accept-Encoding", "gzip")
		}
	}
	up.Body, up.ContentLength, up.TransferEncoding = http.NoBody, 0, nil
	for _, k := range []string{"Content-Length", "Content-Type", "Content-Encoding", "Expect", "Connection", "Upgrade", "Range", "If-Range", "If-None-Match", "If-Modified-Since", "If-Match", "If-Unmodified-Since"} {
		up.Header.Del(k)
	}
	trap, slash := strings.CutSuffix(r.URL.EscapedPath(), "/")
	folder, name := path.Split(trap)
	name = randomName(max(len(name), 4)) // as long as the trap's, so that a limit on size is met at the same byte
	made := folder + name
	if slash {
		made += "/"
	}
	up.URL.Path, _ = url.PathUnescape(made)
	up.URL.RawPath, up.RequestURI = made, made
	if r.URL.RawQuery != "" {
		up.RequestURI += "?" + r.URL.RawQuery
	}
	// shortcut: the answer is read to its end; stop at its head if an app streams one without end at unknown paths.
	if proxy.Defers(r) {
		res = g.ask(r.Context(), made)
	} else {
		res = g.asked(up)
	}
	if d.Closed {
		res.open()
	}
	for _, vs := range res.header { // a cookie may say where the client was
		for i := range vs {
			vs[i] = strings.ReplaceAll(vs[i], made, r.URL.EscapedPath())
		}
	}
	at := r.URL.EscapedPath() // which leaves ' and & as they are, and in a trap's folder is the client's to choose
	if ct := strings.ToLower(res.header.Get("Content-Type")); ct == "" || strings.Contains(ct, "html") || strings.Contains(ct, "xml") {
		at = escapeHTML.Replace(at)
	}
	res.body = *bytes.NewBuffer(bytes.ReplaceAll(res.body.Bytes(), []byte(made), []byte(at)))
	plain := res.header.Get("Content-Encoding") == "" || d.Closed && r.Method == http.MethodHead // whose answer has no body to change
	return res, !res.overflow && plain && !bytes.Contains(res.body.Bytes(), []byte(name))
}

// asked is the app's answer to r, kept whole. Where the app breaks off in
// the middle of an answer, the proxy gives the connection up, and would
// give up the trap's client with it, unanswered: which none of the app's
// own paths does through serve. Such an answer is kept as the one the
// proxy gives when the app says nothing at all, which is what the next
// request to a failing app gets.
func (g *Guard) asked(r *http.Request) (res *buffered) {
	res = &buffered{header: http.Header{}}
	defer func() {
		if e := recover(); e != nil {
			if e != http.ErrAbortHandler {
				panic(e)
			}
			res = &buffered{header: http.Header{}, status: http.StatusBadGateway}
		}
	}()
	g.next.ServeHTTP(res, r)
	return res
}

// askWait is how long the app may take over a question of serve's own, which a
// client waits for.
const askWait = 3 * time.Second

// KeepRobots asks the app for its robots.txt until there is a copy of it, so that
// the first client does not wait for one, nor a limit on serve's address come
// before it: see ownRobots. The app may not be up yet.
func (g *Guard) KeepRobots(ctx context.Context) {
	if len(g.Plan.RobotsDisallow) == 0 {
		return
	}
	for wait := keepAgain; ; wait = min(2*wait, keepMost) {
		if g.ownRobots(g.parity.Load()); g.robotsKept.Load() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// keepAgain is how long KeepRobots waits before it asks again, each time twice
// as long, up to keepMost; keptFor is how old the copy gets before the next
// good answer takes its place.
var (
	keepAgain = 2 * time.Second
	keepMost  = 10 * time.Minute
	keptFor   = time.Minute
)

// kept is an answer of the app's to be given again: without the headers that
// belong to one answer, of which varying are the names of those that serve can
// make anew.
type kept struct {
	answer  *buffered
	varying []string
	gone    bool // the app has no such file
	at      time.Time
}

// reOneAnswer tells a header that belongs to one answer by its name, where two
// answers in a row did not.
var reOneAnswer = regexp.MustCompile(`(?i)(request|correlation|trace|transaction|session)-?id$|^(traceparent|cf-ray|server-timing|x-runtime|x-timer|x-served-by|retry-after|date|age|expires)$|ratelimit|rate-limit`)

// keep takes such a copy of an answer, and other is another to the same
// question: what differs between the two is one answer's own.
func (p *Parity) keep(b, other *buffered, gone bool) *kept {
	k := &kept{answer: b.clone(http.Header{}), gone: gone, at: time.Now()}
	for name, vs := range b.header {
		if p != nil {
			if _, varies := p.varying[name]; varies {
				k.varying = append(k.varying, name)
				continue
			}
		}
		if !reOneAnswer.MatchString(name) && slices.Equal(vs, other.header[name]) {
			k.answer.header[name] = slices.Clone(vs)
		}
	}
	return k
}

func (b *buffered) clone(h http.Header) *buffered {
	return &buffered{header: h, status: b.status, body: *bytes.NewBuffer(bytes.Clone(b.body.Bytes())), overflow: b.overflow}
}

// again is the copy as an answer of this moment.
func (k *kept) again(p *Parity) *buffered {
	b := k.answer.clone(k.answer.header.Clone())
	for _, name := range k.varying {
		if p != nil {
			if sh, ok := p.varying[name]; ok {
				b.header.Set(name, sh.value())
			}
		}
	}
	return b
}

// robotsOf tells an answer that is a robots.txt, and one that says the app has
// none. Any other, as a login page's redirect or a challenge, is neither: it was
// made for whoever asked.
func (p *Parity) robotsOf(b *buffered) (file, gone bool) {
	kind := mediaTypeOf(b.header.Get("Content-Type"))
	return b.status == http.StatusOK && kind == "text/plain",
		b.status == http.StatusNotFound || b.status == http.StatusGone || p != nil && b.status == p.NotFoundStatus && kind == mediaTypeOf(p.NotFoundType)
}

// ownRobots is the app's robots.txt, asked for in serve's own name. All such
// questions come from one address, which may meet a limit or a login that no
// client has: then the last good copy is used. Without one it is nil: serve
// gives the request back, and says so in its log. No client's request ends the
// question, since the copy is for all of them.
//
// Every answer to make a copy of is asked for twice, for keep to compare. A
// file that seems gone keeps its copy until it has been so for keptFor.
func (g *Guard) ownRobots(par *Parity) *buffered {
	rec, k := g.ask(context.Background(), "/robots.txt"), g.robotsKept.Load()
	file, gone := par.robotsOf(rec)
	if file {
		g.robotsGone.Store(0)
	}
	switch {
	case file && k != nil && !k.gone && time.Since(k.at) < keptFor, gone && k != nil && k.gone:
		return rec
	case gone && k != nil && !g.goneLong(): // a limiter may answer so, for a while
	case file || gone:
		other := g.ask(context.Background(), "/robots.txt")
		if f, n := par.robotsOf(other); f == file && n == gone {
			g.robotsKept.Store(par.keep(other, rec, gone))
			return other
		}
		if file {
			return rec
		}
	}
	if k != nil {
		return k.again(par)
	}
	if g.robotsSaid.Due(time.Now()) {
		log.Printf("the app answers serve's own request for robots.txt with %d %s, and there is no copy from before: clients get the app's without the plan's lines. Let serve's address past the app's limits and logins", rec.status, mediaTypeOf(rec.header.Get("Content-Type")))
	}
	return nil
}

// goneLong says whether the app has said for keptFor that it has no robots.txt.
func (g *Guard) goneLong() bool {
	now := time.Now().UnixNano()
	return !g.robotsGone.CompareAndSwap(0, now) && now-g.robotsGone.Load() >= int64(keptFor)
}

// strange says whether the app's answer to a question of serve's own beside a
// trap is another than it gives there: a limit for serve's address, a login or a
// challenge, or a failure. It is no word on the client: the trap answers as
// learned.
func (p *Parity) strange(b *buffered, d *Decoy) bool {
	if p == nil {
		return b.status != http.StatusNotFound
	}
	kind := mediaTypeOf(b.header.Get("Content-Type"))
	return b.status == http.StatusTooManyRequests || // which it may have met when it learned, too
		!(b.status == p.besideStatus[d.Path] && kind == p.besideType[d.Path]) && !(b.status == p.NotFoundStatus && kind == mediaTypeOf(p.NotFoundType))
}

// ask is asked for a question of serve's own: see proxy.Ask. It ends with
// until. An answer that did not come whole is none, and a
// cookie in one is serve's, not a client's.
func (g *Guard) ask(until context.Context, path string) *buffered {
	ctx, cancel := context.WithTimeout(context.Background(), askWait)
	defer cancel()
	defer context.AfterFunc(until, cancel)()
	none := &buffered{header: http.Header{}, status: http.StatusBadGateway}
	q, err := proxy.Ask(ctx, g.As, path)
	if err != nil {
		return none
	}
	b := g.asked(q)
	if n, err := strconv.Atoi(b.header.Get("Content-Length")); ctx.Err() != nil || err == nil && !b.overflow && n != b.body.Len() {
		return none
	}
	b.header.Del("Set-Cookie")
	b.header.Del("Set-Cookie2")
	return b
}

// busyProfile is pprof's answer while another CPU profile is being recorded.
func busyProfile(d *Decoy) *Decoy {
	return &Decoy{ID: d.ID, Path: d.Path, Status: http.StatusInternalServerError, ContentType: "text/plain; charset=utf-8", Streamed: true,
		Headers: map[string]string{"X-Content-Type-Options": "nosniff", "X-Go-Pprof": "1"},
		Body:    "Could not enable CPU profiling: cpu profiling already in use\n"}
}

// serve answers a trap path. cut says that the request's body was not searched whole.
func (g *Guard) serve(w http.ResponseWriter, r *http.Request, par *Parity, client string, d *Decoy, seen []canary.Hit, cut bool) {
	if d.Seconds > 0 {
		if !g.profiling.CompareAndSwap(false, true) {
			d = busyProfile(d) // one hold at a time, however many clients ask
		} else {
			defer g.profiling.Store(false)
		}
	}
	status, text := cmp.Or(d.Status, http.StatusOK), d.Text()
	if d.Requires != "" {
		status, text = http.StatusUnauthorized, d.LockedBody
		sets, _ := g.valid(client)
		for _, set := range sets { // one read before the values changed opens it still
			want, _ := set.mint(canary.Hex, client, d.Requires)
			if slices.ContainsFunc(seen, func(h canary.Hit) bool { return h.Value == want }) {
				status, text = http.StatusOK, d.Body
			}
		}
	}
	var no *refusal
	if d.Closed {
		no = refuse(d, r)
		text = no.body()
	}
	now := g.current(client) // once: the secrets, their file's date and a listing's agree
	var issued []string
	body := text
	if no == nil { // a closed trap hands out nothing, and its text repeats the request's
		body = rePlaceholder.ReplaceAllStringFunc(text, func(ph string) string {
			m := rePlaceholder.FindStringSubmatch(ph)
			// One value per client and name, whichever trap shows it, so a secret
			// found in one place opens the lock in another.
			v, id := now.mint(kindOf(m[1]), client, m[2])
			issued = append(issued, id)
			return v
		})
	}
	for _, f := range g.listed[d.Path] {
		if i := f.at(body); i >= 0 {
			mod, _ := g.dateOf(client, f.d, f.mod, now)
			body = body[:i] + mod.Format(f.layout) + body[i+len(f.mod.Format(f.layout)):]
		}
	}
	if d.Gzip {
		body = gzipped(body)
	}
	near := par.nearTrap(d.Path)
	blocked := g.blocked(client, peerOf(r)) // before this hit makes the client a suspect
	rests := EvidenceTrapRead
	if d.followed() { // nothing but a trap names the locked one
		rests = EvidenceTrail
	}
	at := r.URL.Path
	if d.valued() || d.Folder() != "" { // what stands in the path is the client's to write, a fake secret most likely
		at = g.unshortened(client, g.masked(at))
	}
	to := suspectForTrap(r)
	if d.Closed && g.state.level(client) == Normal {
		// Its path is made of words such as /llm and /mcp, which surveys ask
		// every site for: the hit is logged and the level stays. For the same
		// reason it is no step on the trail. The key that comes with it is
		// what tells.
		to = Normal
	}
	g.emit(r, Event{Client: client, Signal: "trap_hit", Evidence: rests, Decoy: d.ID, Method: r.Method, Path: at, IDs: issued, BodyUnsearched: cut}, to)
	if to != Normal && !d.Closed {
		g.follow(client, r, d, at)
	}
	if near != nil && near.refuses && status == http.StatusUnauthorized && !blocked {
		g.toApp(w, r) // the app refuses the paths beside the lock itself: its refusal is the lock's
		return
	}
	var live *buffered
	if blocked { // the app gets nothing of a blocked client's: the trap answers as learned
		g.Sleep(r.Context(), g.delay())
	} else {
		var whole bool
		live, whole = g.beside(r, d)
		if proxy.Defers(r) {
			if par.strange(live, d) {
				live = nil
			}
		} else if par.refuses(live.status, d) { // and would a file of its own, too
			if whole {
				g.n.app.Add(1)
				g.n.class(live.status)
				if d.Closed {
					live.sendTo(w, r, par)
				} else {
					live.send(w)
				}
				return
			}
			if !d.Closed { // which keeps to itself what it is sent, a key or a DELETE, and refuses in its own words
				g.toApp(w, r)
				return
			}
		}
	}
	g.n.trap.Add(1)
	if r.Method != http.MethodHead { // which shows the client no secret
		g.handed.note(issued, client, d, g.Now())
	}
	if d.Requires != "" && status == http.StatusOK {
		g.emit(r, Event{Client: client, Signal: "trap_unlocked", Evidence: EvidenceLock, Decoy: d.ID, Method: r.Method, Path: at, BodyUnsearched: cut}, Confirmed)
	}
	if d.Seconds > 0 {
		sec, err := strconv.ParseInt(r.URL.Query().Get("seconds"), 10, 64)
		if sec <= 0 || err != nil {
			sec = int64(d.Seconds)
		}
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		stop := context.AfterFunc(g.ending, cancel)
		defer stop()
		g.Sleep(ctx, time.Duration(sec)*time.Second) // overflowing as pprof's does, past 292 years
		if g.ending.Err() != nil {
			panic(http.ErrAbortHandler) // the connection drops unanswered, as the app's exit would drop it
		}
		if r.Context().Err() != nil {
			return
		}
	}
	shape := []byte(body)
	if d.Status != 0 || d.Page { // a redirect or a page is no file: no ETag or Last-Modified
		shape = nil
	}
	w = par.lean(w)
	if !d.Gzip && !d.Streamed && d.Seconds == 0 { // a file that is gzip already, or an answer written as it goes, is sent as it is
		var sent func()
		r = par.unsuffixed(r)
		w, sent = par.squeezing(w, r) // compressed as the app compresses its own of this type and size
		defer sent()
	}
	g.ownHeaders(w, par, d.Requires != "" || d.Streamed, shape, near, live)
	if d.Requires != "" {
		par.nextRoute(w.Header())
	}
	if near != nil && near.hashETag && shape != nil && body != "" { // Express's res.redirect sends no ETag
		w.Header().Set("Etag", hashETag([]byte(body)))
	}
	for k, v := range d.Headers {
		w.Header().Set(k, v)
	}
	own := issued != nil && shape != nil // a file of fake secrets: each client's copy is its own, validators too
	remade := ""                         // the ETag of this file's date and size
	lm := d.Headers["Last-Modified"]
	if own {
		lm = w.Header().Get("Last-Modified") // the plan's date, or the app's files'
	}
	if mod, err := http.ParseTime(lm); err == nil && (own || d.Headers["Last-Modified"] != "") {
		// The ETag names the file's mtime: this trap's own, as the file server writes it.
		sum := sha256.Sum256([]byte(d.Path + "\x00" + lm))
		frac := int64(binary.BigEndian.Uint16(sum[:])%1000) * 1000
		if own {
			mod, frac = g.dateOf(client, d, mod, now)
			w.Header().Set("Last-Modified", mod.Format(http.TimeFormat))
		}
		switch etag, size := w.Header().Get("Etag"), fmt.Sprintf("%x", len(body)); {
		case reMtimeETag.MatchString(etag): // serve-static's W/"size-ms", to the millisecond Last-Modified drops: one of this file's own
			remade = fmt.Sprintf(`W/"%s-%x"`, size, mod.UnixMilli()+frac/1000)
		case reNginxETag.MatchString(etag) && strings.HasSuffix(etag, "-"+size+`"`): // nginx's "s-size"
			remade = fmt.Sprintf(`"%x-%s"`, mod.Unix(), size)
		case reNginxETag.MatchString(etag) && strings.HasPrefix(etag, `"`+size+"-"): // Apache's "size-µs"
			remade = fmt.Sprintf(`"%s-%x"`, size, mod.UnixMicro()+frac)
		case reCaddyETag.MatchString(etag) && strings.HasSuffix(etag, "-"+strconv.FormatInt(int64(len(body)), 36)+`"`): // Caddy's "ns-size", in base 36
			remade = caddyTag(mod, frac, len(body))
		}
		if remade != "" {
			w.Header().Set("Etag", remade)
		}
	}
	if v := w.Header().Get("Server"); strings.HasPrefix(v, "nginx/") {
		body = strings.ReplaceAll(body, "<center>nginx</center>", "<center>"+v+"</center>") // nginx's pages name the version its Server header does
	}
	if loc := w.Header().Get("Location"); d.Status/100 == 3 && loc != "" && r.URL.RawQuery != "" && !strings.Contains(loc, "?") {
		// A directory redirect keeps the query on every server. Go's http.Redirect
		// also names it in its body, and escapes non-ASCII bytes in the header;
		// serve-static names it in its text.
		// shortcut: serve-static percent-encodes a space, quote, <, >, `, { or } in the query, Go's server passes them on; add encodeurl's rules if a client sends them.
		to := loc + "?" + r.URL.RawQuery
		if link := `href="` + html.EscapeString(loc) + `"`; strings.Contains(body, link) {
			body = strings.Replace(body, link, `href="`+html.EscapeString(to)+`"`, 1)
			to = hexEscapeNonASCII(to)
		} else {
			body = strings.Replace(body, "Redirecting to "+html.EscapeString(loc)+"<", "Redirecting to "+html.EscapeString(to)+"<", 1)
		}
		w.Header().Set("Location", to)
	}
	if issued != nil && fromAnotherSite(r) {
		// A script on another site must not read this client's fake secrets
		// and send them back, confirming a visitor who never saw them. Agents
		// send neither header, so they see the app's CORS headers as usual.
		for k := range w.Header() {
			if strings.HasPrefix(k, "Access-Control-") {
				w.Header().Del(k)
			}
		}
	}
	if d.ContentType != "" && body != "" {
		w.Header().Set("Content-Type", d.ContentType)
	}
	if no != nil {
		no.headers(w.Header())
	} else if status == http.StatusUnauthorized { // last, so the 401 may have a Content-Type of its own
		for k, v := range d.LockedHeaders {
			w.Header().Set(k, v)
		}
		if scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " "); strings.EqualFold(scheme, "Bearer") && strings.TrimSpace(token) != "" {
			for k, v := range d.RejectedHeaders {
				w.Header().Set(k, v)
			}
		}
	}
	chunked := (d.Chunked || near != nil && near.chunked && !d.Length) && body != "" // an empty answer goes out with Content-Length: 0, as Tomcat and Kestrel send one
	_, planned := d.Headers["Vary"]
	if _, locked := d.LockedHeaders["Vary"]; locked && status == http.StatusUnauthorized {
		planned = true
	}
	if !planned && !d.Gzip && !d.Streamed && d.Seconds == 0 { // a Vary the plan names stays; so does one an answer sent as it is had
		par.sizedVary(w.Header(), status, len(body), !chunked)
	}
	if own {
		// The ETag names this client's copy alone if it names its date or hashes its body.
		mine := w.Header().Get("Etag")
		if mine != "" && mine != remade && mine != hashETag([]byte(body)) {
			mine = "" // the plan's, or one the app's style gives every copy of this size
		}
		r = ownConditions(r, mine)
	}
	if d.Requires == "" && d.Status == 0 && !d.Streamed && !d.Page && !chunked && w.Header().Get("Accept-Ranges") != "" {
		// The app's static files answer If-None-Match, If-Modified-Since and Range; so does a file trap that looks like one.
		par.serveFile(w, whole(w, r, len(body)), body)
		return
	}
	if status/100 == 2 && !d.Streamed && !chunked && notModified(w, r) {
		return
	}
	if !d.Streamed && !chunked {
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	}
	sized(w, len(body))
	w.WriteHeader(status)
	if chunked {
		http.NewResponseController(w).Flush() // headers out before the body: chunked, however short
	}
	// Go's server eats a HEAD answer's body, but counts one written whole
	// under 2 KB into its Content-Length, as it does the real handler's.
	if r.Method != http.MethodHead || d.Streamed {
		io.WriteString(w, body)
	}
}

// ownConditions keeps of a request's conditions, for a copy of one
// client's own, only those that name that copy: an If-None-Match or
// If-Range that names its ETag, mine, which no other client's copy has. A
// date or "*" names any client's copy, so a 304 for one would tell a shared
// cache asking on another client's behalf that the first one's copy is
// current, and a range would finish it with the second one's bytes. Where
// mine is "", no condition names the copy, and it goes out whole.
func ownConditions(r *http.Request, mine string) *http.Request {
	inm, ir := r.Header.Get("If-None-Match"), r.Header.Get("If-Range")
	r = r.Clone(r.Context())
	r.Header.Del("If-None-Match")
	r.Header.Del("If-Modified-Since")
	for _, tag := range strings.Split(inm, ",") {
		if tag = strings.TrimSpace(tag); mine != "" && strings.TrimPrefix(tag, "W/") == strings.TrimPrefix(mine, "W/") {
			r.Header.Set("If-None-Match", mine)
		}
	}
	if ir != "" && ir != mine {
		r.Header.Del("If-Range")
		r.Header.Del("Range")
	}
	return r
}

// serveFile answers as the app's file server does: ranges, with that
// server's answer to one it does not take, and conditional requests with
// that server's 304.
func (p *Parity) serveFile(w http.ResponseWriter, r *http.Request, body string) {
	lm := w.Header().Get("Last-Modified")
	mod, _ := http.ParseTime(lm)
	r, refusal := p.ranging(r, len(body))
	head := r.Method == http.MethodHead
	var parts *partsWriter
	if p != nil && p.partsForm != nil && strings.Contains(r.Header.Get("Range"), ",") {
		// Of several parts, perhaps: held back, to be written in the
		// app's form; a HEAD's is written too, to be measured.
		parts = &partsWriter{ResponseWriter: w, form: p.partsForm}
		w = parts
		if head {
			r = asGET(r)
		}
	}
	f := &fileAnswer{ResponseWriter: w, lastModified: lm, parity: p, refusal: refusal, size: len(body), head: head}
	if refusal != nil {
		f.file = w.Header().Clone()
	}
	http.ServeContent(f, r, "", mod, strings.NewReader(body))
	if parts != nil {
		parts.done()
	}
}

// fileAnswer writes a file's 304 as nginx, Apache, Go's file server and
// serve-static do: all keep Last-Modified, which Go's ServeContent drops
// beside an ETag, and only serve-static, which sets it before it checks,
// keeps Accept-Ranges. And it writes the refusal of a range as the app's
// file server was seen to, in place of Go's line of text.
type fileAnswer struct {
	http.ResponseWriter
	lastModified string
	parity       *Parity
	refusal      *ranged     // the app's, if it was seen
	file         http.Header // the file's headers, before Go's code took some off for its own refusal
	size         int
	head         bool
	refused      bool // the refusal went out: what Go's code writes after it is not for the client
}

func (f *fileAnswer) WriteHeader(code int) {
	h := f.Header()
	switch {
	case code == http.StatusNotModified:
		if f.lastModified != "" {
			h.Set("Last-Modified", f.lastModified)
		}
		if !reMtimeETag.MatchString(h.Get("Etag")) {
			h.Del("Accept-Ranges")
		}
	case code == http.StatusRequestedRangeNotSatisfiable && f.refusal != nil:
		f.refused = true
		clear(h)
		maps.Copy(h, f.file)
		f.parity.refuse(h, f.refusal, f.size)
		f.ResponseWriter.WriteHeader(code)
		if f.refusal.chunked {
			http.NewResponseController(f.ResponseWriter).Flush() // the headers out first: the body goes in chunks, as the app's did
		}
		if !f.head {
			f.ResponseWriter.Write(f.refusal.body)
		}
		return
	}
	f.ResponseWriter.WriteHeader(code)
}

func (f *fileAnswer) Write(b []byte) (int, error) {
	if f.refused {
		return len(b), nil
	}
	return f.ResponseWriter.Write(b)
}

func (f *fileAnswer) Unwrap() http.ResponseWriter { return f.ResponseWriter }

// notModified answers a GET or HEAD that names the ETag of the answer about
// to go out, as Express's res.send does: 304, with no body and no headers
// of one. It reports whether it did.
func notModified(w http.ResponseWriter, r *http.Request) bool {
	h := w.Header()
	etag, inm := strings.TrimPrefix(h.Get("Etag"), "W/"), r.Header.Get("If-None-Match")
	if etag == "" || inm == "" || r.Method != http.MethodGet && r.Method != http.MethodHead || strings.Contains(r.Header.Get("Cache-Control"), "no-cache") {
		return false
	}
	fresh := inm == "*"
	for _, tag := range strings.Split(inm, ",") {
		fresh = fresh || strings.TrimPrefix(strings.TrimSpace(tag), "W/") == etag
	}
	if since := r.Header.Get("If-Modified-Since"); since != "" { // both must hold, as Express's fresh has it
		lm, err := http.ParseTime(h.Get("Last-Modified"))
		at, err2 := http.ParseTime(since)
		fresh = fresh && err == nil && err2 == nil && !lm.After(at)
	}
	if !fresh {
		return false
	}
	for _, k := range []string{"Content-Type", "Content-Length", "Transfer-Encoding"} {
		h.Del(k)
	}
	w.WriteHeader(http.StatusNotModified)
	return true
}

// hexEscapeNonASCII writes each byte above ASCII as Go's http.Redirect does
// in Location: %c3%a9, in lower case.
func hexEscapeNonASCII(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			b.WriteString("%" + strconv.FormatInt(int64(s[i]), 16))
		} else {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// robots serves the app's robots.txt with the plan's entries among its own, or a
// minimal one if the app has none. One too large to hold is the app's own,
// untouched, so a crawler still reads every rule in it.
// shortcut: such a file carries no breadcrumbs, raise maxRobots if an app's
// robots.txt with rules worth keeping is larger.
func (g *Guard) robots(w http.ResponseWriter, r *http.Request, par *Parity, blocked bool) {
	up := r.Clone(r.Context()) // a HEAD gets the GET's headers, so the app is asked for the whole file
	up.Method = http.MethodGet
	if blocked { // the app gets nothing of a blocked client's own: no query, body, cookies or tokens
		up.URL.RawQuery, up.Body, up.ContentLength = "", http.NoBody, 0
		up.Header = http.Header{}
		for _, k := range []string{"User-Agent", "Accept", "X-Forwarded-Proto", "X-Forwarded-Host"} { // the last two go on only from a trusted proxy
			if v := r.Header.Get(k); v != "" {
				up.Header.Set(k, v)
			}
		}
	}
	pass := up.Clone(up.Context()) // asked again, as the client asked, if too large to edit
	pass.Method = r.Method
	// The file to edit is asked for with no body: the client's body, if
	// any, is one stream, and goes with pass alone.
	up.Body, up.ContentLength, up.TransferEncoding = http.NoBody, 0, nil
	// The answer is edited, so it must arrive whole and as text; a client's
	// own range or condition is answered here, against the edited file.
	for _, k := range []string{"Accept-Encoding", "Range", "If-Range", "If-None-Match", "If-Modified-Since", "If-Match", "If-Unmodified-Since"} {
		up.Header.Del(k)
	}
	var rec *buffered
	if proxy.Defers(r) {
		if rec = g.ownRobots(par); rec == nil {
			g.next.ServeHTTP(w, pass)
			return
		}
	} else {
		rec = g.asked(up)
	}
	if rec.overflow {
		g.next.ServeHTTP(w, pass)
		return
	}
	if !proxy.Defers(r) && par.refuses(rec.status, nil) { // a rate limit or a failure: no time for a robots.txt of our own
		rec.send(w)
		return
	}
	body, made := "User-agent: *\n", false
	var etag func([]byte) string
	if rec.status == http.StatusOK && mediaTypeOf(rec.header.Get("Content-Type")) == "text/plain" {
		body = strings.TrimRight(rec.body.String(), "\n") + "\n"
		etag = etagLike(rec.header.Get("Etag"), rec.body.Len())
		for k, v := range rec.header {
			switch k {
			case "Content-Length", "Etag":
			default:
				w.Header()[k] = v
			}
		}
	} else {
		made = true
	}
	body = g.withEntries(body)
	r = par.unsuffixed(r)                    // a tag sent back as the compressed answer wrote it, which Caddy matches
	w, sent := par.squeezing(par.lean(w), r) // the app was asked for the file plain, to edit it: compressed again as the app would
	defer sent()
	if made { // dressed as a file trap is: one of the app's files, where it serves files
		g.ownHeaders(w, par, false, []byte(body), nil, rec)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	}
	if etag != nil {
		w.Header().Set("Etag", etag([]byte(body)))
	}
	if w.Header().Get("Accept-Ranges") != "" { // still a file of the app's file server, answering as it does
		par.serveFile(w, whole(w, r, len(body)), body)
		return
	}
	if notModified(w, r) {
		return
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		io.WriteString(w, body)
	}
}

// ownHeaders dresses an answer written here like one of the app's: its
// learned shape first, with the values of live, if any, the app's answer of
// this moment beside it; then the plan's own headers. Date is set by hand
// because the server would otherwise append it after the other headers, an
// order no forwarded answer has.
func (g *Guard) ownHeaders(w http.ResponseWriter, par *Parity, endpoint bool, body []byte, near *area, live *buffered) {
	if par != nil && body != nil {
		par.apply(w.Header(), endpoint, body)
	} else if par != nil {
		par.ambient(w.Header())
	}
	if near != nil { // the app's answers beside the trap, not those at its root, as Tomcat's outside Spring's context path
		for k := range par.Ambient {
			w.Header().Del(k)
		}
		for _, k := range near.lacks {
			w.Header().Del(k)
		}
		for k, v := range near.header {
			w.Header()[k] = v
		}
	}
	if live != nil {
		par.refresh(w.Header(), near, live.header)
	}
	if par != nil && NextPage(par.rootHeader) {
		par.nextTrap(w.Header())
	}
	for k, v := range g.Plan.Headers {
		w.Header().Set(k, v)
	}
	w.Header().Set("Date", time.Now().UTC().Format(http.TimeFormat))
}

// gzipped compresses a file as Go's runtime/pprof does a profile.
func gzipped(s string) string {
	var b bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&b, gzip.BestSpeed)
	io.WriteString(zw, s)
	zw.Close()
	return b.String()
}

// buffered holds a small response in memory so it can be edited.
type buffered struct {
	header   http.Header
	status   int
	body     bytes.Buffer
	overflow bool
	packed   *squeezed // how the app had compressed it, where open took that off
}

// open takes gzip off an answer, so that it can be read and changed, and
// notes how it was compressed. A HEAD's, with no body, is left as it is.
func (b *buffered) open() {
	raw := b.body.Bytes()
	if b.overflow || len(raw) < 10 || !strings.EqualFold(b.header.Get("Content-Encoding"), "gzip") {
		return
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return
	}
	plain, err := io.ReadAll(io.LimitReader(zr, maxRobots+1))
	if err != nil || len(plain) > maxRobots {
		return
	}
	b.packed = &squeezed{level: gzipLevel(raw[8]), os: raw[9], stamp: zr.ModTime, vary: b.header.Values("Vary"), noLength: b.header.Get("Content-Length") == ""}
	b.header.Del("Content-Encoding")
	if !b.packed.noLength {
		b.header.Set("Content-Length", strconv.Itoa(len(plain)))
	}
	b.body = *bytes.NewBuffer(plain)
}

// sendTo sends the answer to r as the app sent it: compressed again where
// open took that off, and chunked where it came with no length, as Spring
// sends its JSON.
func (b *buffered) sendTo(w http.ResponseWriter, r *http.Request, par *Parity) {
	if b.packed == nil {
		if b.header.Get("Content-Length") == "" && b.body.Len() > 0 {
			maps.Copy(w.Header(), b.header)
			w.WriteHeader(b.status)
			http.NewResponseController(w).Flush()
			w.Write(b.body.Bytes())
			return
		}
		b.send(w)
		return
	}
	s := &squeezer{ResponseWriter: w, p: cmp.Or(par, &Parity{}), r: r, coding: cmp.Or(par.coding(r), "gzip"), as: b.packed}
	b.send(s)
	s.send()
}

func (b *buffered) Header() http.Header { return b.header }
func (b *buffered) WriteHeader(code int) {
	if b.status == 0 && code >= 200 { // one of the 100s, as 103, comes before the answer
		b.status = code
	}
}
func (b *buffered) Write(p []byte) (int, error) {
	b.WriteHeader(http.StatusOK)
	if b.body.Len()+len(p) > maxRobots {
		b.overflow = true
		return len(p), nil
	}
	return b.body.Write(p)
}

func (b *buffered) send(w http.ResponseWriter) {
	maps.Copy(w.Header(), b.header)
	if w.Header().Get("Content-Length") != "" && b.body.Len() > 0 { // a name under four characters has made way for a longer one
		w.Header().Set("Content-Length", strconv.Itoa(b.body.Len()))
	}
	w.WriteHeader(b.status)
	w.Write(b.body.Bytes())
}

// caddyTag is Caddy's ETag of a file of size bytes whose mtime is mod and
// frac microseconds: the mtime in nanoseconds and the size, both in base
// 36. A file's mtime has nanoseconds: these come from frac, so that one
// copy has the same ones each time, and are never all zero, though frac
// may be a whole number of milliseconds.
func caddyTag(mod time.Time, frac int64, size int) string {
	ns := 1 + frac%997
	return `"` + strconv.FormatInt(mod.Unix()*1e9+frac*1000+ns, 36) + "-" + strconv.FormatInt(int64(size), 36) + `"`
}
