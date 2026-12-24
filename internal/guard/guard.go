// Package guard is the deception layer: it sits in front of the forwarding
// proxy, answers a planned set of trap paths with per-client fake secrets,
// and raises an alert whenever one of those secrets comes back in any
// request. Everything else is forwarded untouched. Each client carries a
// level (normal, suspect, confirmed) that alerts report; with Block, a
// confirmed client (and with BlockTrail or BlockSuspects a suspect one, on
// the trail or at once) gets the app's not-found answer instead of the app.
//
// guard.go holds the guard and its levels, plan.go the plan, trap.go the
// trap answers, detect.go the search of requests for fake secrets, and
// tokens.go the signed and encrypted tokens made with them.
package guard

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
	"github.com/DogukanK/baitwire/internal/proxy"
)

const scanMax = 1 << 20 // bytes of a request body that are searched

// AlertSchema is the version of the alert log's lines, and of what a JSON
// webhook is sent: the v each carries. A field may be added under one
// number, and so may a signal: a reader passes over a field it does not
// know. The number rises when a field goes, is renamed, or comes to mean
// or hold something else: a reader that knows a lower number must not
// guess at such a line.
// A line with no v is from before there was one, and reads as version 1.
const AlertSchema = 1

// Event is one line of the alert log. It carries ids of fake secrets, never
// their values.
type Event struct {
	V             int       `json:"v"`  // AlertSchema: the first field of every line of the alert log
	ID            string    `json:"id"` // this alert's own: what a message and a line of the log share
	TS            time.Time `json:"ts"`
	Client        string    `json:"client"`
	ClientKeyType string    `json:"client_key_type"`    // "ip": many users can share one
	Signal        string    `json:"signal"`             // trap_hit, secret_reuse, masked_secret, foreign_secret, stale_secret, trap_unlocked, trail, body_unsearched, released
	From          string    `json:"from"`               // the client's level before this event
	Level         string    `json:"level"`              // and after it
	Evidence      string    `json:"evidence,omitempty"` // what the alert rests on: see the Evidence constants
	Decoy         string    `json:"decoy,omitempty"`
	Method        string    `json:"method,omitempty"`
	Path          string    `json:"path,omitempty"`
	// Who asked, and of what: absent on a release, which no request made.
	// UA and Host are the client's own words, cut to maxAlertText bytes,
	// with the id of each fake secret in place of it.
	Addr     string `json:"addr,omitempty"`     // the exact source address, where Client is an IPv6 one's /64
	UA       string `json:"ua,omitempty"`       // the User-Agent
	Host     string `json:"host,omitempty"`     // the Host the request named
	Instance string `json:"instance,omitempty"` // Config.Instance: which serve wrote the line
	// MadeFor is on a foreign_secret whose reader is still known: whom the
	// secrets were made for, the latest reader first, maxReaders at most.
	MadeFor []Reader `json:"made_for,omitempty"`
	// MaskForms is on a masked_secret: how the secret was masked, as
	// "first-6-last-4 dots". It tells one agent harness from another.
	MaskForms []string `json:"mask_forms,omitempty"`
	IDs       []string `json:"ids,omitempty"`      // secrets handed out, or seen coming back
	MoreIDs   int      `json:"more_ids,omitempty"` // ids past the first maxAlertIDs, counted, not listed
	Skipped   int      `json:"skipped,omitempty"`  // alerts like this one left out since the last one written
	// BodyUnsearched says that the search of request bodies had used up its
	// time, so that this request's was not searched, or not in every way:
	// it may hold more than IDs names.
	BodyUnsearched bool `json:"body_unsearched,omitempty"`
	// NoRenew is on the line of a signal that says nothing of the client
	// itself, as a trap read a page may have sent, written for a client
	// above normal: its level is not renewed by it, and --ttl counts on from
	// its signal before.
	NoRenew bool `json:"no_renew,omitempty"`
	// Trail is on every line of a client that is on the trail, and Steps are
	// the kinds of trap it had read by then: see Trail. A level can
	// be renewed for longer than ttl, and then the lines that began it are
	// too old for Recall, which takes both from any line that renewed it.
	Trail bool     `json:"trail,omitempty"`
	Steps []string `json:"steps,omitempty"`
	// NotBlocked is why the client is let through though the policy blocks
	// one at its level: NotBlockedProxy or NotBlockedObserve. The second is
	// there above Normal whatever the policy: the operator said it.
	NotBlocked string `json:"not_blocked,omitempty"`
	// UnlistedProxy is the exact address of a peer that blocking spares, or
	// would, as a proxy nobody named, whatever the policy and the level are
	// now. Recall spares it again after a restart.
	UnlistedProxy string `json:"unlisted_proxy,omitempty"`
	// On the line that confirms a client that was suspect: how far it got
	// before. Since is its first alert, Served the requests the app answered
	// it from then on, Writes those of them that were writes the app
	// accepted (2xx) and Redirected the writes it answered with a redirect:
	// see Wrote.
	Since      time.Time `json:"since,omitzero"`
	Served     int       `json:"served,omitempty"`
	Writes     int       `json:"writes,omitempty"`
	Redirected int       `json:"redirected,omitempty"`
	// Sensor is on every line a serve in sensor mode writes: it saw the
	// client's requests for the trap paths alone, so its counts above say
	// nothing of what the client asked of the app.
	Sensor bool `json:"sensor,omitempty"`
	// Tap marks what a copy of a request showed, which the edge in front
	// sent to the tap: the request itself went straight to the app. Copied,
	// beside Since, is how many copies of the client's requests were seen
	// from its first alert on, this one included.
	Tap    bool `json:"tap,omitempty"`
	Copied int  `json:"copied,omitempty"`
}

type Config struct {
	Plan   *Plan
	Minter *canary.Minter
	Alerts io.Writer
	// Optional below.
	Parity        *Parity       // the app's own answer shape, from Learn; without it only the plan's headers are used, until Learned is given one
	Webhook       string        // URL that also receives each alert line, best effort
	WebhookFormat string        // what the webhook is sent: FormatJSON (the default) or another of Formats
	WebhookLevel  Level         // the webhook is sent the alerts of clients at this level or above; all if Normal
	WebhookDigest time.Duration // the webhook is sent a Digest this often; never if zero
	TTL           time.Duration // how long a level lasts after a client's last signal; 24h if zero
	Block         bool          // a confirmed client gets the app's not-found answer instead of the app; traps still answer
	// With Block, a suspect client is blocked too. Scanners and crawlers that
	// ignore robots.txt read traps as well, so they are blocked with the agents.
	BlockSuspects bool
	// With Block, a suspect client is blocked once it is on the trail: it
	// read a trap and went on to the locked one, or to a second one of
	// another kind that holds secrets. See Trail.
	BlockTrail bool
	// SpareUnlisted leaves a client unblocked whose address is that of a
	// proxy in front nobody named: see unlisted.go. For an operator who named
	// no proxy at all; one who named some knows of the setting, and such a
	// header is then rather a client's own.
	SpareUnlisted bool
	// DetectMasked also takes a fake secret that comes back with its middle
	// hidden, from the client it was made for, once that client has read a
	// trap: what an agent sends whose tools mask secrets before its model
	// sees them. See shortened.
	DetectMasked bool
	// Sensor says an edge in front sends only the trap paths here: each
	// alert says so, and no request is counted as one that blocking would
	// have refused, since those do not come through.
	Sensor bool
	Allow  []netip.Prefix // clients that go straight to the app: no traps, no signals
	// AllowFile names more of them, a line each with a note: see ParseAllow.
	// It is read when ReloadAllow is called, and not before.
	AllowFile string
	// ObserveFile names ranges whose clients are alerted on and never
	// blocked, in the form of AllowFile. It is read when ReloadObserve is
	// called, and not before.
	ObserveFile string
	Instance    string // this serve's name on its alerts; none if empty
	Sleep       func(context.Context, time.Duration)
	Now         func() time.Time
	// IPv6Prefix is how many leading bits of an IPv6 address name its
	// client: 64 if zero, 128 for one client per address. See keyOf.
	IPv6Prefix int
	// Upstream is where the app is, for Health to ask whether it takes a
	// connection; without it Health says nothing of the app.
	Upstream *url.URL
	// As is the URL clients reach the app at, which serve's own questions name
	// where the edge takes requests back: see proxy.Defers.
	As      *url.URL
	Version string // of this build, as Health and the metrics tell it
	// AccessLog is the access log around the guard, for Health and the
	// metrics to tell how its writing goes; set it before the first request.
	AccessLog *proxy.AccessLog
	// SecretPeriod is how long a client is handed the same fake secrets.
	// They confirm it in that period and the next, see periods.go. With
	// zero they never change.
	SecretPeriod time.Duration
	// PreviousMinter makes the fake secrets of the deployment secret before
	// this one: none is handed out, and those that were still count.
	PreviousMinter *canary.Minter
	// SearchBudget is how much time the search of request bodies may take,
	// all together, in seconds for each second: 2 is two CPUs' worth. No
	// limit if zero. A body it leaves out goes to the app as any other.
	SearchBudget float64
}

const (
	maxClients   = 100_000         // tracked at once; the lowest and oldest make room
	maxDelay     = 1 * time.Second // a trap answer never waits longer than this
	maxAlertPath = 1024            // bytes of a request path kept in an alert
	maxAlertIDs  = 64              // ids listed in one alert line
	maxAlertText = 256             // bytes of a User-Agent or a Host kept in an alert
	maxMaskForms = 4               // forms of a mask named in one alert line
	maxRobots    = 64 << 10        // bytes of the app's robots.txt held to add the breadcrumbs
)

type Guard struct {
	Config
	next    http.Handler
	byPath  map[string]*Decoy
	byForm  []*Decoy          // those whose path has a value of the client's in it
	folders map[string]*Decoy // the closed traps that answer all of a folder, by the folder
	state   *tracker
	hook    *webhook
	tally   tally          // for the webhook's digest
	n       counts         // for Health and the metrics
	probe   probe          // Health's question to the app
	mu      sync.Mutex     // serialises alert lines
	log     *proxy.Counted // Alerts, a whole line at a time

	allowFile   atomic.Pointer[[]Allowed] // AllowFile's entries, as last read
	observeOnly atomic.Pointer[ranges]    // ObserveFile's, as last read
	reload      sync.Mutex                // one reading of either at a time
	handed      handouts                  // who was given which fake secret
	same        repeats                   // alerts that say nothing new
	unlisted    unlistedPeers             // peers that look like a proxy nobody named

	names     map[canary.Kind][]string // the plan's secret names by kind; a client may sign tokens with any hex one
	railsKeys [][4]string              // four hex names served end to end, as a Rails secret_key_base
	listed    map[string][]listedFile  // the dated files of fake secrets a listing shows: by the listing's path

	railsCache perClient[[]derived]       // cookie keys derived per client
	hexKeys    perClient[[]canary.Hit]    // the client's hex secrets and secret_key_bases, which may sign its tokens
	ownIDs     perClient[map[string]bool] // the ids of the fake secrets that confirm the client, by kind
	staleIDs   perClient[map[string]bool] // the ids of its fake secrets that have expired
	ownValues  perClient[*ownValues]      // the client's fake secrets whole, which a masked one is told by

	profiling atomic.Bool     // a held trap is answering: pprof records one CPU profile at a time
	ending    context.Context // done once the server shuts down, which ends the holds
	end       context.CancelFunc

	room   room    // for the copies of bodies that are searched
	search *budget // and for the time that takes

	parity    atomic.Pointer[Parity] // Config's, or the one Learned was given: a request takes it once
	unlearned atomic.Pointer[string] // why there is none yet, for Health; nil where nobody said

	lostMu      sync.Mutex // for undelivered
	lostEvery   time.Duration
	lostAt      time.Time
	lostSkipped int
	lostLast    Undelivered // the last message that got no line of its own
	lostTimer   *time.Timer // writes the line for those, if no other does
	lostOver    bool        // Close has written the last count: each lost now gets its line at once

	latMu sync.Mutex
	lat   [256]time.Duration // the app's recent answer times
	latN  int

	tunnelMu   sync.Mutex
	tunnels    map[string]map[*heldConn]bool // each client's open WebSockets, which its block ends
	robotsKept atomic.Pointer[kept]          // the app's last good robots.txt: see ownRobots
	robotsGone atomic.Int64                  // when it was first said to be gone, in nanoseconds, or 0
	robotsSaid proxy.Minutely                // of the lack of one
}

// New wraps next, which serves everything that is not a trap.
func New(next http.Handler, c Config) *Guard {
	if c.TTL == 0 {
		c.TTL = 24 * time.Hour
	}
	if c.IPv6Prefix == 0 {
		c.IPv6Prefix = 64
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Sleep == nil {
		c.Sleep = sleep
	}
	g := &Guard{Config: c, next: next, byPath: map[string]*Decoy{}, folders: map[string]*Decoy{}, state: newTracker(c.TTL, maxClients, c.Now), names: map[canary.Kind][]string{}}
	g.log = proxy.NewCounted(c.Alerts)
	g.ending, g.end = context.WithCancel(context.Background())
	g.n.started = c.Now()
	g.room.give(maxHeld)
	g.search = newBudget(c.SearchBudget)
	if c.Parity != nil {
		g.parity.Store(c.Parity)
	}
	if c.Webhook != "" {
		g.hook = webhookTo(c.Webhook, c.WebhookFormat)
		g.hook.blocks, g.hook.blocksTrail = c.Block, c.Block && c.BlockTrail
		g.hook.lost, g.lostEvery = g.undelivered, lostEvery
		go g.hook.run()
		if c.WebhookDigest > 0 {
			go g.digests(max(c.WebhookDigest, minDigestEvery))
		}
	}
	for i, d := range c.Plan.Decoys {
		if d.valued() {
			g.byForm = append(g.byForm, &c.Plan.Decoys[i])
		} else if f := d.Folder(); f != "" {
			g.folders[f] = &c.Plan.Decoys[i]
		} else {
			g.byPath[d.Path] = &c.Plan.Decoys[i]
		}
		for _, m := range rePlaceholder.FindAllStringSubmatch(d.Body+d.LockedBody, -1) {
			if k := kindOf(m[1]); !slices.Contains(g.names[k], m[2]) {
				g.names[k] = append(g.names[k], m[2])
			}
		}
		for _, m := range reRailsKey.FindAllStringSubmatch(d.Body+d.LockedBody, -1) {
			if k := [4]string{m[1], m[2], m[3], m[4]}; !slices.Contains(g.railsKeys, k) {
				g.railsKeys = append(g.railsKeys, k)
			}
		}
	}
	// A listing shows a dated file's time, serve-index's to the second and
	// nginx's autoindex to the minute; where the file is each client's own
	// copy, so is the time a listing shows of it.
	g.listed = map[string][]listedFile{}
	for i, d := range c.Plan.Decoys {
		mod, err := http.ParseTime(d.Headers["Last-Modified"])
		if err != nil || d.Page || d.Status != 0 || !rePlaceholder.MatchString(d.Body) {
			continue
		}
		for _, o := range c.Plan.Decoys {
			for _, layout := range []string{"1/2/2006 3:04:05 PM", "02-Jan-2006 15:04"} {
				if f := (listedFile{&c.Plan.Decoys[i], mod, layout}); o.Page && f.at(o.Body) >= 0 {
					g.listed[o.Path] = append(g.listed[o.Path], f)
				}
			}
		}
	}
	return g
}

// Learned gives the guard the app's shape once it is known, while it
// serves: every request from then on is answered with it.
func (g *Guard) Learned(p *Parity) {
	g.parity.Store(p)
	g.unlearned.Store(nil)
}

// NotLearned notes that the app's shape is not known yet, and why: Health
// names it as a problem until Learned is called.
func (g *Guard) NotLearned(why error) {
	s := why.Error()
	g.unlearned.Store(&s)
}

func (g *Guard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	addr, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		addr = r.RemoteAddr
	}
	began := time.Now()
	g.n.last.Store(began.UnixNano())
	par := g.parity.Load() // once: an answer is made with one, or with none
	w = par.cased(w, r)
	if p, ok := proxy.UnlistedPeer(r); ok {
		g.n.unlisted.Add(1)
		g.unlisted.note(peerOf(r), p, g.state.level(keyOf(addr, g.IPv6Prefix)) == Normal, g.Now(), g.TTL)
	}
	d := g.trapAt(r)
	if d != nil && d.valued() {
		proxy.HidePath(r, d.At("*"))
	}
	if g.strays(r) {
		if client := keyOf(addr, g.IPv6Prefix); !g.allowed(addr) {
			g.reuse(client, r, g.find(client, headText(r)), false)
		}
		http.Error(w, "400 Bad Request", http.StatusBadRequest)
		return
	}
	if g.allowed(addr) { // by the address itself: an --allow entry may name one host
		g.n.allowed.Add(1)
		g.next.ServeHTTP(w, r)
		return
	}
	client := keyOf(addr, g.IPv6Prefix)
	g.tally.requests.Add(1)
	var followed *Decoy // the locked trap, asked for by a method it leaves to the app
	read := r.Method == http.MethodGet || r.Method == http.MethodHead
	if d != nil && !read && !d.Closed && !(d.Requires != "" && r.Method == http.MethodPost) {
		if d.Requires != "" {
			followed = d
		}
		d = nil
	}

	head := headText(r)
	seen, unsearched := g.find(client, head), false
	g.hidePath(r, seen)
	if d != nil {
		if !read { // only the locked endpoint and a closed trap take a body, and a slow one may not hold it open
			http.NewResponseController(w).SetReadDeadline(time.Now().Add(10 * time.Second))
			limit := window
			if g.room.take(scanMax - window) {
				defer g.room.give(scanMax - window)
				limit = scanMax
			}
			body, _ := io.ReadAll(io.LimitReader(r.Body, int64(limit)))
			var found []canary.Hit
			var why cut
			if found, why = g.findBody(client, r.Header.Get("Content-Encoding"), body); why != notCut {
				unsearched = true
				g.n.unsearched.Add(1)
			}
			seen = append(seen, found...)
			r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), r.Body)) // whole again, should the app answer it
		} else if r.ContentLength != 0 {
			// The app's paths pass a GET's body on, and it is read whole; Go's
			// server would read 256 KiB of one the trap left and close the
			// connection on the rest. Read it, with as long as the POST gets.
			rc := http.NewResponseController(w)
			if rc.SetReadDeadline(time.Now().Add(10*time.Second)) == nil {
				io.Copy(io.Discard, r.Body)
				rc.SetReadDeadline(time.Time{}) // a profile trap's hold must not end with it
			}
		}
		g.reuse(client, r, seen, unsearched)
		g.serve(w, r, par, client, d, seen, unsearched)
		return
	}

	// Secrets in the target and headers are raised before the app answers,
	// which may take long (a stream) or fail (the client goes away). So the
	// request that confirms a client is already blocked.
	g.reuse(client, r, seen, false)
	// Nothing but a trap names the locked one, so whoever read a trap and
	// asks for it by any method has followed what it read, though the app
	// answers this one. Without a trap read first it is any unknown path.
	if followed != nil && suspectForTrap(r) == Suspect && g.state.started(client) {
		at := g.unshortened(client, g.masked(r.URL.Path))
		g.emit(r, Event{Client: client, Signal: "trap_hit", Evidence: EvidenceTrail, Decoy: followed.ID, Method: r.Method, Path: at}, Suspect)
		g.follow(client, r, followed, at)
	}
	robots := read && r.URL.EscapedPath() == "/robots.txt" && len(g.Plan.RobotsDisallow) > 0
	// The level decides here, once: what is passed on now is counted as
	// passed, whatever the request's body or the app's answer makes of the
	// client later. robots.txt is answered whatever the level.
	at := g.state.standing(client)
	level := at.level
	blocked := g.covered(at) && !g.spared(peerOf(r))
	if blocked && !robots {
		g.n.blocked.Add(1)
		g.state.refuse(client)
		proxy.Mark(r, level.String(), at.trail, true)
		g.block(w, r, par, client, seen)
		return
	}
	if level > Normal && !robots && !g.Sensor { // a sensor sees too little of a client to say what blocking would refuse
		g.n.passed[level-Suspect].Add(1)
		if at.trail && level == Suspect {
			g.n.passedTrail.Add(1)
		}
		g.state.pass(client, at)
		proxy.Mark(r, level.String(), at.trail, false)
	}
	g.n.app.Add(1)
	// The body goes to the app untouched and unbuffered; a copy of its start
	// is searched once the app has read it, or starts to answer, so that a
	// stream or a client that reads slowly does not hold the alert back,
	// and again once the app is done, however that ended, should it have
	// read more since.
	start, fw := time.Now(), &firstWrite{ResponseWriter: w}
	if r.Body != nil && r.Body != http.NoBody {
		s := g.watch(client, r, seen)
		fw.started = s.run
		defer s.end()
	}
	g.n.added.observe(time.Since(began))
	if proxy.Defers(r) && !robots { // the app's answer is not seen: nothing to count, and nothing to learn
		g.next.ServeHTTP(fw, r)
		return
	}
	// Counted as the answer starts, before the client has any of it: its next
	// request may confirm it, and must find this one counted.
	count := func() { g.state.answered(client, Wrote(r.Method, fw.code)) }
	switch {
	case robots:
		g.robots(fw, r, par, blocked)
		if proxy.Defers(r) { // it may have been given back
			return
		}
	case upgrading(r.Header):
		t := &tunnel{ResponseWriter: fw, g: g, par: par, client: client, r: r}
		// The headers are the client's word: an app that upgrades nothing
		// answers such a request as any other, and it counts as any other.
		fw.counted = func() {
			if !t.taken && !t.refused {
				count()
			}
		}
		g.next.ServeHTTP(t, r)
	default:
		fw.counted = count
		// An ordinary client's answer also shows how the app compresses.
		to, learned := http.ResponseWriter(fw), func() string { return "" }
		if level == Normal {
			to, learned = par.learning(fw, r)
		}
		kind := ""
		func() {
			// Also when the proxy gives the answer up half sent, which it
			// does by panicking: what was kept of it is let go.
			defer func() { kind = learned() }()
			g.next.ServeHTTP(to, r)
		}()
		if kind != "" {
			log.Printf("the app compresses %s too, as one of its answers showed: traps of that type follow it from now on", kind)
		}
	}
	g.n.answer(r, fw)
	// The app's time is to its headers: the rest is the body's size and the
	// client's reading. Long polls and upgraded connections say nothing of it.
	if took := fw.at.Sub(start); !fw.at.IsZero() && r.Method == http.MethodGet && took < maxDelay && r.Header.Get("Upgrade") == "" {
		g.observe(took)
	}
}

// toApp forwards a request at a trap's path that the app answers after
// all, and counts it as the app's.
func (g *Guard) toApp(w http.ResponseWriter, r *http.Request) {
	fw := &firstWrite{ResponseWriter: w}
	g.n.app.Add(1)
	g.next.ServeHTTP(fw, r)
	if !proxy.Defers(r) {
		g.n.answer(r, fw)
	}
}

// firstWrite notes when an answer starts, and calls started and then counted
// if set, before the client gets any of it.
type firstWrite struct {
	http.ResponseWriter
	at      time.Time
	code    int    // the answer's status
	started func() // searches the request's body
	counted func() // counts the answer
}

func (f *firstWrite) start() {
	f.at = time.Now()
	if f.started != nil {
		f.started()
	}
	if f.counted != nil {
		f.counted()
	}
}

func (f *firstWrite) WriteHeader(code int) {
	if f.at.IsZero() && code >= 200 { // not an informational 103
		f.code = code
		f.start()
	}
	f.ResponseWriter.WriteHeader(code)
}

func (f *firstWrite) Write(p []byte) (int, error) {
	if f.at.IsZero() {
		f.code = http.StatusOK
		f.start()
	}
	return f.ResponseWriter.Write(p)
}

// Unwrap lets the proxy reach Flush and Hijack through it.
func (f *firstWrite) Unwrap() http.ResponseWriter { return f.ResponseWriter }

// tunnel keeps the connection the proxy takes over for an upgrade under its
// client, until it closes or the client is blocked.
type tunnel struct {
	http.ResponseWriter
	g       *Guard
	par     *Parity
	client  string
	r       *http.Request
	refused bool // answered as blocked: what the proxy writes after goes nowhere
	taken   bool // the proxy has the connection: the app upgraded it
}

func (t *tunnel) WriteHeader(code int) {
	if !t.refused {
		t.ResponseWriter.WriteHeader(code)
	}
}

func (t *tunnel) Write(b []byte) (int, error) {
	if t.refused {
		return len(b), nil
	}
	return t.ResponseWriter.Write(b)
}

func (t *tunnel) Unwrap() http.ResponseWriter { return t.ResponseWriter }

func (t *tunnel) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if t.g.blocked(t.client, peerOf(t.r)) { // blocked by another request while this one was on its way
		t.refused = true // first: the answer is not the app's, and does not count as one
		t.g.block(t.ResponseWriter, t.r, t.par, t.client, nil)
		return nil, nil, errBlocked
	}
	conn, brw, err := http.NewResponseController(t.ResponseWriter).Hijack()
	if err != nil {
		return conn, brw, err
	}
	t.taken = true
	g, held := t.g, &heldConn{Conn: conn, peer: peerOf(t.r)}
	held.drop = func() {
		g.tunnelMu.Lock()
		delete(g.tunnels[t.client], held)
		if len(g.tunnels[t.client]) == 0 {
			delete(g.tunnels, t.client)
		}
		g.tunnelMu.Unlock()
	}
	g.tunnelMu.Lock()
	if g.tunnels == nil {
		g.tunnels = map[string]map[*heldConn]bool{}
	}
	if g.tunnels[t.client] == nil {
		g.tunnels[t.client] = map[*heldConn]bool{}
	}
	g.tunnels[t.client][held] = true
	g.tunnelMu.Unlock()
	if g.blocked(t.client, held.peer) { // and in the instant since
		g.cut(t.client)
	}
	return held, brw, nil
}

var errBlocked = errors.New("the client was blocked")

type heldConn struct {
	net.Conn
	peer netip.Addr
	drop func()
}

func (c *heldConn) Close() error {
	c.drop()
	return c.Conn.Close()
}

// CloseWrite lets the proxy pass on the app's half-close, as a TCP
// connection does; without it the proxy closes the client's side whole.
func (c *heldConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}

// cut closes the client's open WebSockets, but for those of a peer that
// blocking spares.
func (g *Guard) cut(client string) {
	g.tunnelMu.Lock()
	var held []*heldConn
	for c := range g.tunnels[client] {
		if !g.spared(c.peer) {
			held = append(held, c)
			delete(g.tunnels[client], c)
		}
	}
	if len(g.tunnels[client]) == 0 {
		delete(g.tunnels, client)
	}
	g.tunnelMu.Unlock()
	for _, c := range held {
		c.Conn.Close()
	}
}

// blocked says whether the client, asking from peer, gets the app's
// not-found answer instead of the app.
func (g *Guard) blocked(client string, peer netip.Addr) bool {
	return g.covered(g.state.standing(client)) && !g.spared(peer)
}

// trapAt is the trap a request asks for, if any. The path must be spelled
// exactly as planned: an encoded, doubled or re-cased spelling goes to the
// app, which answers it as it always would.
func (g *Guard) trapAt(r *http.Request) *Decoy {
	at := r.URL.EscapedPath()
	if r.URL.RawQuery != "" { // a trap for this very query, as pprof's ?debug=2
		if d := g.byPath[at+"?"+r.URL.RawQuery]; d != nil {
			return d
		}
	}
	if d := g.byPath[at]; d != nil {
		return d
	}
	for _, d := range g.byForm { // one, or none
		if d.Serves(at) {
			return d
		}
	}
	return g.inFolder(at)
}

// reStray is a path that a server may read as another one: with a folder
// named . or .., also with a parameter as Tomcat takes it, or with a dot, a
// slash or a backslash encoded, once or more, or a backslash as it is.
var reStray = regexp.MustCompile(`(?i)(?:^|/)\.\.?(?:[/;]|$)|%(?:25)*(?:2e|2f|5c)|\\`)

// strays says whether a request, in sensor mode, is for a path in the
// folder of a trap with a value in its path, or of a closed trap, that the app may read as a path
// outside it. Some edges send that folder whole, and what is no trap there
// goes on to the app: with such a path, a request for a page the edge has
// rules for would get around them.
func (g *Guard) strays(r *http.Request) bool {
	if !g.Sensor || len(g.byForm)+len(g.folders) == 0 {
		return false
	}
	sent := r.URL.EscapedPath()
	if !reStray.MatchString(sent) && !strings.Contains(r.URL.Path, `\`) {
		return false
	}
	var within []string
	for _, d := range g.byForm {
		folder, _, _ := strings.Cut(d.Path, "{")
		within = append(within, folder)
	}
	for f := range g.folders {
		within = append(within, f+"/")
	}
	for _, folder := range within {
		plain, _ := url.PathUnescape(folder)
		for _, at := range []string{sent, path.Clean(sent), r.URL.Path, path.Clean(r.URL.Path)} { // as sent, or as an edge resolved it
			if strings.HasPrefix(at+"/", folder) || strings.HasPrefix(at+"/", plain) {
				return true
			}
		}
	}
	return false
}

// hidePath leaves the fake secrets that came back in a request's path out
// of its line in the access log, as a query's values are left out of it.
func (g *Guard) hidePath(r *http.Request, seen []canary.Hit) {
	if len(seen) == 0 {
		return
	}
	if d := g.trapAt(r); d != nil && d.valued() {
		return // hidden already, whatever stood there
	}
	path := r.URL.Path
	for _, h := range seen {
		if h.Value != "" && len(path) >= len(h.Value) {
			path = regexp.MustCompile("(?i)"+regexp.QuoteMeta(h.Value)).ReplaceAllLiteralString(path, "*")
		}
	}
	if path != r.URL.Path {
		proxy.HidePath(r, path)
	}
}

// Shutdown ends the holds in flight by dropping their connections, as the
// app's exit would end pprof's, so they don't keep the server's shutdown
// waiting. http.Server.RegisterOnShutdown takes it.
func (g *Guard) Shutdown() { g.end() }

// Close ends the guard once the server has: the webhook is sent what waits
// for it, the confirmations first, for at most the time given, and each
// message that is left gets its line in the alert log, as any other that was
// not delivered. An alert log that takes no line keeps Close no longer than
// a second more.
func (g *Guard) Close(within time.Duration) {
	g.end()
	if g.hook == nil {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		left := g.hook.stop(within)
		g.lostMu.Lock()
		g.lostOver = true
		if g.lostTimer != nil { // the process does not live to see it
			g.lostTimer.Stop()
		}
		g.lostMu.Unlock()
		g.flushLost()
		if left > 0 {
			log.Printf("alert webhook: stopped with %s not sent; the alert log has them, and a line for those lost", plural(left, "message"))
		}
	}()
	select {
	case <-done:
	case <-time.After(within + time.Second):
	}
}

// emit raises the client to at least to, for what r did, and writes the
// alert line.
func (g *Guard) emit(r *http.Request, e Event, to Level) {
	// The line's own id and time, before the level is raised: the level
	// keeps them as its reason. The line of a trail has them from follow.
	if e.ID == "" {
		e.ID, e.TS = newID(), g.Now().UTC()
	}
	from, now := g.state.raiseFor(e.Client, to, Reason{Alert: e.ID, TS: e.TS, Signal: e.Signal, Decoy: e.Decoy})
	e.From, e.Level = from.String(), now.String()
	e.NoRenew = to == Normal && now != Normal
	if now != Normal {
		e.Trail, e.Steps = g.state.trailOf(e.Client)
	}
	peer := peerOf(r)
	if g.passesForProxy(peer) {
		e.UnlistedProxy = peer.String()
	}
	if g.covered(standing{now, e.Trail}) || now > Normal && g.observed(peer) { // the latter also under a policy that blocks nobody: what bans from the log goes by it
		e.NotBlocked = g.notBlocked(peer)
	}
	if peer.IsValid() {
		e.Addr = peer.String()
	}
	e.UA, e.Host = g.said(e.Client, r.UserAgent()), g.said(e.Client, r.Host)
	e.Tap = isCopy(r)
	if from == Suspect && now == Confirmed {
		e.Since, e.Served, e.Writes, e.Redirected, e.Copied = g.state.story(e.Client)
	}
	if from != Confirmed && now == Confirmed {
		g.n.confirmed.Add(1)
	}
	g.write(e)
	if g.covered(g.state.standing(e.Client)) {
		g.cut(e.Client)
	}
}

// write puts one alert line in the log and on the webhook, unless it is one
// of many alike.
func (g *Guard) write(e Event) {
	e.Sensor, e.Instance = g.Sensor, g.Instance
	if e.V, e.ClientKeyType = AlertSchema, "ip"; e.TS.IsZero() { // emit has set the time already
		e.TS = g.Now().UTC()
	}
	if g.same.skip(&e, e.TS) { // with all its ids, before some are cut
		return
	}
	if len(e.Path) > maxAlertPath {
		e.Path = e.Path[:maxAlertPath]
	}
	if len(e.Method) > maxAlertPath { // a method is any token, as long as the request line allows
		e.Method = e.Method[:maxAlertPath]
	}
	if len(e.IDs) > maxAlertIDs { // secrets read from many addresses, sent back at once
		e.MoreIDs, e.IDs = len(e.IDs)-maxAlertIDs, e.IDs[:maxAlertIDs]
	}
	g.n.alert(e.Signal)
	if e.ID == "" {
		e.ID = newID()
	}
	line, _ := json.Marshal(e)
	line = append(line, '\n')
	g.mu.Lock()
	_, err := g.log.Write(line)
	g.mu.Unlock()
	if err != nil { // the line still reaches the operator through the process log
		log.Printf("alert log: %v; the alert was %s", err, bytes.TrimSpace(line))
	}
	if g.hook != nil {
		told := e
		if d := g.decoyOf(e.Decoy); d != nil && d.valued() { // one trap, whatever each client wrote in its path
			told.Path = d.Path
		}
		g.tally.count(told)
		// A release is told where the level it ends was.
		if max(levelOf(e.From), levelOf(e.Level)) >= g.WebhookLevel {
			g.hook.send(line)
		}
	}
}

// newID names an alert: twelve hex digits, as a fake secret's id has.
func newID() string {
	var b [6]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Undelivered is a line of the alert log that is no alert: it says that
// the webhook did not take a message, and why. The alert itself is in the
// log, above it, under the id this names.
type Undelivered struct {
	V       int       `json:"v"`
	TS      time.Time `json:"ts"`
	Signal  string    `json:"signal"`            // "not_delivered"
	Alert   string    `json:"alert,omitempty"`   // the id of the alert the message told; absent for a digest
	Reason  string    `json:"reason"`            // never the webhook's path or query
	Skipped int       `json:"skipped,omitempty"` // messages lost before this one, since the last such line, that have no line of their own
}

// SignalNotDelivered marks an Undelivered line.
const SignalNotDelivered = "not_delivered"

// lostEvery is how often a lost message that confirms no client gets a
// line of its own: a webhook that is down loses every alert of a flood, and
// a line for each would double the log.
const lostEvery = time.Minute

// undelivered writes the line for a message the webhook did not take. One
// that confirmed a client always gets its own. The others get one a
// minute, which counts those before it; and so that none is left uncounted
// when no other is lost after them, the last of them gets a line when that
// minute is over.
func (g *Guard) undelivered(line []byte, why string) {
	var e struct{ ID string }
	json.Unmarshal(line, &e)
	g.lostMu.Lock()
	now := g.Now().UTC()
	if since := now.Sub(g.lostAt); !confirms(line) && !g.lostOver && since < g.lostEvery {
		g.lostSkipped++
		g.lostLast = Undelivered{Alert: e.ID, Reason: why}
		if g.lostTimer == nil {
			g.lostTimer = time.AfterFunc(g.lostEvery-max(since, 0), g.flushLost)
		}
		g.lostMu.Unlock()
		return
	}
	u := Undelivered{TS: now, Signal: SignalNotDelivered, Alert: e.ID, Reason: why, Skipped: g.lostSkipped}
	g.lostAt, g.lostSkipped = now, 0
	if g.lostTimer != nil { // this line has counted them
		g.lostTimer.Stop()
		g.lostTimer = nil
	}
	g.lostMu.Unlock()
	g.writeUndelivered(u)
}

// flushLost writes the line for the lost messages that have none yet.
func (g *Guard) flushLost() {
	g.lostMu.Lock()
	g.lostTimer = nil
	if g.lostSkipped == 0 {
		g.lostMu.Unlock()
		return
	}
	u := g.lostLast
	u.TS, u.Signal, u.Skipped = g.Now().UTC(), SignalNotDelivered, g.lostSkipped-1
	g.lostAt, g.lostSkipped = u.TS, 0
	g.lostMu.Unlock()
	g.writeUndelivered(u)
}

func (g *Guard) writeUndelivered(u Undelivered) {
	u.V = AlertSchema
	out, _ := json.Marshal(u)
	out = append(out, '\n')
	g.mu.Lock()
	_, err := g.log.Write(out)
	g.mu.Unlock()
	if err != nil {
		log.Printf("alert log: %v; the line was %s", err, bytes.TrimSpace(out))
	}
}

// block answers a confirmed client as the app answers a path it does not
// have, after the same delay as a trap. The body is still searched, as it
// would have been on its way to the app, and read to its end as the proxy
// would: a body cut short closes the connection where the app's does not.
// One sent with Expect: 100-continue is left alone, as the app leaves it on
// a path it does not have: reading it would send the 100 the app does not.
func (g *Guard) block(w http.ResponseWriter, r *http.Request, par *Parity, client string, seen []canary.Hit) {
	if r.Body != nil && r.Body != http.NoBody && !strings.EqualFold(r.Header.Get("Expect"), "100-continue") {
		s := g.watch(client, r, seen)
		io.Copy(io.Discard, r.Body)
		s.end()
	}
	g.unknown(w, r, par)
}

// NotFound gives the same answer in the app's place, to a request that the
// guard passed on and that must not reach the app.
func (g *Guard) NotFound(w http.ResponseWriter, r *http.Request) {
	if r.Body != nil && !strings.EqualFold(r.Header.Get("Expect"), "100-continue") {
		io.Copy(io.Discard, r.Body) // searched as it is read
	}
	g.unknown(w, r, g.parity.Load())
}

// unknown writes the app's not-found answer, as serve learned it.
func (g *Guard) unknown(w http.ResponseWriter, r *http.Request, par *Parity) {
	status, body, ctype := http.StatusNotFound, []byte("404 page not found\n"), "text/plain; charset=utf-8"
	if par != nil {
		status, body, ctype = par.NotFoundStatus, par.notFound(r.Method, par.echoBase+r.URL.EscapedPath(), r.URL.RawQuery), par.NotFoundType
	}
	g.Sleep(r.Context(), g.delay())
	w, sent := par.squeezing(w, r) // compressed, if the app's own not-found answer comes so
	defer sent()
	if par != nil {
		par.notFoundHeader(w.Header(), body)
	}
	for k, v := range g.Plan.Headers {
		w.Header().Set(k, v)
	}
	w.Header().Set("Date", time.Now().UTC().Format(http.TimeFormat))
	if ctype != "" {
		w.Header().Set("Content-Type", ctype)
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		w.Write(body)
	}
}

func (g *Guard) allowed(addr string) bool {
	file := g.allowFile.Load()
	if len(g.Allow) == 0 && (file == nil || len(*file) == 0) {
		return false
	}
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	a = a.Unmap()
	if slices.ContainsFunc(g.Allow, func(p netip.Prefix) bool { return p.Contains(a) }) {
		return true
	}
	if file == nil {
		return false
	}
	// The file names clients as the alert log and report do: an IPv4
	// client that comes through NAT64, 6to4 or Teredo is its IPv4 address.
	v4, _, translated := embedded(a.WithZone(""))
	return slices.ContainsFunc(*file, func(e Allowed) bool {
		return e.Prefix.Contains(a) || translated && e.Prefix.Contains(v4)
	})
}

// Clients lists the clients above normal, most recent signal first.
func (g *Guard) Clients() []Client {
	out := g.state.above()
	for i := range out {
		// An address the allow list names goes to the app before its level
		// is looked at. A /64 is listed as blocked though one host in it
		// may be allowed, or spared.
		out[i].Allowed = g.allowed(out[i].Addr)
		if out[i].Allowed || !g.covered(standing{levelOf(out[i].Level), out[i].Trail != nil}) {
			continue
		}
		out[i].NotBlocked = g.clientNotBlocked(out[i].Addr)
		out[i].Blocked = out[i].NotBlocked == ""
	}
	return out
}

// Release sets a client back to normal, so it reaches the app again, and
// writes an alert line saying so. It reports false for a client already
// normal. An IPv6 client may be named by any address in its prefix.
func (g *Guard) Release(client string) bool {
	client = keyOf(client, g.IPv6Prefix)
	from := g.state.release(client)
	if from == Normal {
		return false
	}
	g.write(Event{Client: client, Signal: "released", From: from.String(), Level: Normal.String()})
	return true
}

// upgrading tells a request the proxy will upgrade, as ReverseProxy decides:
// an Upgrade header alone, with no upgrade token in Connection, is an
// ordinary request, and what the app answers it counts.
func upgrading(h http.Header) bool {
	if h.Get("Upgrade") == "" {
		return false
	}
	for _, v := range h.Values("Connection") {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), "upgrade") {
				return true
			}
		}
	}
	return false
}
