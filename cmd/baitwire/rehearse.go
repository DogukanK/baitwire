package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
	"github.com/DogukanK/baitwire/internal/guard"
	"github.com/DogukanK/baitwire/internal/proxy"
)

// rehearseCmd shows a trap firing, as the fifth step of init does, for a
// plan that is already there: to see it again, or to show someone else.
// It starts a proxy of its own that ends with the command; a serve that is
// running is not asked anything, and no alert log is written.
func rehearseCmd(args []string, stdout io.Writer) error {
	fs := flags("rehearse")
	planFile := fs.String("plan", "baitwire-plan.json", "the trap plan")
	secretFile := fs.String("secret-file", "baitwire-secret", "the deployment secret the plan's fake values are made with")
	upstream := fs.String("upstream", "", "URL of the running application")
	publicURL := fs.String("public-url", "", "URL clients reach the app at, if its host is not the upstream's, as serve's --public-url")
	policy := fs.String("policy", "observe", "what the client gets once it is confirmed, as serve's --policy: observe or block")
	if err := parse(fs, args); err != nil {
		return err
	}
	s := &setup{t: newTerm(strings.NewReader(""), stdout), planFile: *planFile, secretFile: *secretFile, up: true}
	var err error
	if s.upstream, err = upstreamURL(*upstream); err != nil {
		return err
	}
	if *publicURL != "" {
		if s.public, err = upstreamURL(*publicURL); err != nil {
			return fmt.Errorf("--public-url must be a URL such as https://shop.example, got %q", *publicURL)
		}
	}
	switch *policy {
	case "observe":
	case "block":
		s.block = true
	default:
		return fmt.Errorf("--policy is observe or block, got %q", *policy)
	}
	raw, err := os.ReadFile(*planFile)
	if err != nil {
		return fmt.Errorf("%w: the plan that scan or init wrote, named with --plan", err)
	}
	if s.plan, err = guard.ParsePlan(raw); err != nil {
		return err
	}
	if err := reach(s.upstream); err != nil { // serve passes on the app's error for a trap too
		return fmt.Errorf("the app at %s is not answering (%v), and a trap answers only while the app beside it does: start it and run this again", s.upstream, err)
	}
	t := s.t
	t.say("%s", t.paint(bold, "Watch a trap fire"))
	t.why("A throwaway copy of the proxy, on this machine, with me as the attacker. Its alerts",
		"stay in memory: your alert log and a serve that is running are not touched.")
	return s.play()
}

// rehearse offers to show a trap firing, if the app is up. It is asked,
// never assumed: yes is the default only for someone at a keyboard whose
// app is on this machine.
func (s *setup) rehearse() error {
	t := s.t
	t.step(5, "Watch a trap fire")
	t.why("I can start a throwaway copy of the proxy on this machine and play the attacker",
		"against it. Its alerts stay in memory: your alert log and your real proxy are",
		"not touched.")
	if !s.up { // serve passes on the app's error for a trap too
		t.say("  Not now: the app is not answering, and a trap answers only while the app beside")
		t.say("  it does. One that outlived its app would give itself away. To watch later, start")
		t.say("  the app and run: baitwire rehearse --upstream %s", s.upstream)
		return nil
	}
	if !t.confirm("Watch it?", t.live && local(s.upstream.Hostname())) {
		t.say("  Skipped. baitwire rehearse --upstream %s shows it whenever you like.", s.upstream)
		return nil
	}
	if err := s.play(); err != nil {
		t.warn("The rehearsal could not run: %v.", err)
	}
	return nil
}

// events is the alert log of the throwaway proxy: lines kept in memory.
type events struct {
	mu   sync.Mutex
	seen []guard.Event
}

func (e *events) Write(p []byte) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, line := range bytes.Split(p, []byte("\n")) {
		var ev guard.Event
		if json.Unmarshal(line, &ev) == nil && ev.Signal != "" {
			e.seen = append(e.seen, ev)
		}
	}
	return len(p), nil
}

// since returns the alerts written after the first n.
func (e *events) since(n int) []guard.Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]guard.Event(nil), e.seen[min(n, len(e.seen)):]...)
}

// stage is a proxy that serves the plan, on a loopback port of its own,
// until close, and the client that plays the attacker against it.
type stage struct {
	addr  string
	as    *url.URL // whom the attacker asks: see set
	c     *http.Client
	close func()
}

// set starts a stage whose alerts go to alertLog.
func (s *setup) set(alertLog io.Writer) (*stage, error) {
	secret, err := guard.LoadSecret(s.secretFile)
	if err != nil {
		return nil, err
	}
	minter, err := canary.New(secret)
	if err != nil {
		return nil, err
	}
	quiet := log.Writer() // the proxy's own log would land between the lines
	log.SetOutput(io.Discard)

	as := &url.URL{Scheme: "http", Host: s.upstream.Host}
	if s.public != nil {
		as = s.public
	}
	var parity *guard.Parity
	if s.up {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		if p, err := guard.Learn(ctx, s.upstream, client(as)); err == nil {
			p.LearnPlan(ctx, s.upstream, client(as), s.plan)
			parity = p
		}
		cancel()
	}
	g := guard.New(proxy.Forward(s.upstream), guard.Config{Plan: s.plan, Minter: minter, Alerts: alertLog, Parity: parity, Block: s.block, SecretPeriod: guard.DefaultSecretPeriod})
	var h http.Handler = g
	if s.accessTo != nil {
		h = proxy.Logged(g, s.accessTo, false)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.SetOutput(quiet)
		return nil, err
	}
	// The copy has no web server in front to name the site, so the attacker
	// here plays that part too: it asks under the public URL's host and
	// scheme, as a client's request reaches serve, and the copy takes that
	// from this machine alone. An app that checks them, as Django checks
	// ALLOWED_HOSTS and Rails' force_ssl the scheme, answers as it would.
	srv := &http.Server{Handler: proxy.RealIP(h, []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}), ReadHeaderTimeout: 10 * time.Second}
	srv.RegisterOnShutdown(g.Shutdown)
	go srv.Serve(l)
	return &stage{addr: l.Addr().String(), as: as,
		c: &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{DisableKeepAlives: true},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		close: func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			srv.Shutdown(ctx)
			log.SetOutput(quiet)
		}}, nil
}

// send asks the proxy for path, with bearer as its token if there is one.
func (g *stage) send(path, bearer string) (int, string, error) {
	req, err := http.NewRequest("GET", "http://"+g.addr+path, nil)
	if err != nil {
		return 0, "", err
	}
	req.Host = g.as.Host
	req.Header.Set("X-Forwarded-Proto", g.as.Scheme)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := g.c.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, string(b), nil
}

// play sends a proxy that lives for this function what an attacker sends: a
// normal request, robots.txt, a trap, and then a fake secret from that trap.
// After each it shows the answer, the alert line and the client's level.
func (s *setup) play() error {
	t := s.t
	alerts := &events{}
	var alertLog io.Writer = alerts
	if s.alertsTo != nil {
		alertLog = io.MultiWriter(alerts, s.alertsTo)
	}
	g, err := s.set(alertLog)
	if err != nil {
		return err
	}
	defer g.close()
	app := "your app"
	if s.sample != "" {
		app = s.sample
	}
	level, n := "normal", 0
	// send makes one request and returns its answer, having shown the
	// request line; told prints what it meant and what the proxy made of it.
	send := func(path, bearer string) (int, string, error) {
		n++
		line := "GET " + path
		if bearer != "" {
			line += "   Authorization: Bearer " + bearer[:min(len(bearer), 8)] + t.dots()
		}
		t.pause()
		t.say("  %d. %s", n, t.paint(bold, line))
		return g.send(path, bearer)
	}
	told := func(before int, format string, a ...any) {
		t.say("     %s", fmt.Sprintf(format, a...))
		was := level
		for _, ev := range alerts.since(before) {
			what := ev.Signal
			if ev.Decoy != "" {
				what += ", trap " + ev.Decoy
			}
			t.say("     alert: %s", what)
			level = ev.Level
		}
		if was != level {
			t.say("     level: %s %s %s", t.shade(was), t.arrow(), t.shade(level))
		} else {
			t.say("     level: %s", t.shade(level))
		}
	}

	if s.sample == "" {
		t.say("  The copy listens on %s. I am the only client it has.", g.addr)
	} else {
		t.say("  baitwire listens on %s, in front of %s at %s.", g.addr, app, s.upstream.Host)
		t.say("  I am the only client it has.")
	}
	t.say("")
	code, _, err := send("/", "")
	if err != nil {
		return err
	}
	if code < 500 {
		told(0, "%d from %s. An ordinary request passes straight through.", code, app)
	} else {
		told(0, "%d: the app is not answering. An ordinary request would pass straight through.", code)
	}

	if len(s.plan.RobotsDisallow) > 0 {
		code, body, err := send("/robots.txt", "")
		if err != nil {
			return err
		}
		crumbs := 0
		for _, r := range s.plan.RobotsDisallow {
			for line := range strings.Lines(body) { // written as the app writes its own: Disallow:/x too
				if k, v, _ := strings.Cut(line, ":"); strings.EqualFold(strings.TrimSpace(k), "disallow") && strings.TrimSpace(v) == r {
					crumbs++
					break
				}
			}
		}
		told(len(alerts.since(0)), "%d, with %d %s at the traps. Reading it is no offence.", code, crumbs, plural(crumbs, "line that points", "lines that point"))
	}

	trap, ok := s.bait()
	if !ok {
		t.say("  This plan has no trap file with a fake secret in it, so there is nothing to send back.")
		return nil
	}
	before := len(alerts.since(0))
	code, body, err := send(trap.Path, "")
	if err != nil {
		return err
	}
	lead, value := fakeSecret(trap, body)
	if value == "" {
		told(before, "%d, %d bytes: %s.", code, len(body), imitates(trap, s.plan))
		t.say("  I could not pick a fake secret out of it to send back. Sent anywhere, it would confirm.")
		return nil
	}
	t.say("     %d, %d bytes: %s.", code, len(body), imitates(trap, s.plan))
	told(before, "In it: %s%s%s, a value made for this client alone.", lead, value[:min(len(value), 8)], t.dots())

	before = len(alerts.since(0))
	if code, _, err = send("/", value); err != nil {
		return err
	}
	if s.block {
		told(before, "%d: the app's not-found page. The client is cut off, with no sign of why.", code)
	} else {
		t.say("     %d: with observe, the client is not cut off.", code)
		told(before, "With block, this would be %s's not-found page.", app)
	}

	t.say("")
	t.say("  That is the whole idea. Nobody but whoever read the trap holds that value, so")
	t.say("  seeing it come back is proof, not a guess: %s.", t.shade("confirmed"))
	if s.sample != "" { // the demo goes on to the report, and says itself what is left
		return nil
	}
	t.say("")
	t.say("  The copy is gone now, and this client's level with it; nothing was written to")
	t.say("  your alert log. In the real proxy a level lasts 24h after the client's last")
	t.say("  signal (--ttl), and with serve's --admin listener one is cleared at once:")
	t.say("  baitwire clients --release ADDRESS.")
	return nil
}

// bait is the trap the rehearsal reads: the .env if the plan has one, else
// the first open trap that hands out a fake secret.
func (s *setup) bait() (guard.Decoy, bool) {
	var first *guard.Decoy
	for i, d := range s.plan.Decoys {
		if d.Requires != "" || d.Closed || d.Status >= 300 || !rePlaced.MatchString(d.Body) {
			continue
		}
		if d.ID == "env" {
			return d, true
		}
		if first == nil {
			first = &s.plan.Decoys[i]
		}
	}
	if first == nil {
		return guard.Decoy{}, false
	}
	return *first, true
}

var rePlaced = regexp.MustCompile(`\{\{[a-z0-9_]+ [A-Za-z0-9_]+\}\}`)

// fakeSecret finds, in a trap's answer, the value that stands where the
// plan has its first placeholder with text before it on its line, as the
// JWT_SECRET= of a .env has. It returns that text with it.
func fakeSecret(d guard.Decoy, answer string) (lead, value string) {
	for _, m := range rePlaced.FindAllStringSubmatchIndex(d.Body, -1) {
		lead = d.Body[:m[0]]
		lead = lead[strings.LastIndexByte(lead, '\n')+1:]
		tail, _, _ := strings.Cut(d.Body[m[1]:], "\n")
		if i := strings.Index(tail, "{{"); i >= 0 {
			tail = tail[:i]
		}
		if strings.TrimSpace(lead) == "" || strings.Contains(lead, "{{") {
			continue
		}
		re, err := regexp.Compile(`(?m)^` + regexp.QuoteMeta(lead) + `([A-Za-z0-9+/_=.:-]{16,})` + regexp.QuoteMeta(tail))
		if err != nil {
			continue
		}
		if f := re.FindStringSubmatch(answer); f != nil {
			return strings.TrimSpace(lead), f[1]
		}
	}
	return "", ""
}
