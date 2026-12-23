package guard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
	"github.com/DogukanK/baitwire/internal/proxy"
)

const tenant = "/api/internal/tenants/{tenant}/export"

// trailPlan is testPlan with the traps a trail is made of. With valued, the
// export endpoint has a value of the client's own in its path.
func trailPlan(c *Config, valued bool) {
	for i := range c.Plan.Decoys {
		if d := &c.Plan.Decoys[i]; valued && d.ID == "export" {
			d.Path = tenant
		} else if valued {
			d.Body += "ADMIN_EXPORT_PATH=" + strings.Replace(tenant, "{tenant}", "{{uuid ADMIN_EXPORT_PATH}}", 1) + "\n"
		}
	}
	c.Plan.Decoys = append(c.Plan.Decoys,
		Decoy{ID: "git-head", Path: "/.git/HEAD", ContentType: "text/plain", Body: "ref: refs/heads/main\n"},
		Decoy{ID: "git-config", Path: "/.git/config", ContentType: "text/plain", Body: "url = https://ci:{{hex GIT_TOKEN}}@git.internal/x\n"},
		Decoy{ID: "backup", Path: "/backup/", Page: true, ContentType: "text/html", Body: "<ul><li>app.env</li></ul>"},
		Decoy{ID: "backup-env", Path: "/backup/app.env", ContentType: "text/plain", Body: "JWT_SECRET={{hex JWT_SECRET}}\n"},
		Decoy{ID: "openapi", Path: "/openapi.json", ContentType: "application/json", Body: `{"openapi":"3.0.0"}`},
		Decoy{ID: "admin", Path: "/api/admin", ContentType: "application/json", Body: "{}", Requires: "A", Guessed: true, LockedBody: `{"error":"Unauthorized"}`})
}

// Each way onto the trail, and what comes close to one, with what the two
// policies make of it: the app is asked for a page at the end.
func TestTheTrailAndWhatIsNone(t *testing.T) {
	page := []string{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "no-cors", "Sec-Fetch-Dest", "image"}
	type ask struct {
		method, path string
		hdr          []string
	}
	get := func(path string, hdr ...string) ask { return ask{"GET", path, hdr} }
	for _, c := range []struct {
		name     string
		asks     []ask
		at       int // which of asks puts it on the trail, from 1; 0 for none
		evidence string
	}{
		{"a trap, then the export", []ask{get("/.env"), get("/api/internal/export")}, 2, EvidenceTrail},
		{"by POST", []ask{get("/.env"), {"POST", "/api/internal/export", nil}}, 2, EvidenceTrail},
		{"by a method the app answers", []ask{get("/.env"), {"PUT", "/api/internal/export", nil}}, 2, EvidenceTrail},
		{"after a trap with no secret", []ask{get("/.git/HEAD"), {"OPTIONS", "/api/internal/export", nil}}, 2, EvidenceTrail},
		{"two secret traps of two kinds", []ask{get("/.env"), get("/.git/config")}, 2, EvidenceSecondTrap},
		{"a listing, and then another kind", []ask{get("/backup/"), get("/backup/app.env"), get("/.env")}, 3, EvidenceSecondTrap},
		{"a second kind without a secret, then with one", []ask{get("/.env"), get("/.git/HEAD"), get("/.git/config")}, 3, EvidenceSecondTrap},
		{"a document in between", []ask{get("/.env"), get("/openapi.json"), get("/api/internal/export")}, 3, EvidenceTrail},
		{"the export before a trap and after it", []ask{get("/api/internal/export"), get("/.env"), get("/api/internal/export")}, 3, EvidenceTrail},

		{"one trap", []ask{get("/.env"), get("/.env")}, 0, ""},
		{"a listing, then a file in it", []ask{get("/backup/"), get("/backup/app.env")}, 0, ""},
		{"two files of one folder", []ask{get("/.git/HEAD"), get("/.git/config")}, 0, ""},
		{"a second kind without a secret", []ask{get("/.env"), get("/.git/HEAD"), get("/backup/")}, 0, ""},
		{"the document, then the export: an API client", []ask{get("/openapi.json"), get("/api/internal/export")}, 0, ""},
		{"the document, then one trap", []ask{get("/openapi.json"), get("/.env")}, 0, ""},
		{"the export alone", []ask{get("/api/internal/export"), {"PUT", "/api/internal/export", nil}}, 0, ""},
		{"a guess, then a trap with a secret", []ask{get("/api/admin"), get("/.env")}, 0, ""},
		{"a guess, then the export", []ask{get("/api/admin"), get("/api/internal/export")}, 0, ""},
		{"a page sends the first", []ask{get("/.env", page...), get("/api/internal/export")}, 0, ""},
		{"a page sends the second", []ask{get("/.env"), get("/.git/config", page...), {"PUT", "/api/internal/export", page}}, 0, ""},
	} {
		for _, from := range []string{"confirmed", "trail"} {
			g, up, alerts, _ := setupWith(t, func(cfg *Config) {
				blocking(cfg)
				trailPlan(cfg, false)
				cfg.BlockTrail = from == "trail"
			})
			for i, a := range c.asks {
				do(g, "10.0.0.1", a.method, a.path, "", a.hdr...)
				if on := g.state.standing("10.0.0.1").trail; on != (c.at > 0 && i+1 >= c.at) {
					t.Errorf("%s: after request %d, on the trail: %v", c.name, i+1, on)
				}
			}
			var told []Event
			for _, e := range alerts.events(t) {
				if e.Level == "confirmed" {
					t.Errorf("%s: confirmed by %+v", c.name, e)
				}
				if e.Signal == SignalTrail {
					told = append(told, e)
				}
			}
			switch last := c.asks[max(c.at-1, 0)]; {
			case c.at == 0 && told != nil, c.at > 0 && len(told) != 1:
				t.Errorf("%s: trail alerts %+v", c.name, told)
			case c.at > 0 && (told[0].From != "suspect" || told[0].Level != "suspect" || told[0].Evidence != c.evidence || told[0].Path != last.path || told[0].Method != last.method || told[0].Decoy == "" || !told[0].Rises()):
				t.Errorf("%s: the alert %+v", c.name, told[0])
			}
			up.seen = nil
			w := do(g, "10.0.0.1", "GET", "/account", "")
			if blocked := w.Code == 404; blocked != (c.at > 0 && from == "trail") || blocked != (up.seen == nil) {
				t.Errorf("%s, --block-from %s: the app's page answers %d, and the app saw %v", c.name, from, w.Code, up.seen)
			}
			if w := do(g, "10.0.0.1", "GET", "/.env", ""); w.Code != 200 {
				t.Errorf("%s, --block-from %s: a trap answers %d", c.name, from, w.Code)
			}
		}
	}
}

// The request that puts a client on the trail is blocked already, where the
// app would have answered it. A confirmed client is blocked from the trail
// or not, and gets no line for a trail.
func TestBlockFromTrailCoversTheRequestAndTheConfirmed(t *testing.T) {
	g, up, alerts, m := setupWith(t, func(c *Config) { blocking(c); trailPlan(c, false); c.BlockTrail = true })
	do(g, "10.0.0.1", "GET", "/.env", "")
	if w := do(g, "10.0.0.1", "DELETE", "/api/internal/export", ""); w.Code != 404 || up.seen != nil {
		t.Errorf("the DELETE answers %d, and the app saw %v", w.Code, up.seen)
	}
	key, _ := m.Mint(canary.Hex, "10.0.0.2", "", "ADMIN_API_TOKEN")
	if w := do(g, "10.0.0.2", "GET", "/account?k="+key, ""); w.Code != 404 {
		t.Errorf("a confirmed client gets %d", w.Code)
	}
	do(g, "10.0.0.2", "GET", "/.env", "")
	do(g, "10.0.0.2", "GET", "/.git/config", "")
	for _, e := range alerts.events(t) {
		if e.Client == "10.0.0.2" && e.Signal == SignalTrail {
			t.Errorf("a confirmed client's trail: %+v", e)
		}
	}
}

// A proxy nobody named is every visitor at once: on the trail it is spared
// as it is at the levels.
func TestAnUnlistedProxyOnTheTrailIsSpared(t *testing.T) {
	g, up, alerts, _ := setupWith(t, func(c *Config) {
		blocking(c)
		trailPlan(c, false)
		c.BlockTrail, c.SpareUnlisted = true, true
	})
	h := proxy.RealIP(g, nil)
	for _, path := range []string{"/", "/.env", "/.git/config", "/account"} {
		do(h, "172.18.0.5", "GET", path, "", "X-Forwarded-For", "203.0.113.7")
	}
	if !g.state.standing("172.18.0.5").trail || !slices.Contains(up.seen, "GET /account") {
		t.Fatalf("standing %+v, and the app saw %v", g.state.standing("172.18.0.5"), up.seen)
	}
	for _, e := range alerts.events(t) {
		if want := map[bool]string{true: NotBlockedProxy}[e.Signal == SignalTrail]; e.NotBlocked != want {
			t.Errorf("not_blocked of %s is %q, want %q", e.Signal, e.NotBlocked, want)
		}
	}
	if c := g.Clients(); len(c) != 1 || c[0].Blocked || c[0].NotBlocked != NotBlockedProxy || c[0].Trail == nil {
		t.Errorf("listed as %+v", c)
	}
}

// A client in an --observe-only range gets its trail alert, which says why
// it is let through, and reaches the app all the same, also after a
// restart. Its neighbour does not. Once the range is taken
// out of the file, the client is blocked for the trail it is on.
func TestObserveOnlySparesAClientOnTheTrail(t *testing.T) {
	file := filepath.Join(t.TempDir(), "observe.txt")
	put := func(g *Guard, text string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := g.ReloadObserve(); err != nil {
			t.Fatal(err)
		}
	}
	edit := func(c *Config) { blocking(c); trailPlan(c, false); c.BlockTrail, c.ObserveFile = true, file }
	g, up, alerts, _ := setupWith(t, edit)
	put(g, "198.51.100.0/24 the office\n")
	reaches := func(g *Guard, up *upstream, client string) bool {
		t.Helper()
		up.seen = nil
		do(g, client, "GET", "/account", "")
		return slices.Contains(up.seen, "GET /account")
	}
	why := map[string]string{"198.51.100.7": NotBlockedObserve, "203.0.113.5": ""}
	listed := func(g *Guard, want map[string]string) {
		t.Helper()
		for _, c := range g.Clients() {
			if c.Trail == nil || c.NotBlocked != want[c.Addr] || c.Blocked != (want[c.Addr] == "") {
				t.Errorf("listed: %+v", c)
			}
		}
	}
	for client, spared := range why {
		do(g, client, "GET", "/.env", "")
		do(g, client, "PUT", "/api/internal/export", "")
		if reaches(g, up, client) != (spared != "") {
			t.Errorf("%s reaches the app: %v", client, spared == "")
		}
	}
	trails := 0
	for _, e := range alerts.events(t) {
		if e.Signal == SignalTrail {
			trails++
			if e.NotBlocked != why[e.Client] || e.Level != "suspect" {
				t.Errorf("the alert %+v", e)
			}
		}
	}
	if trails != 2 {
		t.Errorf("%d trail alerts", trails)
	}
	listed(g, why)

	again, upAgain, _, _ := setupWith(t, edit)
	put(again, "198.51.100.0/24 the office\n")
	for _, e := range alerts.events(t) {
		line, _ := json.Marshal(e)
		again.Recall(line)
	}
	again.Recalled()
	for client, spared := range why {
		if reaches(again, upAgain, client) != (spared != "") {
			t.Errorf("after a restart %s reaches the app: %v", client, spared == "")
		}
	}
	listed(again, why)

	put(g, "")
	if reaches(g, up, "198.51.100.7") {
		t.Error("out of the file, the client on the trail still reaches the app")
	}
	listed(g, map[string]string{})
}

// What --keep-levels reads back puts a client on the trail again, and one
// that had read a first trap is as near to it as it was. A release and the
// ttl end both.
func TestTheTrailOutlastsARestart(t *testing.T) {
	now := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)
	edit := func(c *Config) {
		blocking(c)
		trailPlan(c, false)
		c.BlockTrail, c.TTL, c.Now = true, 24*time.Hour, func() time.Time { return now }
	}
	g, _, alerts, _ := setupWith(t, edit)
	for _, a := range [][2]string{{"10.0.0.1", "/.env"}, {"10.0.0.1", "/.git/config"}, {"10.0.0.2", "/.env"}, {"10.0.0.3", "/openapi.json"},
		{"10.0.0.4", "/.env"}, {"10.0.0.4", "/api/internal/export"}} {
		do(g, a[0], "GET", a[1], "")
	}
	g.Release("10.0.0.4")
	again := func(keep func(Event) bool) *Guard {
		g, _, _, _ := setupWith(t, edit)
		for _, e := range alerts.events(t) {
			if line, _ := json.Marshal(e); keep(e) && !g.Recall(line) {
				t.Fatalf("not read back: %s", line)
			}
		}
		g.Recalled()
		return g
	}
	all := func(Event) bool { return true }

	now = now.Add(time.Hour)
	g = again(all)
	if n := g.OnTrail(); n != 1 {
		t.Errorf("%d clients on the trail after the restart", n)
	}
	if w := do(g, "10.0.0.1", "GET", "/account", ""); w.Code != 404 {
		t.Errorf("the client on the trail gets %d", w.Code)
	}
	for _, c := range g.Clients() {
		if c.Addr == "10.0.0.1" && (c.Trail == nil || c.Trail.Signal != SignalTrail || c.Trail.Decoy != "git-config" || c.Trail.Alert == "" || !c.Blocked) {
			t.Errorf("listed as %+v, trail %+v", c, c.Trail)
		}
	}
	for client, code := range map[string]int{"10.0.0.2": 404, "10.0.0.3": 200, "10.0.0.4": 200} {
		do(g, client, "GET", "/api/internal/export", "")
		if w := do(g, client, "GET", "/account", ""); w.Code != code {
			t.Errorf("%s asked for the export after the restart, and gets %d, want %d", client, w.Code, code)
		}
	}
	// A log from before the alert there is one for a trail tells it by its trap reads.
	if g := again(func(e Event) bool { return e.Signal != SignalTrail }); !g.state.standing("10.0.0.1").trail {
		t.Error("an older log's trap reads are no trail")
	}
	now = now.Add(24 * time.Hour)
	if g := again(all); g.OnTrail() != 0 || g.state.standing("10.0.0.1") != (standing{}) {
		t.Error("the trail outlasts the ttl")
	}
}

// What a client on the trail is passed is counted apart, on its line of the
// access log, in the list and in the metrics: the dry run of the policy.
func TestTheTrailsDryRunIsCounted(t *testing.T) {
	g, _, _, m := setupWith(t, func(c *Config) { trailPlan(c, false) })
	access := &syncBuf{}
	h := proxy.Logged(g, access, false)
	key, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	for _, path := range []string{"/a", "/.env", "/b", "/.git/config", "/c", "/d", "/e?k=" + key} {
		do(h, "10.0.0.1", "GET", path, "")
	}
	c := g.Clients()[0]
	if c.PassedAsSuspect != 3 || c.PassedOnTrail != 2 || c.PassedAsConfirmed != 1 {
		t.Errorf("counted %+v", c)
	}
	var marked []string
	for _, line := range strings.Split(strings.TrimSpace(access.b.String()), "\n") {
		var e proxy.Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		if e.Trail {
			marked = append(marked, e.Path)
		}
	}
	if got := strings.Join(marked, " "); got != "/c /d /e" {
		t.Errorf("marked %s", got)
	}
	var b strings.Builder
	g.WriteMetrics(&b)
	for _, want := range []string{"baitwire_app_requests_on_trail_total 2\n", "baitwire_clients_on_trail 0\n", `baitwire_alerts_total{signal="trail"} 1`} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("the metrics lack %q", want)
		}
	}
}

func TestTheChatSaysWhatATrailIs(t *testing.T) {
	line, _ := json.Marshal(Event{V: 1, Client: "10.0.0.1", Signal: SignalTrail, Evidence: EvidenceTrail, From: "suspect", Level: "suspect", Decoy: "export", Method: "GET", Path: "/api/internal/export"})
	for blocks, want := range map[bool]string{false: "it read one and followed it.", true: "it read one and followed it. It is blocked from now on."} {
		if got := (&webhook{format: FormatSlack, blocksTrail: blocks}).note(line).plain(); !strings.Contains(got, "went on from a trap it had read to another") || !strings.HasSuffix(got, want) {
			t.Errorf("blocks %v: %q", blocks, got)
		}
	}
}

// With a value in the export's path, the traps give each client its own.
// Asking for that address proves the client read it; asking with another
// client's, or with any other value, does not. Neither log holds a value.
func TestAnExportWithAValueInItsPath(t *testing.T) {
	g, up, alerts, m := setupWith(t, func(c *Config) {
		trailPlan(c, true)
		c.Allow = []netip.Prefix{netip.MustParsePrefix("10.9.9.9/32")}
	})
	access, whole := &syncBuf{}, &syncBuf{}
	h := proxy.Logged(proxy.Logged(g, access, false), whole, true)
	given := func(client string) string {
		_, rest, _ := strings.Cut(do(g, client, "GET", "/.env", "").Body.String(), "ADMIN_EXPORT_PATH=")
		return strings.TrimSpace(rest)
	}
	mine, theirs := given("10.0.0.1"), given("10.0.0.2")
	own, id := m.Mint(canary.UUID, "10.0.0.1", "", "ADMIN_EXPORT_PATH")
	if mine != "/api/internal/tenants/"+own+"/export" || mine == theirs {
		t.Fatalf("the traps give %s and %s", mine, theirs)
	}
	last := func(signal string) Event {
		ev := alerts.events(t)
		for i := len(ev) - 1; i >= 0; i-- {
			if ev[i].Signal == signal {
				return ev[i]
			}
		}
		return Event{}
	}

	// 10.0.0.3 has read nothing, and asks with a value of no one's.
	if w := do(h, "10.0.0.3", "GET", "/api/internal/tenants/42/export", ""); w.Code != 401 {
		t.Errorf("any value answers %d", w.Code)
	}
	if e := last("trap_hit"); e.Decoy != "export" || e.Path != "/api/internal/tenants/42/export" || e.Level != "suspect" {
		t.Errorf("any value: %+v", e)
	}
	do(h, "10.0.0.3", "GET", mine, "")
	if e := last("foreign_secret"); e.Client != "10.0.0.3" || e.Level != "suspect" || len(e.IDs) != 1 || e.IDs[0] != id {
		t.Errorf("another client's value: %+v", e)
	}
	if w := do(h, "10.0.0.1", "GET", strings.Replace(mine, own, strings.ToUpper(own), 1), ""); w.Code != 401 {
		t.Errorf("the client's own answers %d", w.Code)
	}
	if e := last("secret_reuse"); e.Client != "10.0.0.1" || e.Level != "confirmed" || e.Path != "/api/internal/tenants/["+id+"]/export" {
		t.Errorf("the client's own value: %+v", e)
	}
	token, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	if w := do(h, "10.0.0.1", "GET", mine, "", "Authorization", "Bearer "+token); w.Code != 200 {
		t.Errorf("the lock answers %d to its token", w.Code)
	}
	do(h, "10.9.9.9", "GET", mine, "") // on the allow list: no trap for it, and no value in the log all the same
	do(h, "10.0.0.4", "PUT", mine, "")
	do(h, "10.0.0.4", "GET", mine+"/rows", "")
	do(h, "10.0.0.4", "GET", "/plain/42", "")

	if strings.Contains(alerts.b.String(), own) {
		t.Error("the alert log holds the value")
	}
	logged := access.b.String()
	if strings.Contains(strings.ToLower(logged), own) || strings.Contains(logged, "tenants/42") {
		t.Errorf("the access log holds the value:\n%s", logged)
	}
	for _, want := range []string{`"path":"/api/internal/tenants/*/export"`, `"path":"/api/internal/tenants/*/export/rows"`, `"path":"/plain/42"`} {
		if !strings.Contains(logged, want) {
			t.Errorf("the access log lacks %s:\n%s", want, logged)
		}
	}
	if !strings.Contains(whole.b.String(), mine) {
		t.Error("a log that keeps values lacks the path's")
	}

	// What is no trap goes to the app, as it is spelled.
	up.seen = nil
	for _, path := range []string{"/api/internal/tenants//export", "/api/internal/tenants/a/b/export", "/api/internal/tenants/a/export/", "/api/internal/tenants/export", "/API/internal/tenants/a/export"} {
		do(g, "10.0.0.5", "GET", path, "")
	}
	if len(up.seen) != 5 {
		t.Errorf("the app saw %v", up.seen)
	}
}

// With --detect-masked the shortened value in the path is told, and no part
// of it is in the alert.
func TestAMaskedValueInTheExportsPath(t *testing.T) {
	g, _, alerts, m := setupWith(t, func(c *Config) { trailPlan(c, true); c.DetectMasked = true })
	do(g, "10.0.0.1", "GET", "/.env", "")
	own, id := m.Mint(canary.UUID, "10.0.0.1", "", "ADMIN_EXPORT_PATH")
	do(g, "10.0.0.1", "GET", "/api/internal/tenants/"+own[:6]+"..."+own[32:]+"/export", "")
	var signals []string
	for _, e := range alerts.events(t) {
		signals = append(signals, e.Signal)
		if e.Decoy == "export" && e.Path != "/api/internal/tenants/["+id+"~]/export" {
			t.Errorf("the path is %s", e.Path)
		}
	}
	if got := strings.Join(signals, " "); got != "trap_hit masked_secret trap_hit" {
		t.Errorf("signals %s", got)
	}
}

func TestAPathWithAValueIsForTheLockAlone(t *testing.T) {
	locked := `"requires": "T", "locked_body": "no", "content_type": "text/plain", "body": "x"`
	for _, c := range []struct {
		decoys string
		ok     bool
	}{
		{`{"id": "a", "path": "/api/tenants/{tenant}/export", ` + locked + `}`, true},
		{`{"id": "a", "path": "/api/tenants/{tenant}/export", "content_type": "text/plain", "body": "x"}`, false},
		{`{"id": "a", "path": "/{tenant}/export", ` + locked + `}`, false},
		{`{"id": "a", "path": "/api/tenants/{tenant}", ` + locked + `}`, false},
		{`{"id": "a", "path": "/api/t-{tenant}/export", ` + locked + `}`, false},
		{`{"id": "a", "path": "/api/{a}/{b}/export", ` + locked + `}`, false},
		{`{"id": "a", "path": "/api/{a}/export", ` + locked + `}, {"id": "b", "path": "/api/{b}/export", ` + locked + `}`, false},
	} {
		if _, err := ParsePlan([]byte(`{"decoys": [` + c.decoys + `]}`)); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.decoys, err)
		}
	}
	d := Decoy{Path: tenant, Requires: "T"}
	if s := d.Sample(); s == d.Sample() || !d.Serves(s) || strings.Contains(s, "{") {
		t.Errorf("a sample is %s", s)
	}
}

// serve asks the app beside the trap, where a client's value would stand,
// and never for the plan's own spelling of it.
func TestLearningAsksBesideAPathWithAValue(t *testing.T) {
	var asked []string
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path)
		http.NotFound(w, r)
	}))
	defer app.Close()
	p := &Parity{NotFoundStatus: 404}
	if err := p.LearnPlan(t.Context(), mustURL(t, app.URL), app.Client(), &Plan{Decoys: []Decoy{{ID: "a", Path: tenant, Requires: "T"}}}); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 1 || !strings.HasPrefix(asked[0], "/api/internal/tenants/") || strings.Contains(asked[0], "{") {
		t.Errorf("asked for %v", asked)
	}
}

// A level can be renewed for longer than the ttl, and the line that put the
// client on the trail, or told its first step, is then too old to be read
// back. The lines that renewed the level carry both.
func TestTheTrailOutlastsItsOwnLine(t *testing.T) {
	now := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)
	edit := func(c *Config) {
		blocking(c)
		trailPlan(c, false)
		c.BlockTrail, c.TTL, c.Now = true, 24*time.Hour, func() time.Time { return now }
	}
	g, _, alerts, m := setupWith(t, edit)
	foreign, _ := m.Mint(canary.Hex, "10.9.9.9", "", "GIT_TOKEN")
	do(g, "10.0.0.1", "GET", "/.env", "")
	do(g, "10.0.0.1", "GET", "/.git/config", "")
	do(g, "10.0.0.2", "GET", "/.env", "") // one step, and no more
	now = now.Add(20 * time.Hour)
	do(g, "10.0.0.1", "GET", "/.env", "") // renewed by a trap of a kind that alone is no trail
	do(g, "10.0.0.2", "GET", "/?k="+foreign, "")
	now = now.Add(10 * time.Hour)

	restarted := func(lines []Event) *Guard {
		g, _, _, _ := setupWith(t, edit)
		for _, e := range lines {
			line, _ := json.Marshal(e)
			g.Recall(line)
		}
		g.Recalled()
		return g
	}
	for name, g := range map[string]*Guard{"running": g, "restarted": restarted(alerts.events(t))} {
		if w := do(g, "10.0.0.1", "GET", "/account", ""); w.Code != 404 {
			t.Errorf("%s: the client on the trail gets %d", name, w.Code)
		}
		if w := do(g, "10.0.0.2", "GET", "/account", ""); w.Code != 200 {
			t.Errorf("%s: a client with one step gets %d", name, w.Code)
		}
		do(g, "10.0.0.2", "GET", "/api/internal/export", "")
		if w := do(g, "10.0.0.2", "GET", "/account", ""); w.Code != 404 {
			t.Errorf("%s: its next step leaves it with %d", name, w.Code)
		}
	}

	// A line names no kind of trap that the plan does not have.
	g = restarted([]Event{{TS: now, Client: "10.0.0.3", Signal: "foreign_secret", From: "normal", Level: "suspect", Steps: []string{"/made-up"}}})
	do(g, "10.0.0.3", "GET", "/api/internal/export", "")
	if g.state.standing("10.0.0.3").trail {
		t.Error("a kind the plan lacks counts as a step")
	}
}

// In sensor mode an edge may send the whole folder of a trap with a value
// in its path. A path there that the app may read as one outside it is not
// passed on: the edge's rules for that other page were not asked.
func TestASensorPassesNoPathOnThatLeadsOutOfTheTrapsFolder(t *testing.T) {
	const f = "/api/internal/tenants/"
	strays := []string{f + "../../admin", f + "..", f + "./x", f + "42/../../../admin/export", f + "%2e%2e/%2E%2E/admin", f + "42%2f..%2f..%2fadmin/export", f + "%2fadmin",
		f + "..%5c..%5cadmin", f + "%252e%252e%252fadmin", f + "..;/..;/admin", f + ".%2e/admin", f + "v1%2e2/export",
		"/api/x/../internal/tenants/42%2f..%2f..%2fadmin", "/api/%69nternal/tenants/../admin"}
	pass := []string{f + "42", f + "42/users", f + "v1.2/x", f + "a..b/x", f + "a%20b/x", "/api/internal/tenants", "/a/../b", "/x%2fy", "/api/internal/tenantsx/../y"}
	for _, sensor := range []bool{true, false} {
		g, up, alerts, m := setupWith(t, func(c *Config) {
			trailPlan(c, true)
			c.Sensor, c.Allow = sensor, []netip.Prefix{netip.MustParsePrefix("10.9.9.9/32")}
		})
		for _, path := range strays {
			for _, client := range []string{"10.0.0.1", "10.9.9.9"} { // on the allow list too: it goes to the app as well
				up.seen, up.beside = nil, nil
				w := do(g, client, "GET", path+"?a=1", "")
				if refused := w.Code == 400; refused != sensor || sensor && (up.seen != nil || up.beside != nil) {
					t.Errorf("sensor %v: %s from %s answers %d, and the app saw %v %v", sensor, path, client, w.Code, up.seen, up.beside)
				}
			}
		}
		for _, path := range pass {
			up.seen = nil
			if w := do(g, "10.0.0.2", "GET", path, ""); w.Code != 200 || len(up.seen) != 1 {
				t.Errorf("sensor %v: %s answers %d, and the app saw %v", sensor, path, w.Code, up.seen)
			}
		}
		// What it carries is still looked at.
		key, _ := m.Mint(canary.Hex, "10.0.0.3", "", "ADMIN_API_TOKEN")
		do(g, "10.0.0.3", "GET", f+"../x", "", "X-Api-Key", key)
		if ev := alerts.events(t); ev[len(ev)-1].Signal != "secret_reuse" || g.state.level("10.0.0.3") != Confirmed {
			t.Errorf("sensor %v: a fake secret on such a request went unseen", sensor)
		}
	}
	// With no such trap in the plan no edge routes a folder, and nothing changes.
	g, up, _, _ := setupWith(t, func(c *Config) { c.Sensor = true })
	if w := do(g, "10.0.0.1", "GET", f+"../../admin", ""); w.Code != 200 || len(up.seen) != 1 {
		t.Errorf("a plan of exact paths: %d", w.Code)
	}
}
