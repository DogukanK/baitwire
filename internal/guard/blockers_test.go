package guard

import (
	"encoding/json"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
	"github.com/DogukanK/baitwire/internal/proxy"
)

// The Fail2Ban filter reads an alert's fields in the order serve writes them,
// up to level, and ends before what a client chooses. A field put among them
// would end its matches in silence.
func TestFail2BanFilterReadsAlerts(t *testing.T) {
	b, err := os.ReadFile("../../deploy/fail2ban/filter.d/baitwire.conf")
	if err != nil {
		t.Fatal(err)
	}
	setting := func(name string) *regexp.Regexp {
		_, rest, ok := strings.Cut(string(b), "\n"+name+" = ")
		if !ok {
			t.Fatalf("the filter has no %s", name)
		}
		line, _, _ := strings.Cut(rest, "\n")
		return regexp.MustCompile(strings.NewReplacer("%(_journal)s", "", "<SUBNET>", `([0-9a-f.:]+(?:/\d+)?)`).Replace(line))
	}
	fail, ignore := setting("failregex"), setting("ignoreregex")
	forged := `/","client":"192.0.2.1","client_key_type":"ip","signal":"secret_reuse","from":"suspect","level":"confirmed","no_renew":true}`
	for _, tc := range []struct {
		name string
		e    Event
		want string // the client it bans
	}{
		{"confirmed", Event{Client: "203.0.113.24", Signal: "secret_reuse", From: "suspect", Level: "confirmed", Evidence: EvidenceSecret, Path: forged}, "203.0.113.24"},
		{"an IPv6 network", Event{Client: "2001:db8:1:2::/64", Signal: "trap_unlocked", From: "suspect", Level: "confirmed"}, "2001:db8:1:2::/64"},
		{"a suspect that forges a line in its path", Event{Client: "203.0.113.24", Signal: "trap_hit", From: "normal", Level: "suspect", Method: "GET", Path: forged}, ""},
		{"released", Event{Client: "203.0.113.24", Signal: "released", From: "confirmed", Level: "normal"}, ""},
		{"a page's request", Event{Client: "203.0.113.24", Signal: "trap_hit", From: "confirmed", Level: "confirmed", NoRenew: true}, ""},
		{"a proxy nobody named", Event{Client: "10.0.0.2", Signal: "secret_reuse", From: "suspect", Level: "confirmed", NotBlocked: NotBlockedProxy, UnlistedProxy: "10.0.0.2"}, ""},
		{"the same under a policy that blocks nobody", Event{Client: "10.0.0.2", Signal: "secret_reuse", From: "suspect", Level: "confirmed", UnlistedProxy: "10.0.0.2"}, ""},
		{"an address --observe-only names", Event{Client: "192.0.2.24", Signal: "secret_reuse", From: "suspect", Level: "confirmed", NotBlocked: NotBlockedObserve}, ""},
		{"a client that says it is one", Event{Client: "203.0.113.24", Signal: "secret_reuse", From: "suspect", Level: "confirmed", UA: `x","not_blocked":"observe_only","unlisted_proxy":"`}, "203.0.113.24"},
	} {
		tc.e.V, tc.e.ID, tc.e.TS, tc.e.ClientKeyType = AlertSchema, newID(), time.Now().UTC(), "ip"
		line, _ := json.Marshal(tc.e)
		got := ""
		if m := fail.FindSubmatch(line); m != nil && !ignore.Match(line) {
			got = string(m[1])
		}
		if got != tc.want {
			t.Errorf("%s: bans %q, want %q: %s", tc.name, got, tc.want, line)
		}
	}
}

// The lines the CrowdSec collection is tested with are ones serve writes:
// each alert among them reads and writes back the same.
func TestCrowdSecSampleIsAsWritten(t *testing.T) {
	b, err := os.ReadFile("../../deploy/crowdsec/.tests/baitwire/baitwire.log")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for line := range strings.Lines(string(b)) {
		line = strings.TrimSpace(line)
		var e Event
		if json.Unmarshal([]byte(line), &e) != nil || e.V != AlertSchema || e.Signal == "" || e.Client == "" {
			continue // the access log's, a message's, an older or a newer version's
		}
		n++
		if again, _ := json.Marshal(e); string(again) != line {
			t.Errorf("serve would write\n%s\nand the sample has\n%s", again, line)
		}
	}
	if n < 10 {
		t.Errorf("only %d alerts in the sample", n)
	}
}

// Whatever serve gives as a reason not to block, no scenario that bans, or
// that an operator may set to ban, takes. One that never bans tells of a
// proxy nobody named, and none of an address --observe-only names.
func TestCrowdSecPassesOverWhomServeSpares(t *testing.T) {
	files, err := filepath.Glob("../../deploy/crowdsec/scenarios/*.yaml")
	if err != nil || len(files) < 5 {
		t.Fatal(files, err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		want := "&& evt.Meta.not_blocked == ''"
		if filepath.Base(f) == "baitwire-unlisted-proxy.yaml" {
			want = "&& evt.Meta.not_blocked == '" + NotBlockedProxy + "'"
			if !strings.Contains(string(b), "\n  remediation: false\n") {
				t.Errorf("%s may ban every visitor", f)
			}
		}
		if !strings.Contains(string(b), want) {
			t.Errorf("%s lacks %s", f, want)
		}
	}
}

// Beside a serve that blocks nobody, what bans from the log goes by the log
// alone: a proxy nobody named is marked there under every policy, from its
// first trap read on.
func TestAnUnlistedProxyIsMarkedUnderEveryPolicy(t *testing.T) {
	log.SetOutput(io.Discard)
	defer log.SetOutput(os.Stderr)
	for _, block := range []bool{false, true} {
		g, _, alerts, m := setupWith(t, func(c *Config) { c.Block, c.SpareUnlisted = block, true })
		h := proxy.RealIP(g, nil) // as serve wraps it
		tok, _ := m.Mint(canary.Hex, "10.0.0.2", "", "ADMIN_API_TOKEN")
		do(h, "10.0.0.2", "GET", "/.env", "", "X-Forwarded-For", "203.0.113.7")
		do(h, "10.0.0.2", "GET", "/api/x", "", "X-Forwarded-For", "203.0.113.7", "Authorization", "Bearer "+tok)
		ev := alerts.events(t)
		if len(ev) != 2 || ev[1].Level != "confirmed" {
			t.Fatalf("block %v: %+v", block, ev)
		}
		for _, e := range ev {
			if e.UnlistedProxy != "10.0.0.2" {
				t.Errorf("block %v: %s is not marked: %+v", block, e.Signal, e)
			}
		}
	}
}
