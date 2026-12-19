package guard

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
)

func levels(ev []Event) string {
	var s []string
	for _, e := range ev {
		s = append(s, e.Signal+":"+e.From+">"+e.Level)
	}
	return strings.Join(s, ",")
}

func TestLevelsOnlyRiseAndTrapHitsAloneNeverConfirm(t *testing.T) {
	h, _, alerts, m := setup(t)
	for i := 0; i < 5; i++ {
		do(h, "10.0.0.1", "GET", "/.env", "") // a typo, an extension probing, a curious user
	}
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	do(h, "10.0.0.1", "GET", "/rest/x", "", "Authorization", "Bearer "+tok)
	do(h, "10.0.0.1", "GET", "/.env", "")
	want := "trap_hit:normal>suspect,trap_hit:suspect>suspect,trap_hit:suspect>suspect,trap_hit:suspect>suspect,trap_hit:suspect>suspect," +
		"secret_reuse:suspect>confirmed,trap_hit:confirmed>confirmed"
	if got := levels(alerts.events(t)); got != want {
		t.Fatalf("levels\n got %s\nwant %s", got, want)
	}
}

func TestLevelFallsBackAfterTheTTL(t *testing.T) {
	p, m := plainSetup(t)
	now := time.Unix(1_800_000_000, 0)
	alerts := &syncBuf{}
	h := New(&upstream{}, Config{Plan: p, Minter: m, Alerts: alerts, TTL: time.Hour, Now: func() time.Time { return now }})
	do(h, "10.0.0.1", "GET", "/.env", "")
	now = now.Add(59 * time.Minute)
	do(h, "10.0.0.1", "GET", "/.env", "") // still suspect, and the clock restarts
	now = now.Add(30 * time.Minute)       // 89 minutes after the first hit, 30 after the last
	do(h, "10.0.0.1", "GET", "/.env", "")
	now = now.Add(61 * time.Minute)
	do(h, "10.0.0.1", "GET", "/.env", "")
	want := "trap_hit:normal>suspect,trap_hit:suspect>suspect,trap_hit:suspect>suspect,trap_hit:normal>suspect"
	if got := levels(alerts.events(t)); got != want {
		t.Fatalf("levels\n got %s\nwant %s", got, want)
	}
}

func TestTrackerIsBoundedAndKeepsTheWorstClients(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	tr := newTracker(time.Hour, 10, func() time.Time { return now })
	tr.raise("confirmed-early", Confirmed)
	for i := 0; i < 30; i++ {
		now = now.Add(time.Second)
		tr.raise(fmt.Sprintf("suspect-%d", i), Suspect)
	}
	if n := tr.size(); n > 10 {
		t.Fatalf("tracking %d clients, the limit is 10", n)
	}
	if tr.level("confirmed-early") != Confirmed {
		t.Fatal("a confirmed client was dropped to make room for suspects")
	}
	if tr.level("suspect-29") != Suspect || tr.level("suspect-0") != Normal {
		t.Fatal("the newest suspect must be kept and the oldest dropped")
	}
}

// A client whose level has run out makes room first, however high it was:
// a live suspect outranks a client confirmed hours ago. Nor is it listed.
func TestAnExpiredClientMakesRoomFirstAndIsNotListed(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	tr := newTracker(time.Hour, 10, func() time.Time { return now })
	tr.raise("confirmed-long-ago", Confirmed)
	now = now.Add(2 * time.Hour)
	if l := tr.above(); len(l) != 0 {
		t.Fatalf("listed %+v", l)
	}
	for i := range 10 {
		tr.raise(fmt.Sprintf("suspect-%d", i), Suspect)
	}
	for i := range 10 {
		if c := fmt.Sprintf("suspect-%d", i); tr.level(c) != Suspect {
			t.Errorf("%s was dropped to keep an expired client", c)
		}
	}
}

func TestKeyOf(t *testing.T) {
	for _, c := range []struct {
		in   string
		bits int
		want string
	}{
		{"203.0.113.7", 64, "203.0.113.7"},
		{"203.0.113.7/32", 64, "203.0.113.7"},
		{"203.0.113.0/24", 64, "203.0.113.0/24"}, // wider than a client: names none
		{"::ffff:203.0.113.7", 64, "203.0.113.7"},
		{"::ffff:203.0.113.7/128", 64, "203.0.113.7"},
		{"::ffff:203.0.113.0/120", 64, "::ffff:203.0.113.0/120"},
		{"2001:db8:1:2:3:4:5:6", 64, "2001:db8:1:2::/64"},
		{"2001:DB8:1:2::1", 64, "2001:db8:1:2::/64"},
		{"2001:db8:1:2::/64", 64, "2001:db8:1:2::/64"},
		{"2001:db8:1:2::9/64", 64, "2001:db8:1:2::/64"},
		{"2001:db8:1:2::9/128", 64, "2001:db8:1:2::/64"},
		{"2001:db8:1::/48", 64, "2001:db8:1::/48"},
		{"2001:db8:1:2::1", 48, "2001:db8:1::/48"},
		{"2001:db8:1:2::1", 56, "2001:db8:1::/56"},
		{"2001:db8:1:2::1", 128, "2001:db8:1:2::1"},
		{"2001:db8:1:2::1/128", 128, "2001:db8:1:2::1"},
		{"2001:db8:1:2::/64", 128, "2001:db8:1:2::/64"},
		// A translator in front of an IPv6-only app shows each IPv4 client as 64:ff9b::/96 and its address.
		{"64:ff9b::192.0.2.33", 64, "192.0.2.33"},
		{"64:ff9b::c000:222", 64, "192.0.2.34"},
		{"64:ff9b::/96", 64, "64:ff9b::/96"},
		// The local-use prefix may hold the IPv4 address at any of six places: one client per address.
		{"64:ff9b:1:2::c000:221", 64, "64:ff9b:1:2::c000:221"},
		{"64:ff9b:1:2::c000:222", 64, "64:ff9b:1:2::c000:222"},
		// Teredo: the relay's address, then the client's public address inverted (RFC 4380's example).
		{"2001:0:4136:e378:8000:63bf:3fff:fdd2", 64, "192.0.2.45"},
		{"2001:0:4136:e378:8000:63bf:3fff:fdd3", 64, "192.0.2.44"},
		{"2002:c000:221::1", 64, "192.0.2.33"},
		{"2002:c000:221:ffff::1", 64, "192.0.2.33"},
		{"2002:c000:221::/48", 64, "192.0.2.33"},
		{"2002:c000::/32", 64, "2002:c000::/32"},
		{"::192.0.2.33", 64, "::c000:221"},
		{"::1", 64, "::1"},
		{"fe80::1", 64, "fe80::1"},
		{"fe80::1%eth0", 64, "fe80::1%eth0"},
		{"fe80::2%eth0", 64, "fe80::2%eth0"},
		{"not-an-address", 64, "not-an-address"},
		{"[2001:db8:1:2::1]", 64, "[2001:db8:1:2::1]"},
	} {
		if got := keyOf(c.in, c.bits); got != c.want {
			t.Errorf("keyOf(%q, %d) = %q, want %q", c.in, c.bits, got, c.want)
		}
	}
}

func TestTrackerUnderConcurrency(t *testing.T) {
	tr := newTracker(time.Hour, 100, time.Now)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 500; j++ {
				tr.raise(fmt.Sprintf("c%d", (i*500+j)%300), Level(1+j%2))
				tr.level("c1")
			}
		}(i)
	}
	wg.Wait()
	if tr.size() > 100 {
		t.Fatalf("%d clients tracked", tr.size())
	}
}

func (t *tracker) size() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.m)
}
