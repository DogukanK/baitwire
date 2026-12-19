package guard

import (
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestParseAllow(t *testing.T) {
	got, err := ParseAllow([]byte("\xef\xbb\xbf# ours\n\n203.0.113.7\tthe uptime check, added 2026-12-18\n  10.20.5.9/16   the office  \n2001:db8:1:2::9/64\n::ffff:192.0.2.1 mapped\r\n198.51.100.4\n::ffff:10.1.2.3/104 mapped range"))
	if err != nil {
		t.Fatal(err)
	}
	want := [][2]string{{"203.0.113.7", "the uptime check, added 2026-12-18"}, {"10.20.0.0/16", "the office"}, {"2001:db8:1:2::/64", ""}, {"192.0.2.1", "mapped"}, {"198.51.100.4", ""}, {"10.0.0.0/8", "mapped range"}}
	if len(got) != len(want) {
		t.Fatalf("%d entries: %+v", len(got), got)
	}
	for i, w := range want {
		if got[i].Client != w[0] || got[i].Note != w[1] || clientName(got[i].Prefix) != w[0] {
			t.Errorf("entry %d: %+v, want %v", i, got[i], w)
		}
	}
	// One line that cannot be read, and nothing of the file is taken.
	for body, why := range map[string]string{
		"10.0.0.1 ok\nour-monitor.example the check\n": `line 2: "our-monitor.example" is neither an address nor a CIDR range`,
		"10.0.0.1/40\n":                    `line 1: "10.0.0.1/40" is neither an address nor a CIDR range`,
		"fe80::1%eth0\n":                   `line 1: "fe80::1%eth0" is neither an address nor a CIDR range`,
		"10.0.0.1 a\n0.0.0.0/0 all\n":      "line 2: 0.0.0.0/0 is every client; to serve without traps, run serve without --plan",
		"::/0\n":                           "line 1: ::/0 is every client; to serve without traps, run serve without --plan",
		"::ffff:10.0.0.0/90 wide\n":        `line 1: "::ffff:10.0.0.0/90" is neither an address nor a CIDR range`,
		strings.Repeat("x", 100):           "line 1: \"" + strings.Repeat("x", 60) + "…\" is neither an address nor a CIDR range",
		strings.Repeat("10.0.0.1\n", 4097): "line 4097: more than 4096 entries; name a range in place of its addresses",
		strings.Repeat("#", 1<<20+1):       "it is over 1048576 bytes",
	} {
		if got, err := ParseAllow([]byte(body)); err == nil || err.Error() != why || got != nil {
			t.Errorf("%.30q: %v, want %s", body, err, why)
		}
	}
}

// A file from an editor that ends lines with a carriage return alone
// holds as many clients as it has lines.
func TestParseAllowTakesAnyLineEnd(t *testing.T) {
	for _, body := range []string{"203.0.113.7 a\r198.51.100.4 b\r", "203.0.113.7 a\r\n198.51.100.4 b", "203.0.113.7 a\n\r\n198.51.100.4 b\n"} {
		got, err := ParseAllow([]byte(body))
		if err != nil || len(got) != 2 || got[0].Note != "a" || got[1].Client != "198.51.100.4" || got[1].Note != "b" {
			t.Errorf("%q: %+v, %v", body, got, err)
		}
	}
}

func FuzzParseAllow(f *testing.F) {
	f.Add([]byte("203.0.113.7\tthe uptime check\n10.20.0.0/16 the office\n# x\n"))
	f.Add([]byte("::ffff:10.0.0.1/104 a\n2001:db8::/32\n\xff\n"))
	f.Add([]byte("::ffff:0.0.0.0/100")) // once an invalid prefix: an IPv4 address with 100 bits
	f.Fuzz(func(t *testing.T, raw []byte) {
		entries, err := ParseAllow(raw)
		if err != nil {
			return
		}
		var again strings.Builder
		for _, e := range entries {
			if !e.Prefix.IsValid() || e.Prefix != e.Prefix.Masked() || e.Prefix.Addr().Is4In6() || strings.ContainsAny(e.Note, "\n") {
				t.Fatalf("%+v", e)
			}
			again.WriteString(e.Client + "\t" + e.Note + "\n")
		}
		// What it read, written out as baitwire allow writes it, reads the same.
		if back, err := ParseAllow([]byte(again.String())); err != nil || len(back) != len(entries) {
			t.Fatalf("written back: %v, %d of %d", err, len(back), len(entries))
		} else {
			for i := range back {
				if back[i] != entries[i] {
					t.Fatalf("written back: %+v, was %+v", back[i], entries[i])
				}
			}
		}
	})
}

// A client in the allow file meets no trap and raises no alert, from the
// moment the file is read again; one taken out of it does again.
func TestAllowFileIsReadAgain(t *testing.T) {
	file := filepath.Join(t.TempDir(), "allow.txt")
	g, up, alerts, _ := setupWith(t, func(c *Config) { c.AllowFile, c.Block, c.BlockSuspects = file, true, true })
	if s, err := g.ReloadAllow(); err != nil || len(s.Entries) != 0 || s.File != file {
		t.Fatalf("no file yet: %+v, %v", s, err)
	}
	// A monitor reads a trap and is a suspect, which here is blocked; two
	// IPv6 clients are suspects by their /64.
	do(g, "203.0.113.7", "GET", "/.env", "")
	do(g, "[2001:db8:1:2::3]", "GET", "/.env", "")
	do(g, "[2001:db8:9:9::3]", "GET", "/.env", "")
	if g.state.level("203.0.113.7") != Suspect || g.state.level("2001:db8:1:2::/64") != Suspect {
		t.Fatal("the clients are not suspects")
	}
	if w := do(g, "203.0.113.7", "GET", "/account", ""); w.Body.String() == "app:/account" {
		t.Fatal("the suspect is not blocked")
	}
	before := len(alerts.events(t))

	os.WriteFile(file, []byte("203.0.113.7\tthe uptime check\n2001:db8:1:2::/64 the office\n2001:db8:9:9::3 one address of a client\n"), 0o644)
	s, err := g.ReloadAllow()
	if err != nil || len(s.Entries) != 3 {
		t.Fatalf("read again: %+v, %v", s, err)
	}
	// The two the file covers whole are released; the client of which it
	// names one address is not, since its other addresses are still watched.
	if strings.Join(s.Released, " ") != "2001:db8:1:2::/64 203.0.113.7" && strings.Join(s.Released, " ") != "203.0.113.7 2001:db8:1:2::/64" {
		t.Errorf("released %v", s.Released)
	}
	if g.state.level("203.0.113.7") != Normal || g.state.level("2001:db8:9:9::/64") != Suspect {
		t.Error("the levels after the file was read")
	}
	events := alerts.events(t)
	if len(events) != before+2 || events[before].Signal != "released" {
		t.Fatalf("the alert log after: %+v", events[before:])
	}
	seenN := func() int { up.mu.Lock(); defer up.mu.Unlock(); return len(up.seen) }
	seen := seenN()
	for _, client := range []string{"203.0.113.7", "[2001:db8:1:2::77]", "[2001:db8:9:9::3]"} {
		if w := do(g, client, "GET", "/.env", ""); w.Body.String() != "app:/.env" {
			t.Errorf("%s got %q for a trap's path, not the app's answer", client, w.Body.String())
		}
	}
	if w := do(g, "203.0.113.7", "GET", "/account", ""); w.Body.String() != "app:/account" {
		t.Errorf("let through, it is still blocked: %q", w.Body.String())
	}
	seen++
	// An IPv4 client that comes through a translator is the client the
	// alert log names, 203.0.113.7, and is let through as that.
	for _, client := range []string{"[64:ff9b::cb00:7107]", "[2002:cb00:7107::1]"} {
		if w := do(g, client, "GET", "/.env", ""); w.Body.String() != "app:/.env" {
			t.Errorf("%s, which is 203.0.113.7, got a trap", client)
		}
		seen++
	}
	if seenN() != seen+3 || len(alerts.events(t)) != before+2 {
		t.Errorf("the app saw %d of 3 requests, and the alert log has %d lines more", seenN()-seen, len(alerts.events(t))-before-2)
	}

	// A file with a mistake is not taken, and the list stays.
	os.WriteFile(file, []byte("203.0.113.7 the uptime check\nmonitor.example\n"), 0o644)
	s, err = g.ReloadAllow()
	if err == nil || !strings.HasSuffix(err.Error(), `allow.txt: line 2: "monitor.example" is neither an address nor a CIDR range`) || len(s.Entries) != 3 || s.Error == "" {
		t.Errorf("a file with a mistake: %+v, %v", s, err)
	}
	if !g.allowed("2001:db8:1:2::77") {
		t.Error("the list did not stay")
	}
	var state AllowState
	if code := adminDo(t, g, "POST", "/allow/reload", &state); code != http.StatusUnprocessableEntity || state.Error == "" || len(state.Entries) != 3 {
		t.Errorf("the admin listener, with the mistake: %d %+v", code, state)
	}

	// A file that is gone while the list has entries is no empty list: an
	// editor that saves by removing the file would lift it for a moment.
	held := filepath.Join(filepath.Dir(file), "held")
	os.Rename(file, held)
	if s, err := g.ReloadAllow(); err == nil || !strings.Contains(err.Error(), "is not there any more; to let nobody through, leave it empty") || len(s.Entries) != 3 || !g.allowed("203.0.113.7") {
		t.Errorf("with the file gone: %+v, %v", s, err)
	}
	// Nor is a pipe at its name waited on.
	if err := syscall.Mkfifo(file, 0o644); err == nil {
		answered := make(chan error, 1)
		go func() { _, err := g.ReloadAllow(); answered <- err }()
		select {
		case err := <-answered:
			if err == nil || !strings.HasSuffix(err.Error(), "is not a file") {
				t.Errorf("a pipe as the file: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a pipe as the file is waited on")
		}
		os.Remove(file)
	}

	// Taken out of the file, a client meets the traps again.
	os.WriteFile(file, []byte("# nobody\n"), 0o644)
	state = AllowState{}
	if code := adminDo(t, g, "POST", "/allow/reload", &state); code != http.StatusOK || len(state.Entries) != 0 || state.Error != "" {
		t.Errorf("the admin listener: %d %+v", code, state)
	}
	do(g, "203.0.113.7", "GET", "/.env", "")
	if g.state.level("203.0.113.7") != Suspect {
		t.Error("taken out of the file, it reads a trap unnoticed")
	}
	state = AllowState{}
	if code := adminDo(t, g, "GET", "/allow", &state); code != http.StatusOK || state.File != file || state.Entries == nil {
		t.Errorf("GET /allow: %d %+v", code, state)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(file, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := g.ReloadAllow(); err == nil || !strings.HasSuffix(err.Error(), "is not a file") {
		t.Errorf("a folder as the file: %v", err)
	}
}

// Without an allow file the routes are not there, and --allow's own list
// works as before.
func TestAllowRoutesNeedAFile(t *testing.T) {
	g, _, alerts, _ := setupWith(t, func(c *Config) { c.Allow = append(c.Allow, netip.MustParsePrefix("10.9.0.0/16")) })
	for _, route := range []string{"GET /allow", "POST /allow/reload"} {
		method, path, _ := strings.Cut(route, " ")
		if code := adminDo(t, g, method, path, nil); code != http.StatusNotFound {
			t.Errorf("%s: %d", route, code)
		}
	}
	do(g, "10.9.3.4", "GET", "/.env", "")
	do(g, "[::ffff:10.9.3.4]", "GET", "/.env", "")
	if n := len(alerts.events(t)); n != 0 {
		t.Errorf("%d alerts for a client of --allow", n)
	}
}
