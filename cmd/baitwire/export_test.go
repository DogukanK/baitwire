package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestExportCutsWhatItHandsOn(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.24":      "203.0.113.0/24",
		"10.0.0.0/8":        "10.0.0.0/8", // wider than a /24 already
		"2001:db8:1:2::/64": "2001:db8::/32",
		"2001:db8:1:2::9":   "2001:db8::/32",
		"::ffff:192.0.2.77": "192.0.2.0/24",
		"not an address":    "a client",
		"fe80::1%eth0":      "a client",
	} {
		if got := masked(in); got != want {
			t.Errorf("masked(%q) = %q, want %q", in, got, want)
		}
	}
	const s = "4f9c2a7b1e8d3c6a5b0f9e8d7c6b5a41"
	for in, want := range map[string]string{
		// Names stay.
		"/api/checkins":                  "/api/checkins",
		"/.git/config":                   "/.git/config",
		"/backup/settings.py":            "/backup/settings.py",
		"/wp-content/plugins/readme.txt": "/wp-content/plugins/readme.txt",
		"/API/Users/password-reset":      "/API/Users/password-reset",
		"/api/v1/users/42":               "/api/v1/users/42",
		// The id serve writes in place of a fake secret is cut as the ids are.
		"/api/key/[4f9c2a7b1e8d]":           "/api/key/[4f9c…1e8d]",
		"/api/key/[4f9c2a7b1e8d~]":          "/api/key/[4f9c…1e8d~]",
		"/files/key=[4f9c2a7b1e8d];v=1":     "/files/key=[4f9c…1e8d];v=1",
		"/a/[4f9c2a7b1e8d][AKIAIOSFODNN7A]": "/a/[4f9c…1e8d][AKIA…NN7A]",
		// Whatever is not plainly a name is cut, whatever it is made of.
		"/k/" + s:                      "/k/4f9c…5a41",
		"/k/" + s + "!":                "/k/4f9c…a41!",
		"/k/(" + s + ")":               "/k/(4f9…a41)",
		"/k/user@" + s:                 "/k/user…5a41",
		"/k/Bearer " + s:               "/k/Bear…5a41",
		"/k/" + s + ";v=1":             "/k/4f9c…;v=1",
		"/k/" + s + "=" + s:            "/k/4f9c…5a41",
		"/cb/code=" + s + "&state=xyz": "/cb/code…=xyz",
		"/search?q=" + s:               "/sear…5a41", // a ? that was sent encoded: no query, and cut all the same
		"/t/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl": "/t/eyJh…dXJl",
		"/k/abcdefghijklmnopqrstuvwx":                          "/k/abcd…uvwx",           // letters alone, and no word
		"/k/wJalrXUtnFEMI/bPxRfiCYEXAMPLEKEY":                  "/k/wJal…FEMI/bPxR…EKEY", // a key with a slash in it
		"/card/4111111111111111":                               "/card/4111…1111",
		"/pw/hunter2hunter2":                                   "/pw/hunt…ter2",
		"/x/" + strings.Repeat("é", 20):                        "/x/éééé…éééé",
		// Cut though they are no secret: an export does not guess.
		"/teams/engineering/day/2026-12-13": "/teams/engineering/day/2026…2-13",
		"/docs/internationalization":        "/docs/inte…tion",
		"/blog/top-10-things-to-do":         "/blog/top-…o-do",
		"/js/resetPasswordForm":             "/js/rese…Form",
		// Eight characters or fewer stay, whatever they are.
		"/pw/hunter2": "/pw/hunter2",
	} {
		if got := safePath(in); got != want {
			t.Errorf("safePath(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{"GET": "GET", "PROPFIND": "PROPFIND", s: "4f9c…5a41", "get": "get", "Deleteeverything": "Dele…hing", strings.Repeat("A", 17): "AAAA…AAAA"} {
		if got := safeMethod(in); got != want {
			t.Errorf("safeMethod(%q) = %q, want %q", in, got, want)
		}
	}
	if cut("4f9c2a7b1e8d") != "4f9c…1e8d" || cut("short") != "short" || cut("ğüşiöçĞÜŞİ") != "ğüşi…ĞÜŞİ" {
		t.Error("cut")
	}
}

// The logs of a client that sent its fake secret back in a path, where
// serve writes its id, and that put a secret into the path, the query and
// the method of other requests: the export holds none of them and not the
// address, in either format, and says what it left out.
func TestExportLeavesOutSecretsQueriesAndTheAddress(t *testing.T) {
	const secret, addr = "4f9c2a7b1e8d3c6a5b0f9e8d7c6b5a41", "203.0.113.24"
	alerts := []string{
		alertLine("23:29:16", addr, "trap_hit", "normal", "suspect", "env", "GET", "/.env", "4f9c2a7b1e8d"),
		alertLine("23:29:29", addr, "secret_reuse", "suspect", "confirmed", "", "GET", "/api/key/[4f9c2a7b1e8d]", "4f9c2a7b1e8d"),
		alertLine("23:29:40", addr, "secret_reuse", "confirmed", "confirmed", "", "POST", "/api/login", "4f9c2a7b1e8d"),
	}
	access := []string{
		accessLine("23:28:07", addr, "GET", "/reset/"+secret, 200),
		accessLine("23:29:30", addr, "GET", "/api/key/"+secret, 404),
		accessLine("23:29:31", addr, secret, "/api/checkins", 200),
		strings.Replace(accessLine("23:29:32", addr, "GET", "/api/export", 200), `"query":""`, `"query":"tenant=acme"`, 1),
		accessLine("23:29:41", addr, "POST", "/api/login", 200),
		accessLine("23:29:42", addr, "GET", "/api/teams/engineering/day/2026-12-13", 200),
		strings.Replace(accessLine("23:29:43", addr, "GET", "/search", 200), `"query":""`, `"query":"q=`+secret+`&account=jane"`, 1),
	}
	for _, format := range []string{"md", "json"} {
		out, err := reportOn(t, alerts, access, "--client", addr, "--export", format)
		if err != nil {
			t.Fatal(err)
		}
		for _, leak := range []string{addr, secret, "4f9c2a7b1e8d", "tenant", "acme", "jane", "account", secret[4:28]} {
			if strings.Contains(out, leak) {
				t.Errorf("%s: the export holds %q:\n%s", format, leak, out)
			}
		}
		for _, want := range []string{"203.0.113.0/24", "/api/key/[4f9c…1e8d]", "/api/login", "4f9c…5a41", "the address: the client is given as its network"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: the export lacks %q:\n%s", format, want, out)
			}
		}
		// Asked for, the address is there, and nothing else is more.
		out, err = reportOn(t, alerts, access, "--client", addr, "--export", format, "--show-address")
		if err != nil || !strings.Contains(out, addr) || strings.Contains(out, secret) || strings.Contains(out, "203.0.113.0/24") || strings.Contains(out, "the client is given as its network") {
			t.Errorf("%s with --show-address: %v\n%s", format, err, out)
		}
	}

	out, _ := reportOn(t, alerts, access, "--client", addr, "--export", "json")
	var x exported
	if err := json.Unmarshal([]byte(out), &x); err != nil {
		t.Fatalf("the JSON does not parse: %v\n%s", err, out)
	}
	if x.Schema != 1 || !x.AddressMasked || x.Client != "203.0.113.0/24" || x.HighestLevel != "confirmed" || len(x.Timeline) != 3 || x.Timeline[1].Path != "/api/key/[4f9c…1e8d]" || x.Timeline[1].Count != 1 ||
		x.Confirmed.Format("15:04:05") != "23:29:29" || x.Requests == nil || x.Requests.Total != 7 || len(x.Requests.Stretches) != 2 || x.Requests.Stretches[1].Name != "once confirmed" || x.Requests.Stretches[1].Writes != 2 || x.Requests.Stretches[1].Refused["404"] != 1 ||
		len(x.LeftOut) != 6 || len(x.Timeline[0].IDs) != 1 || x.Timeline[0].IDs[0] != "4f9c…1e8d" {
		t.Errorf("the JSON: %+v\n%s", x, out)
	}
	md, _ := reportOn(t, alerts, access, "--client", addr, "--export", "md")
	for _, want := range []string{
		"# Incident: 203.0.113.0/24\n",
		"- **Client:** 203.0.113.0/24 (its network: the address is left out)\n",
		"- **Level:** confirmed\n",
		"- **Alerts:** 3, from 2026-12-13 23:29:16 UTC to 2026-12-13 23:29:40 UTC\n",
		"- **Confirmed:** 2026-12-13 23:29:29 UTC, when it sent back a fake secret that only a trap had given it\n",
		"- **Requests:** 7, 0 of them for traps; the app accepted 2 write requests\n",
		"  23:28:07  first request: GET /reset/*\n",
		"```text\n203.0.113.0/24  confirmed\n",
		"            on GET /api/key/[4f9c…1e8d]\n",
		"Times without a date are on 2026-12-13.\n",
		"## What this file leaves out\n",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("the Markdown lacks %q:\n%s", want, md)
		}
	}
	if strings.Contains(md, "--release") || strings.Contains(md, "\033") {
		t.Errorf("the Markdown tells how to release the client, or holds an escape code:\n%s", md)
	}
	// Without an access log the export says that it has the alerts alone.
	out, err := reportOn(t, alerts, nil, "--client", addr, "--export", "json")
	if err != nil || strings.Contains(out, `"requests"`) || !strings.Contains(out, "what the app answered: no access log was read") {
		t.Errorf("with no access log: %v\n%s", err, out)
	}
}

// What a client sent cannot write Markdown into the page: its paths and
// its User-Agent stand in a block that they cannot end.
func TestExportKeepsAClientsTextInItsBlock(t *testing.T) {
	const addr = "198.51.100.9"
	alerts := []string{
		alertLine("10:00:00", addr, "trap_hit", "normal", "suspect", "env", "GET", "/.env"),
		alertLine("10:00:05", addr, "secret_reuse", "suspect", "confirmed", "", "GET", "/a/````/[x](http://evil.example)", "4f9c2a7b1e8d"),
	}
	access := []string{strings.Replace(accessLine("10:00:01", addr, "GET", "/", 200), "python-requests/2.32", "```\\n# Owned\\n[click](http://evil.example)", 1)}
	md, err := reportOn(t, alerts, access, "--client", addr, "--export", "md")
	if err != nil {
		t.Fatal(err)
	}
	open := strings.Index(md, "`````text\n")
	if open < 0 || strings.Count(md, "\n`````\n") != 1 {
		t.Fatalf("the block is not fenced past the longest run of backticks in it:\n%s", md)
	}
	end := strings.Index(md, "\n`````\n")
	for _, inside := range []string{"/a/````/[x](http:", "# Owned", "[click](http://evil.example)"} {
		if at := strings.Index(md, inside); at < open || at > end {
			t.Errorf("%q is not inside the block (at %d, block %d to %d):\n%s", inside, at, open, end, md)
		}
	}
	for _, line := range strings.Split(md[:open]+md[end:], "\n") {
		if strings.Contains(line, "evil.example") || strings.HasPrefix(line, "# Owned") {
			t.Errorf("outside the block: %q", line)
		}
	}
}

func TestExportAsksForWhatItNeeds(t *testing.T) {
	alerts := []string{alertLine("10:00:00", "198.51.100.9", "trap_hit", "normal", "suspect", "env", "GET", "/.env")}
	for _, c := range []struct {
		args []string
		why  string
	}{
		{[]string{"--export", "md"}, "--export writes one client's incident, so it needs --client ADDRESS"},
		{[]string{"--export", "pdf", "--client", "198.51.100.9"}, `--export is md or json, got "pdf"`},
		{[]string{"--show-address", "--client", "198.51.100.9"}, "--show-address is for --export"},
		{[]string{"--export", "json", "--client", "192.0.2.1"}, "the alert log holds nothing of 192.0.2.1, and no access log was read"},
	} {
		out, err := reportOn(t, alerts, nil, c.args...)
		if err == nil || !strings.Contains(err.Error(), c.why) || out != "" {
			t.Errorf("%q: %v, said %q; want %s", c.args, err, out, c.why)
		}
	}
	// A client no alert names, but with requests: its part of the access
	// log, and in the Markdown the day its times are on.
	access := []string{accessLine("10:00:01", "192.0.2.1", "GET", "/", 200)}
	out, err := reportOn(t, alerts, access, "--client", "192.0.2.1", "--export", "json")
	var x exported
	if err != nil || json.Unmarshal([]byte(out), &x) != nil || x.Level != "normal" || len(x.Timeline) != 0 || x.Requests.Total != 1 {
		t.Errorf("a client with requests alone: %v\n%s", err, out)
	}
	if out, err := reportOn(t, alerts, access, "--client", "192.0.2.1", "--export", "md"); err != nil || !strings.Contains(out, "Times without a date are on 2026-12-13.") || !strings.Contains(out, "- **Alerts:** none names this client") {
		t.Errorf("a client with requests alone, as Markdown: %v\n%s", err, out)
	}
	// One with alerts and no request has no times of requests, and a
	// release is not counted among its alerts.
	alerts = append(alerts, strings.Replace(alertLine("10:00:09", "198.51.100.9", "trap_hit", "suspect", "suspect", "env", "GET", "/.env"), `"signal"`, `"skipped":4,"signal"`, 1),
		alertLine("10:05:00", "198.51.100.9", "released", "suspect", "normal", "", "", ""))
	out, err = reportOn(t, alerts, access, "--client", "198.51.100.9", "--export", "json")
	if err != nil || strings.Contains(out, "0001-01-01") || !strings.Contains(out, `"total": 0`) {
		t.Errorf("a client with alerts alone: %v\n%s", err, out)
	}
	if out, err := reportOn(t, alerts, access, "--client", "198.51.100.9", "--export", "md"); err != nil || !strings.Contains(out, "- **Alerts:** 6, from") || !strings.Contains(out, "- **Level:** normal\n") {
		t.Errorf("a released client, as Markdown: %v\n%s", err, out)
	}
	if _, err := reportOn(t, alerts, access, "--client", "192.0.2.99", "--export", "md"); err == nil || !strings.Contains(err.Error(), "the logs hold nothing of 192.0.2.99: no alert names it, and no request is from it") {
		t.Errorf("nothing of the client in either log: %v", err)
	}
}

// More alerts than the JSON lists are counted, not written. The Markdown
// tells alerts that change no level together, as the report does.
func TestExportBoundsItsTimeline(t *testing.T) {
	var alerts []string
	for i := range maxExported + 7 {
		alerts = append(alerts, alertLine(fmt.Sprintf("%02d:%02d:%02d", i/3600, i/60%60, i%60), "198.51.100.9", "trap_hit", "suspect", "suspect", "env", "GET", "/.env"))
	}
	out, err := reportOn(t, alerts, nil, "--client", "198.51.100.9", "--export", "json")
	var x exported
	if err != nil || json.Unmarshal([]byte(out), &x) != nil || len(x.Timeline) != maxExported || x.TimelineCut != 7 || x.LastAlert.Format("15:04:05") != "01:23:26" {
		t.Errorf("%v: %d listed, %d cut, last %s", err, len(x.Timeline), x.TimelineCut, x.LastAlert)
	}
}
