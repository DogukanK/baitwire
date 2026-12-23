package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const (
	readerLine  = `{"v":1,"id":"a1","ts":"2026-12-07T23:29:16Z","client":"203.0.113.24","signal":"trap_hit","from":"normal","level":"suspect","decoy":"env","method":"GET","path":"/.env","addr":"203.0.113.24","ua":"curl/8.23.0","host":"shop.internal.example","instance":"web-1","ids":["4f9c2a7b1e8d"]}`
	foreignLine = `{"v":1,"id":"a2","ts":"2026-12-07T23:29:56Z","client":"198.51.100.7","signal":"foreign_secret","from":"normal","level":"suspect","method":"GET","path":"/api/x","addr":"198.51.100.7","ua":"python/3","host":"shop.internal.example","instance":"web-1","ids":["4f9c2a7b1e8d"],` +
		`"made_for":[{"client":"203.0.113.24","decoy":"env","path":"/.env","ts":"2026-12-07T23:29:16Z"}]}`
)

// The report and watch say whose value came back, and the reader's story
// says who used it.
func TestTheReaderOfAForeignSecretIsTold(t *testing.T) {
	alerts := []string{readerLine, foreignLine}
	const whose = "the value was made for 203.0.113.24, which read /.env 40 s before; sent by 198.51.100.7"
	const used = "its value was used by another address: 198.51.100.7"
	if out, err := reportOn(t, alerts, nil); err != nil || strings.Count(out, used) != 1 {
		t.Errorf("the report: %v\n%s", err, out)
	}
	if out, err := reportOn(t, alerts, nil, "--client", "198.51.100.7"); err != nil || !strings.Contains(out, whose) {
		t.Errorf("the sender: %v\n%s", err, out)
	}
	if out, err := reportOn(t, alerts, nil, "--client", "203.0.113.24"); err != nil || !strings.Contains(out, "  "+used) {
		t.Errorf("the reader: %v\n%s", err, out)
	}
	if out, err := reportOn(t, alerts, nil, "--html", "-"); err != nil || !strings.Contains(out, "I"+used[1:]) || !strings.Contains(out, "T"+whose[1:]) {
		t.Errorf("the page: %v\n%s", err, out)
	}
	var lines strings.Builder
	if err := stream(strings.NewReader(foreignLine+"\n"), &term{w: &lines}); err != nil || !strings.Contains(lines.String(), whose) {
		t.Errorf("watch: %v\n%s", err, &lines)
	}
}

// What is handed on has no host, no name of a serve, and no address of
// another client, whoever's address was asked for.
func TestAnExportHidesTheNewFields(t *testing.T) {
	alerts := []string{readerLine, foreignLine}
	for _, client := range []string{"198.51.100.7", "203.0.113.24"} {
		other := map[string]string{"198.51.100.7": "203.0.113.24", "203.0.113.24": "198.51.100.7"}[client]
		for _, args := range [][]string{{"--export", "md"}, {"--export", "json"}, {"--html", "-", "--redact"}} {
			for _, show := range []bool{false, true} {
				hidden := []string{other, "shop.internal", "web-1"}
				all := append([]string{"--client", client}, args...)
				if show {
					all = append(all, "--show-address")
				} else {
					hidden = append(hidden, client)
				}
				out, err := reportOn(t, alerts, nil, all...)
				if err != nil {
					t.Fatal(err)
				}
				for _, leak := range hidden {
					if strings.Contains(out, leak) {
						t.Errorf("%v holds %q:\n%s", all, leak, out)
					}
				}
			}
		}
	}
	if out, _ := reportOn(t, alerts, nil, "--client", "198.51.100.7", "--export", "md"); !strings.Contains(out, "made for 203.0.113.0/24, which read /.env 40 s before; sent by 198.51.100.0/24") {
		t.Errorf("the export does not tell whose the value was, by its network:\n%s", out)
	}
}

// serve names itself on its alerts, and takes an --observe-only file: one
// that is not there stops it at the start.
func TestServeTakesObserveOnlyAndInstance(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/account" {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, "the account")
	}))
	defer up.Close()
	withTerminal(t, false) // SIGHUP is then a reload
	dir := t.TempDir()
	base := func(log string) []string {
		return []string{"--upstream", up.URL, "--plan", write(t, "plan.json", testPlan), "--secret-file", write(t, "secret", testSecret),
			"--alert-log", filepath.Join(dir, log), "--policy", "block", "--block-suspects"}
	}
	if err := run(append([]string{"serve", "--observe-only", filepath.Join(dir, "none")}, base("a")...), io.Discard); err == nil || !strings.Contains(err.Error(), "--observe-only: ") {
		t.Errorf("a file that is not there: %v", err)
	}
	host, _ := os.Hostname()
	for log, name := range map[string]string{"named": "web-7", "unnamed": host} {
		t.Run(log, func(t *testing.T) { // each ends its serve
			ranges := write(t, "observe.txt", "127.0.0.0/8 this machine\n")
			args := append(base(log), "--observe-only", ranges)
			if log == "named" {
				args = append(args, "--instance", name)
			}
			addr, said := serving(t, args...)
			get := func(path string) string {
				res, err := http.Get("http://" + addr + path)
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				body, _ := io.ReadAll(res.Body)
				return string(body)
			}
			get("/.env")
			if body := get("/account"); body != "the account" {
				t.Errorf("a client that is only observed got %q", body)
			}
			raw, _ := os.ReadFile(filepath.Join(dir, log))
			if !strings.Contains(string(raw), `"instance":"`+name+`"`) || !strings.Contains(string(raw), `"not_blocked":"observe_only"`) {
				t.Errorf("the alert: %s", raw)
			}
			if !strings.Contains(said.String(), "1 range of ") {
				t.Errorf("the start does not say it: %s", said)
			}
			// Taken out of the file, the range is blocked after a SIGHUP.
			if err := os.WriteFile(ranges, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			self, _ := os.FindProcess(os.Getpid())
			self.Signal(syscall.SIGHUP)
			eventually(t, func() bool { return strings.Contains(said.String(), "observe-only file: read again, 0 ranges") })
			if body := get("/account"); body == "the account" {
				t.Error("still let through after the file was read again")
			}
		})
	}
}

// A serve started with no --policy and no --trusted-proxies marks the proxy
// in front of it, so that CrowdSec beside it does not ban every visitor.
func TestServeMarksAnUnnamedProxyWhenItBlocksNobody(t *testing.T) {
	up := httptest.NewServer(http.NotFoundHandler())
	defer up.Close()
	alerts := filepath.Join(t.TempDir(), "alerts.jsonl")
	addr, _ := serving(t, "--upstream", up.URL, "--plan", write(t, "plan.json", testPlan), "--secret-file", write(t, "secret", testSecret), "--alert-log", alerts)
	from(t, "203.0.113.20", "http://"+addr+"/.env")
	if raw, _ := os.ReadFile(alerts); !strings.Contains(string(raw), `"unlisted_proxy":"127.0.0.1"`) {
		t.Errorf("the alert does not mark the proxy: %s", raw)
	}
}
