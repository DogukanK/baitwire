package scan

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
)

// A Go app's default for a setting is read as an example: a struct tag's,
// cmp.Or's, or the one set when the variable is empty.
func TestGoDefaults(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module github.com/acme/shop\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "main.go"), []byte(`package main

type config struct {
	Port    int    `+"`env:\"PORT\" envDefault:\"8080\"`"+`
	Level   string `+"`envconfig:\"LOG_FORMAT\" default:\"json\"`"+`
	Workers int    `+"`env:\"WORKERS,required\" envDefault:\"4\"`"+`
	Other   string `+"`json:\"other\" default:\"x\"`"+`
	Host    string `+"`default:\"0.0.0.0\" envconfig:\"BIND_HOST\"`"+`
	Key     string `+"`default:\"abc\" mapstructure:\"API_KEY\"`"+`
}

func main() {
	addr := cmp.Or(os.Getenv("LISTEN_ADDR"), ":9000")
	ttl := os.Getenv("CACHE_TTL")
	if ttl == "" {
		ttl = "60"
	}
	a := os.Getenv("TIMEOUT")
	if b == "" {
		b = "30"
	}
	c := os.Getenv("RETRIES")
	if c == "" {
		d = "3"
	}
	mode, ok := os.LookupEnv("RUN_MODE")
	if !ok {
		mode = "release"
	}
	e, set := os.LookupEnv("QUEUE")
	if !ok {
		e = "jobs"
	}
	f, has := os.LookupEnv("REGION")
	if !has {
		g = "eu"
	}
}
`), 0o644)
	p, err := Inspect(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []Var{{"PORT", "8080"}, {"LOG_FORMAT", "json"}, {"WORKERS", "4"}, {"LISTEN_ADDR", ":9000"}, {"CACHE_TTL", "60"}, {"TIMEOUT", ""}, {"RETRIES", ""},
		{"BIND_HOST", "0.0.0.0"}, {"RUN_MODE", "release"}, {"QUEUE", ""}, {"REGION", ""}} {
		if !slices.Contains(p.Env, e) {
			t.Errorf("env %+v not found: %+v", e, p.Env)
		}
	}
	if slices.ContainsFunc(p.Env, func(e Var) bool { return e.Name == "API_KEY" }) {
		t.Errorf("a mapstructure tag names no environment variable: %+v", p.Env)
	}
}

func TestInspectGo(t *testing.T) {
	p := inspect(t, "go-app")
	if p.Stack != "go-http" || p.Org != "acme" || p.Repo != "orders-api" || p.HasPprof {
		t.Fatalf("got %+v", p)
	}
	for _, n := range []string{"PORT", "DATABASE_URL", "STRIPE_SECRET_KEY", "STRIPE_WEBHOOK_SECRET", "JWT_SIGNING_KEY", "LISTEN_ADDR"} {
		if !slices.ContainsFunc(p.Env, func(e Var) bool { return e.Name == n }) {
			t.Errorf("setting %s not found: %+v", n, p.Env)
		}
	}
	if slices.ContainsFunc(p.Env, func(e Var) bool { return e.Name == "TEST_ONLY_SETTING" }) || slices.Contains(p.Routes, "/only-in-tests") {
		t.Errorf("a _test.go file was read: %+v %v", p.Env, p.Routes)
	}
	for _, r := range []string{"/", "/healthz", "/orders", "/orders/{id}", "/orders/{id}/refund", "/files/*", "/static/*"} {
		if !slices.Contains(p.Routes, r) {
			t.Errorf("route %s not found: %v", r, p.Routes)
		}
	}
	if slices.ContainsFunc(p.Env, func(e Var) bool { return e.Name == "TEST_DB_PATH" }) {
		t.Errorf("a TEST_ setting configures test runs, not a deployment: %+v", p.Env)
	}
	if slices.Contains(p.Routes, "/orders/{id}/*") {
		t.Errorf("a router's route with a trailing slash is no subtree: %v", p.Routes)
	}
	if !slices.Equal(p.Mounts, []string{"/api/v1"}) {
		t.Errorf("the API router is mounted at /api/v1: %v", p.Mounts)
	}
}

func TestProposeFitsAGoProject(t *testing.T) {
	p, raw := propose(t, "go-app")
	if bytes.Contains(raw, []byte("real_value_never_read")) || bytes.Contains(raw, []byte("prod-db")) {
		t.Fatalf("scan read the real .env:\n%s", raw)
	}
	env := decoy(p, "/.env")
	for _, want := range []string{"PORT=8080\n", "LOG_LEVEL=info\n", "DATABASE_URL=postgres://orders-api:{{hex DATABASE_URL}}@localhost:5432/orders-api\n",
		"STRIPE_SECRET_KEY=sk_live_{{alnum24 STRIPE_SECRET_KEY}}\n", "JWT_SIGNING_KEY={{hex JWT_SIGNING_KEY}}\n", "ADMIN_EXPORT_PATH=/api/v1/internal/export?tenant={{hex ADMIN_EXPORT_PATH}}\n"} {
		if env == nil || !strings.Contains(env.Body, want) {
			t.Fatalf("/.env lacks %q:\n%s", want, raw)
		}
	}
	cmd := decoy(p, "/debug/pprof/cmdline")
	if cmd == nil || !strings.HasPrefix(cmd.Body, "/app/orders-api\x00-addr=:8080\x00-port=8080\x00") ||
		!strings.Contains(cmd.Body, "\x00-database-url=postgres://orders-api:{{hex DATABASE_URL}}@localhost:5432/orders-api\x00") {
		t.Fatalf("pprof's cmdline shows the settings as flags:\n%s", raw)
	}
	// Each profile the index links to answers; the trace as pprof does where
	// the app traces itself, since a trace is binary.
	index := decoy(p, "/debug/pprof/")
	for _, m := range regexp.MustCompile(`href='(\w+)\?debug=1'`).FindAllStringSubmatch(index.Body, -1) {
		if d := decoy(p, "/debug/pprof/"+m[1]); d == nil || (m[1] == "trace") != (d.Status == 500) {
			t.Errorf("/debug/pprof/%s: %v", m[1], d)
		} else if d != nil && d.Headers["X-Content-Type-Options"] != "nosniff" {
			t.Errorf("/debug/pprof/%s lacks pprof's nosniff header", m[1])
		}
	}
	// The CPU profile records for 30 seconds, or as long as asked, and is the
	// legacy profile of an idle process: no samples, and the app's mappings.
	if cpu := decoy(p, "/debug/pprof/profile"); cpu.Seconds != 30 || !cpu.Gzip || !strings.HasPrefix(cpu.Body, "\x00\x00\x00\x00\x00\x00\x00\x00\x03\x00") ||
		!regexp.MustCompile(`\n00400000-[0-9a-f]{8} r-xp 00000000 00:[0-9a-f]{2} \d+ {20,}/app/orders-api\n`).MatchString("\n"+cpu.Body[strings.Index(cpu.Body, "00400000-"):]) {
		t.Errorf("CPU profile: %+v", cpu)
	}
	if g := decoy(p, "/debug/pprof/goroutine"); !strings.Contains(g.Body, "\tmain.main+0x1cc\t\tgit.acme.internal/acme/orders-api/v2/cmd/server/main.go:29\n") ||
		!strings.Contains(index.Body, "<td>7</td><td><a href='goroutine?debug=1'>") || !strings.HasPrefix(g.Body, "goroutine profile: total 7\n") ||
		!strings.Contains(g.Body, "runtime/trace.(*traceMultiplexer).startLocked.func1") { // the app traces itself, so its trace is refused
		t.Errorf("the goroutines are the app's, as many as the index says:\n%s", g.Body)
	}
	if c := decoy(p, "/backup/config.yaml"); c == nil || !strings.Contains(c.Body, "jwt_signing_key: \"{{hex JWT_SIGNING_KEY}}\"\n") {
		t.Fatalf("the backup config is YAML with lower-case keys:\n%s", raw)
	}
	if ep := decoy(p, "/api/v1/internal/export"); ep == nil || ep.LockedBody != "{\"error\":\"unauthorized\"}\n" {
		t.Fatalf("the export goes under the mounted API:\n%s", raw)
	}

	// An app that imports net/http/pprof serves /debug/pprof/ itself.
	p2 := inspect(t, "go-app")
	p2.HasPprof = true
	raw2, err := Propose(p2)
	if err != nil || bytes.Contains(raw2, []byte("/debug/pprof/")) {
		t.Fatalf("pprof traps in front of an app that serves pprof: %v\n%s", err, raw2)
	}
}

// pprof's index counts what each profile then shows: heap and allocs every
// record, the others their total.
func TestThePprofIndexCountsWhatTheProfilesShow(t *testing.T) {
	p, _ := propose(t, "go-app")
	index := decoy(p, "/debug/pprof/")
	for _, name := range []string{"allocs", "heap", "goroutine", "threadcreate", "block", "mutex"} {
		m := regexp.MustCompile(`<tr><td>(\d+)</td><td><a href='` + name + `\?debug=1'>`).FindStringSubmatch(index.Body)
		d := decoy(p, "/debug/pprof/"+name)
		if m == nil || d == nil {
			t.Fatalf("%s: no row or no trap", name)
		}
		n := len(regexp.MustCompile(`(?m)^\d+: \d+ \[\d+: \d+\] @`).FindAllString(d.Body, -1))
		if total := regexp.MustCompile(`profile: total (\d+)`).FindStringSubmatch(d.Body); total != nil {
			n, _ = strconv.Atoi(total[1])
		}
		if strconv.Itoa(n) != m[1] {
			t.Errorf("%s: the index counts %s, the profile shows %d", name, m[1], n)
		}
	}
	// The full dump the index links to shows the same goroutines, each with its id.
	dump := decoy(p, "/debug/pprof/goroutine?debug=2")
	if dump == nil || strings.Count(dump.Body, "\ngoroutine ")+1 != 7 || !strings.Contains(dump.Body, "\ngoroutine 18 [trace reader (blocked)]:\n") || !strings.Contains(dump.Body, "main.main()\n\tgit.acme.internal/acme/orders-api/v2/cmd/server/main.go:29 +0x1cd\n") {
		t.Errorf("the full dump: %v", dump)
	}
}

// Each profile downloads as Go serves it, gzip-compressed, unless it is
// asked for ?debug=1, as the index links to it, which shows the same text.
func TestPprofProfilesDownloadAsGoServesThem(t *testing.T) {
	p, _ := propose(t, "go-app")
	for _, name := range []string{"goroutine", "heap", "allocs", "threadcreate", "block", "mutex", "goroutineleak"} {
		file, text := decoy(p, "/debug/pprof/"+name), decoy(p, "/debug/pprof/"+name+"?debug=1")
		if file == nil || text == nil || !file.Gzip || text.Gzip || file.Body != text.Body ||
			file.ContentType != "application/octet-stream" || file.Headers["Content-Disposition"] != `attachment; filename="`+name+`"` ||
			text.ContentType != "text/plain; charset=utf-8" || file.Headers["X-Content-Type-Options"] != "nosniff" || text.Headers["X-Content-Type-Options"] != "nosniff" {
			t.Errorf("%s: %+v\n%+v", name, file, text)
		}
	}
	for _, name := range []string{"cmdline", "symbol"} { // text whatever the query
		if d := decoy(p, "/debug/pprof/"+name); d == nil || d.Gzip || decoy(p, "/debug/pprof/"+name+"?debug=1") != nil {
			t.Errorf("%s: %+v", name, d)
		}
	}
	for _, d := range p.Decoys { // pprof writes as it goes, with no length of its own
		if strings.HasPrefix(d.Path, "/debug/pprof/") && !d.Streamed {
			t.Errorf("%s is not streamed", d.ID)
		}
	}
	if d := decoy(p, "/debug/pprof"); d == nil || d.Status != 307 || d.Headers["Location"] != "/debug/pprof/" || d.Streamed {
		t.Errorf("no redirect as Go's mux makes it: %+v", d) // the mux sends the bare path on to the index
	}
}

// pprof's traces name the module where the plan's .git/config says the
// code is: a private Git host in go.mod is never served, nor a namespace
// such as github.com/platform that someone else may own, nor a main file
// whose path holds a tell.
func TestGoTracesNameNoPrivateHost(t *testing.T) {
	for _, c := range []struct{ file, site, want string }{
		{"cmd/api/main.go", "", "git.platform.internal/platform/orders/v3/cmd/api/main.go:29 "},
		{"cmd/artex/main.go", "", "git.platform.internal/platform/orders/main.go:29 "},
		{"cmd/api/main.go", "https://www.orders.example", "www.orders.example/gitlab/platform/orders/v3/cmd/api/main.go:29 "},
	} {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module git.corp.acme.internal/platform/orders/v3\n"), 0o644)
		os.MkdirAll(filepath.Join(dir, filepath.Dir(c.file)), 0o755)
		os.WriteFile(filepath.Join(dir, c.file), []byte("package main\n\nfunc main() { http.ListenAndServe(\":8080\", nil) }\n"), 0o644)
		p, err := Inspect(dir, "")
		if err != nil {
			t.Fatal(err)
		}
		p.PublicURL = c.site
		raw, err := Propose(p)
		if err != nil {
			t.Fatalf("%s: %v", c.file, err)
		}
		plan, _ := guard.ParsePlan(raw)
		remote := regexp.MustCompile(`@(\S+)\.git\n`).FindStringSubmatch(decoy(plan, "/.git/config").Body)
		dump := decoy(plan, "/debug/pprof/goroutine?debug=2").Body
		if bytes.Contains(raw, []byte("corp.acme.internal")) || bytes.Contains(raw, []byte("github.com/")) || !strings.Contains(dump, "\t"+c.want) ||
			remote == nil || !strings.HasPrefix(c.want, remote[1]+"/") {
			t.Errorf("%s: .git/config's remote is %v; the trace names\n%s", c.file, remote, regexp.MustCompile(`main\.main\(\)\n\t[^ ]+`).FindString(dump))
		}
	}
}

// A module path's host is never the organisation. Of a path of two
// elements, as a vanity path go.acme.io/billing, it would be: served in the
// git remote, the mail domain and the traces, only with its dots as dashes.
func TestGoModuleHostIsNoOrganisation(t *testing.T) {
	for module, want := range map[string]string{
		"git.corp.acme.com/orders":          "orders/orders",
		"go.acme.io/billing/v2":             "billing/billing",
		"github.com/acme/orders":            "acme/orders",
		"git.corp.acme.com/platform/orders": "platform/orders",
		"orders":                            "orders/orders",
		"corp.acme.com":                     "shop/shop", // a host alone: the folder's name
	} {
		dir := filepath.Join(t.TempDir(), "shop")
		os.MkdirAll(dir, 0o755)
		os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module "+module+"\n"), 0o644)
		os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\nfunc main() { http.ListenAndServe(\":8080\", nil) }\n"), 0o644)
		p, err := Inspect(dir, "")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := Propose(p)
		if err != nil {
			t.Fatal(err)
		}
		if p.Org+"/"+p.Repo != want || bytes.Contains(raw, []byte("corp")) || bytes.Contains(raw, []byte("acme-io")) {
			t.Errorf("module %s: %s/%s, want %s; the plan names %q", module, p.Org, p.Repo, want, regexp.MustCompile(`.{0,30}(corp|acme-io).{0,30}`).FindAll(raw, 2))
		}
	}
}

// The Go backup is dated as Go's file server dates it, a week to two months
// before the scan; the file answers ranges and the listing does not, and the
// bare path redirects as Go's mux does where the file server is mounted.
func TestTheGoBackupIsDatedAsItsFileServerDatesIt(t *testing.T) {
	p, _ := propose(t, "go-app")
	dir, file, redirect := decoy(p, "/backup/"), decoy(p, "/backup/config.yaml"), decoy(p, "/backup")
	if dir == nil || file == nil || redirect == nil {
		t.Fatalf("%v %v %v", dir, file, redirect)
	}
	mod, err := http.ParseTime(file.Headers["Last-Modified"])
	if age := time.Since(mod); err != nil || age < 7*24*time.Hour || age > 60*24*time.Hour || dir.Headers["Last-Modified"] != file.Headers["Last-Modified"] ||
		file.Headers["Accept-Ranges"] != "bytes" || dir.Headers["Accept-Ranges"] != "" {
		t.Errorf("%v %v", dir.Headers, file.Headers)
	}
	if redirect.Status != 307 || redirect.Headers["Location"] != "/backup/" || redirect.Body != "<a href=\"/backup/\">Temporary Redirect</a>.\n\n" {
		t.Errorf("%+v", redirect)
	}
	// The file server sends index.html to its folder, and a file asked for as a folder back to the file.
	for at, to := range map[string]string{"/backup/index.html": "./", "/backup/config.yaml/": "../config.yaml"} {
		if d := decoy(p, at); d == nil || d.Status != 301 || d.Headers["Location"] != to || d.Body != "" {
			t.Errorf("%s: %+v", at, d)
		}
	}
}

// A Go server's profiles show its own process, never baitwire's: each scan
// draws where its memory lies, its binary's layout, its clock and its
// counts, and they agree with each other as one process's would.
func TestPprofShowsAProcessOfItsOwn(t *testing.T) {
	reMaps := regexp.MustCompile(`(?m)^([0-9a-f]{8,12})-([0-9a-f]{8,12}) (\S{4}) ([0-9a-f]{8}) ([0-9a-f]{2}:[0-9a-f]{2}) (\d+) +(.*)$`)
	reStat := regexp.MustCompile(`(?m)^# (\w+) = (\d+)(?: / (\d+))?$`)
	reHeap := regexp.MustCompile(`0x([0-9a-f]{11,12})\b`)
	seen := map[string]bool{}
	for range 2 {
		p, _ := propose(t, "go-app")
		cpu, g2, heap := decoy(p, "/debug/pprof/profile").Body, decoy(p, "/debug/pprof/goroutine?debug=2").Body, decoy(p, "/debug/pprof/heap?debug=1").Body
		g1 := decoy(p, "/debug/pprof/goroutine?debug=1").Body
		type region struct {
			lo, hi     uint64
			perm, name string
		}
		var maps []region
		for _, m := range reMaps.FindAllStringSubmatch(cpu[strings.Index(cpu, "00400000-"):], -1) {
			lo, _ := strconv.ParseUint(m[1], 16, 64)
			hi, _ := strconv.ParseUint(m[2], 16, 64)
			off, _ := strconv.ParseUint(m[4], 16, 64)
			if lo >= hi || lo%4096 != 0 || hi%4096 != 0 || len(maps) > 0 && lo < maps[len(maps)-1].hi {
				t.Errorf("mapping out of order: %s", m[0])
			}
			if strings.HasPrefix(m[7], "/app/") && off != lo-0x400000 {
				t.Errorf("the binary's mapping is not at its file offset: %s", m[0])
			}
			maps = append(maps, region{lo, hi, m[3], m[7]})
		}
		if len(maps) != 9 {
			t.Fatalf("%d mappings:\n%q", len(maps), cpu)
		}
		in := func(a uint64, perm string) bool {
			return slices.ContainsFunc(maps, func(r region) bool {
				return r.lo <= a && a < r.hi && r.perm == perm && strings.HasPrefix(r.name, "/app/")
			})
		}
		// Every PC lies in the binary's code, and what else the goroutines hold of it in its data.
		reAddr := regexp.MustCompile(`0x([0-9a-f]{6,7})\b`)
		for _, body := range []string{g1, heap, decoy(p, "/debug/pprof/threadcreate?debug=1").Body} {
			for _, m := range reAddr.FindAllStringSubmatch(body, -1) {
				if a, _ := strconv.ParseUint(m[1], 16, 64); !in(a, "r-xp") {
					t.Errorf("PC %s lies outside the code", m[0])
				}
			}
		}
		for _, m := range reAddr.FindAllStringSubmatch(g2, -1) {
			if a, _ := strconv.ParseUint(m[1], 16, 64); !in(a, "r-xp") && !in(a, "rw-p") {
				t.Errorf("%s lies in neither the binary's code nor its data", m[0])
			}
		}
		for _, m := range reHeap.FindAllStringSubmatch(g2, -1) {
			a, _ := strconv.ParseUint(m[1], 16, 64)
			if !slices.ContainsFunc(maps, func(r region) bool { return r.lo <= a && a < r.hi }) {
				t.Errorf("%s lies in no mapping", m[0])
			}
		}
		st := map[string]int{}
		for _, m := range reStat.FindAllStringSubmatch(heap, -1) {
			st[m[1]], _ = strconv.Atoi(m[2])
			if m[3] != "" {
				st[m[1]+"Sys"], _ = strconv.Atoi(m[3])
			}
		}
		if st["Sys"] != st["HeapSys"]+st["StackSys"]+st["MSpanSys"]+st["MCacheSys"]+st["BuckHashSys"]+st["GCSys"]+st["OtherSys"] ||
			st["HeapSys"] != st["HeapIdle"]+st["HeapInuse"] || st["HeapObjects"] != st["Mallocs"]-st["Frees"] ||
			st["HeapReleased"] > st["HeapIdle"] || st["Alloc"] > st["HeapInuse"] || st["Alloc"] != st["HeapAlloc"] || st["HeapInuse"]%8192 != 0 ||
			st["TotalAlloc"] <= st["Alloc"] || st["Frees"] <= 0 {
			t.Errorf("MemStats disagree with themselves: %v", st)
		}
		cycles := regexp.MustCompile(`cycles/second=(\d+)`).FindStringSubmatch(decoy(p, "/debug/pprof/block").Body)
		if c, _ := strconv.Atoi(cycles[1]); c < 19e8 || c > 36e8 || !strings.Contains(decoy(p, "/debug/pprof/mutex").Body, cycles[0]) {
			t.Errorf("cycles: %v", cycles)
		}
		seen[cpu[strings.Index(cpu, "00400000-"):]] = true
		seen[g1], seen[g2], seen[heap] = true, true, true
	}
	if len(seen) != 8 {
		t.Error("two scans gave a profile alike")
	}
}
