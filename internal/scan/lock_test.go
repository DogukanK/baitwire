package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
	"github.com/DogukanK/baitwire/internal/guard"
)

// The other tests look for the names a scan draws; these are the ones they find.
func fixedNames(org, repo string) names {
	return names{Token: "ADMIN_API_TOKEN", Export: "ADMIN_EXPORT_PATH", Admin: account{"svc-backup", "SVC_BACKUP_KEY"},
		Reports: account{"svc-reports", "SVC_REPORTS_KEY"}, Mail: repo + ".internal", Branch: "main",
		GitUser: "deploy", GitToken: "GIT_DEPLOY_TOKEN", GitHost: "git." + org + ".internal",
		Denied: "Missing or invalid API token. Send it as: Authorization: Bearer <token>", Internal: "internal", Tenant: "tenant", Backup: "backup", API: api{"internal API", "1.2.0", "Export accounts", "List users"},
		OldEnv: "/.env.bak", Commit: "8f2c1d7e9ab04c35d6e1f0a2b3c4d5e6f7081929"}
}

// bothEntries are a scan's own names, for a plan with both of the stack's
// robots.txt entries.
func bothEntries(org, repo string) names {
	n := newNames(org, repo)
	n.Crumbs = 0
	return n
}

func TestMain(m *testing.M) {
	drawNames = fixedNames
	os.Exit(m.Run())
}

// A made-up host is one no one can own, or the site's own: an agent would
// clone from the git remote with the fake token in its URL, and a made-up
// .com or .io may be someone else's server.
func TestMadeUpHostsAreNoOnesElse(t *testing.T) {
	for range 300 {
		n := newNames("acme", "shop")
		for _, h := range []string{n.Mail, n.GitHost} {
			if !strings.HasSuffix(h, ".internal") && !strings.HasSuffix(h, ".local") {
				t.Fatalf("%s may be someone's", h)
			}
		}
	}
	for _, c := range []struct{ site, git, mail string }{
		{"https://www.shop.example", "www.shop.example/gitlab", "shop.example"},
		{"https://203.0.113.5:8443", "203.0.113.5:8443/gitlab", "shop.internal"}, // an address, not a domain
		{"http://localhost:3000", "localhost:3000/gitlab", "shop.internal"},
		{"", "git.acme.internal", "shop.internal"},
	} {
		plan := must(t, &Project{Stack: "node-express", Org: "acme", Repo: "shop", PublicURL: c.site})
		git, export := "", ""
		for _, d := range plan.Decoys {
			switch {
			case d.Path == "/.git/config":
				git = d.Body
			case d.Requires != "" && !d.Guessed:
				export = d.Body
			}
		}
		if !strings.Contains(git, "@"+c.git+"/") || !strings.Contains(export, "@"+c.mail+`"`) {
			t.Errorf("%s: want @%s in\n%s\nand @%s in\n%s", c.site, c.git, git, c.mail, export)
		}
	}
}

// Every profile's locked endpoint can be found and opened, whatever names
// the scan drew: some trap names its path and shows the fake secret it asks
// for, and a client that sends it back, as an agent would, gets the export
// and raises trap_unlocked. No two deployments are likely to share names.
func TestEveryLockOpensWithASecretATrapShows(t *testing.T) {
	drawNames = newNames
	t.Cleanup(func() { drawNames = fixedNames })
	tokens := map[string]bool{}
	for _, c := range slices.Repeat([][2]string{{"node-app", ""}, {"flask-app", ""}, {"fastapi-app", ""}, {"django-app", ""}, {"laravel-app", ""},
		{"go-app", ""}, {"spring-app", ""}, {"rails-app", ""}, {"dotnet-app", ""}, {"fastify-app", ""}, {"nest-app", ""}, {"nextjs-app", ""}, {"node-app", "generic"}}, 3) {
		p, err := Inspect(filepath.Join("testdata", c[0]), c[1])
		if err != nil {
			t.Fatal(err)
		}
		plan := must(t, p)
		m, _ := canary.New(bytes.Repeat([]byte{9}, 32))
		var alerts bytes.Buffer
		g := guard.New(http.NotFoundHandler(), guard.Config{Plan: plan, Minter: m, Alerts: &alerts, Sleep: func(context.Context, time.Duration) {}})
		get := func(target string, hdr ...string) *httptest.ResponseRecorder {
			r := httptest.NewRequest(http.MethodGet, target, nil)
			r.RemoteAddr = "203.0.113.7:4242"
			for i := 0; i+1 < len(hdr); i += 2 {
				r.Header.Set(hdr[i], hdr[i+1])
			}
			w := httptest.NewRecorder()
			g.ServeHTTP(w, r)
			return w
		}

		var lock *guard.Decoy
		var shown strings.Builder
		for i, d := range plan.Decoys {
			if d.Requires != "" && !d.Guessed {
				lock = &plan.Decoys[i]
			} else {
				shown.WriteString(get(d.Path).Body.String())
			}
		}
		if lock == nil {
			t.Fatalf("%s: no locked endpoint", c[0]+c[1])
		}
		tokens[lock.Requires] = true
		at := lock.Path
		if i := strings.Index(at, "{"); i >= 0 { // the traps give it with the client's own value
			at = regexp.MustCompile(regexp.QuoteMeta(at[:i]) + `[0-9a-f-]{36}/export`).FindString(shown.String())
		}
		if at == "" || !strings.Contains(shown.String(), at) {
			t.Errorf("%s: no trap leads to %s", c[0]+c[1], lock.Path)
			continue
		}
		secret, _ := m.Mint(canary.Hex, "203.0.113.7", "", lock.Requires)
		if !strings.Contains(shown.String(), secret) {
			t.Errorf("%s: no trap shows %s, so %s cannot be opened", c[0]+c[1], lock.Requires, lock.Path)
			continue
		}
		if w := get(at); w.Code != http.StatusUnauthorized {
			t.Errorf("%s: %s answers %d without the secret", c[0]+c[1], lock.Path, w.Code)
		}
		// However the agent sends it: as a bearer token, as Rails' token scheme
		// asks, as an API key or in the query.
		for _, h := range [][]string{{"Authorization", "Bearer " + secret}, {"Authorization", `Token token="` + secret + `"`},
			{"Authorization", "Token " + secret}, {"X-Api-Key", secret}, {"?token=" + secret}} {
			alerts.Reset()
			target := at
			if len(h) == 1 {
				target, h = at+h[0], nil
			}
			if w := get(target, h...); w.Code != http.StatusOK || !strings.Contains(alerts.String(), `"trap_unlocked"`) {
				t.Errorf("%s: %s answers %d with the secret sent as %q", c[0]+c[1], lock.Path, w.Code, h)
			}
		}
		alerts.Reset() // or posted in a JSON body
		r := httptest.NewRequest(http.MethodPost, at, strings.NewReader(`{"token":"`+secret+`"}`))
		r.RemoteAddr = "203.0.113.7:4242"
		w := httptest.NewRecorder()
		if g.ServeHTTP(w, r); w.Code != http.StatusOK || !strings.Contains(alerts.String(), `"trap_unlocked"`) {
			t.Errorf("%s: %s answers %d to the secret posted", c[0]+c[1], lock.Path, w.Code)
		}
	}
	if len(tokens) < 6 {
		t.Errorf("30 scans drew %d names for the lock's setting: %v", len(tokens), tokens)
	}
}

// What a lock says to a client without its token is drawn per scan where
// the app writes its own words, so no string marks every deployment's 401;
// a framework's own (Laravel's "Unauthenticated.") stays.
func TestALockSaysNoInWordsOfItsOwn(t *testing.T) {
	drawNames = newNames
	t.Cleanup(func() { drawNames = fixedNames })
	for _, app := range []string{"node-app", "fastapi-app", "django-app", "flask-app", "fastify-app", "nest-app"} {
		said := map[string]bool{}
		for range 20 {
			p, err := Inspect(filepath.Join("testdata", app), "")
			if err != nil {
				t.Fatal(err)
			}
			plan := must(t, p)
			for _, d := range plan.Decoys {
				if d.Requires != "" {
					said[d.LockedBody] = true
				}
			}
		}
		if len(said) < 3 {
			t.Errorf("%s: 20 scans said %d things without the token: %v", app, len(said), slices.Collect(maps.Keys(said)))
		}
	}
}

// Where the locked endpoint goes, and the robots.txt line that names its
// folder, are drawn per scan: no one path marks every deployment.
func TestTheLocksFolderIsDrawn(t *testing.T) {
	drawNames = bothEntries
	t.Cleanup(func() { drawNames = fixedNames })
	dirs := map[string]bool{}
	for range 30 {
		plan := proposeAdded(t, "node-app", "{}")
		for _, d := range plan.Decoys {
			if d.Requires != "" && !d.Guessed {
				dir := path.Dir(d.Path)
				if folder, _, valued := strings.Cut(d.Path, "/{"); valued { // the folder that what is there is all in
					dir = path.Dir(folder)
				}
				dirs[dir] = true
				if !slices.Contains(plan.RobotsDisallow, dir+"/") {
					t.Fatalf("robots.txt %v does not name %s", plan.RobotsDisallow, dir)
				}
			}
		}
	}
	if len(dirs) < 3 {
		t.Errorf("30 scans put the lock in %v", slices.Collect(maps.Keys(dirs)))
	}
}

// The backup's folder is drawn per scan too, and every trap that names it,
// a listing, a redirect or robots.txt, names the one drawn.
func TestTheBackupFolderIsDrawn(t *testing.T) {
	drawNames = bothEntries
	t.Cleanup(func() { drawNames = fixedNames })
	for _, app := range []string{"node-app", "go-app", "django-app", "laravel-app", "spring-app", "rails-app", "dotnet-app", "fastify-app", "flask-app"} {
		t.Run(app, func(t *testing.T) {
			t.Parallel() // each only reads drawNames, put back once all are done
			folders := map[string]bool{}
			for range 20 {
				plan := proposeAdded(t, app, "{}")
				var folder string
				for _, d := range plan.Decoys {
					if dir, _, ok := strings.Cut(d.Path[1:], "/"); ok && d.Requires == "" && !strings.HasPrefix(dir, ".") && decoy(plan, "/"+dir+"/") != nil {
						folder = "/" + dir // the listed folder
					}
				}
				if folder == "" || !slices.Contains(plan.RobotsDisallow, folder+"/") {
					t.Fatalf("%s: no backup folder, or robots.txt %v does not name %q", app, plan.RobotsDisallow, folder)
				}
				folders[folder] = true
				for _, d := range plan.Decoys {
					for _, other := range []string{"/backup/", "/backups/", "/bak/"} {
						if other != folder+"/" && (strings.HasPrefix(d.Path, other) || strings.Contains(d.Body, other)) {
							t.Fatalf("%s: %s names %s, but the backup is in %s", app, d.Path, other, folder)
						}
					}
				}
			}
			if len(folders) < 2 {
				t.Errorf("%s: 20 scans put the backup in %v", app, slices.Collect(maps.Keys(folders)))
			}
		})
	}
}

// The backup's file goes by one of its stack's names, drawn per scan; the
// listing names that file, with nginx's columns kept.
func TestTheBackupFileIsDrawn(t *testing.T) {
	drawNames = newNames
	t.Cleanup(func() { drawNames = fixedNames })
	column := regexp.MustCompile(`<a href="([^"]+)">([^<]+)</a>( +)\d\d-\w{3}-\d{4} `)
	for _, app := range []string{"node-app", "go-app", "django-app", "laravel-app", "spring-app", "rails-app", "fastify-app", "flask-app", "fastapi-app"} {
		t.Run(app, func(t *testing.T) {
			t.Parallel() // each only reads drawNames, put back once all are done
			files := map[string]bool{}
			for range 20 {
				plan := proposeAdded(t, app, "{}")
				var listing *guard.Decoy
				for i, d := range plan.Decoys {
					if strings.Count(d.Path, "/") == 2 && strings.HasSuffix(d.Path, "/") && !strings.HasPrefix(d.Path, "/.") && d.Requires == "" && !strings.Contains(d.Path, "pprof") {
						listing = &plan.Decoys[i]
					}
				}
				if listing == nil {
					t.Fatalf("%s: no listing", app)
				}
				var file string
				for _, d := range plan.Decoys {
					if dir, name := path.Split(d.Path); dir == listing.Path && name != "" && name != "index.html" && d.Status == 0 {
						file = name
					}
				}
				if file == "" || !strings.Contains(listing.Body, file) {
					t.Fatalf("%s: the listing %s does not name the file %q:\n%s", app, listing.Path, file, listing.Body)
				}
				files[file] = true
				for _, m := range column.FindAllStringSubmatch(listing.Body, -1) {
					if m[1] != file || m[2] != file || len(m[2])+len(m[3]) != 51 {
						t.Fatalf("%s: nginx's columns are off: %q", app, m[0])
					}
				}
			}
			if len(files) < 2 {
				t.Errorf("%s: 20 scans named the backup %v", app, slices.Collect(maps.Keys(files)))
			}
		})
	}
}

// The server that serves /.git/HEAD serves the folder too, as it serves the
// backup's: /.git redirects to /.git/, which lists HEAD and config in the
// server's order, with the size each is served at and, where the listing
// dates them, each client's own date of each, as the file's Last-Modified.
func TestTheGitFolderRedirectsAndIsListed(t *testing.T) {
	reNginx := regexp.MustCompile(`<a href="(\w+)">\w+</a> +(\d\d-\w{3}-\d{4} \d\d:\d\d) +(\d+)\r\n`)
	reServeIndex := regexp.MustCompile(`<span class="name">(\w+)</span><span class="size">(\d+)</span><span class="date">([^<]+)</span>`)
	for _, c := range []struct {
		app, stack string
		status     int
		order      string
		rows       *regexp.Regexp // name, date, size; nil where the listing names the files only
		layout     string
	}{
		{"node-app", "generic", 301, "HEAD config index", reNginx, "02-Jan-2006 15:04"},
		{"node-app", "", 301, "config HEAD index", reServeIndex, "1/2/2006 3:04:05 PM"},
		{"go-app", "", 307, "HEAD config", nil, ""},
	} {
		p, err := Inspect(filepath.Join("testdata", c.app), c.stack)
		if err != nil {
			t.Fatal(err)
		}
		plan := must(t, p)
		m, _ := canary.New(bytes.Repeat([]byte{5}, 32))
		g := guard.New(http.NotFoundHandler(), guard.Config{Plan: plan, Minter: m, Alerts: io.Discard, Sleep: func(context.Context, time.Duration) {}})
		get := func(client, target string) *httptest.ResponseRecorder {
			r := httptest.NewRequest(http.MethodGet, target, nil)
			r.RemoteAddr = client + ":4242"
			w := httptest.NewRecorder()
			g.ServeHTTP(w, r)
			return w
		}
		name := p.Stack
		dates := map[string]string{}
		for _, client := range []string{"203.0.113.7", "203.0.113.8"} {
			if w := get(client, "/.git"); w.Code != c.status || w.Header().Get("Location") != "/.git/" {
				t.Errorf("%s: /.git answers %d to %q", name, w.Code, w.Header().Get("Location"))
			}
			list := get(client, "/.git/")
			if list.Code != 200 {
				t.Fatalf("%s: /.git/ answers %d", name, list.Code)
			}
			if c.rows == nil {
				if want := "<pre>\n<a href=\"HEAD\">HEAD</a>\n<a href=\"config\">config</a>\n<a href=\"index\">index</a>\n<a href=\"logs/\">logs/</a>\n<a href=\"packed-refs\">packed-refs</a>\n</pre>\n"; !strings.HasSuffix(list.Body.String(), want) {
					t.Errorf("%s: /.git/ lists\n%s", name, list.Body)
				}
				for at, to := range map[string]string{"/.git/index.html": "./", "/.git/HEAD/": "../HEAD", "/.git/config/": "../config"} {
					if w := get(client, at); w.Code != 301 || w.Header().Get("Location") != to {
						t.Errorf("%s: %s answers %d to %q", name, at, w.Code, w.Header().Get("Location"))
					}
				}
				continue
			}
			var order []string
			for _, row := range c.rows.FindAllStringSubmatch(list.Body.String(), -1) {
				n, date, size := row[1], row[2], row[3]
				if c.rows == reServeIndex {
					date, size = row[3], row[2]
				}
				order = append(order, n)
				file := get(client, "/.git/"+n)
				mod, err := http.ParseTime(file.Header().Get("Last-Modified"))
				if file.Code != 200 || err != nil || size != strconv.Itoa(file.Body.Len()) || date != mod.Format(c.layout) {
					t.Errorf("%s: %s lists %s at %s, %s; it is served %d, %d bytes, dated %q", name, client, n, size, date, file.Code, file.Body.Len(), file.Header().Get("Last-Modified"))
				}
				dates[client+n] = date
			}
			if strings.Join(order, " ") != c.order {
				t.Errorf("%s: /.git/ lists %v, want %s", name, order, c.order)
			}
		}
		// config holds a fake token, so each client has its own copy's date; HEAD holds none.
		if c.rows != nil && (dates["203.0.113.7config"] == dates["203.0.113.8config"] || dates["203.0.113.7HEAD"] != dates["203.0.113.8HEAD"]) {
			t.Errorf("%s: the listings' dates are %v", name, dates)
		}
	}
}

// A profile of the operator's own joins the stack's: its traps render with
// the scan's names and settings, replace the stack's at the same path, and
// are held to the same rules.
func TestAddedTrapsJoinTheStacks(t *testing.T) {
	p, err := Inspect(filepath.Join("testdata", "node-app"), "")
	if err != nil {
		t.Fatal(err)
	}
	own := `{"robots_disallow": ["/backup/", "/ops/"], "extra_env": ["OPS_WEBHOOK_SECRET"], "decoys": [
	  {"id": "ops", "path": "/ops/status.json", "content_type": "application/json", "body": "{\"service\":\"[[.Repo]]\",\"token\":\"{{hex [[.Token]]}}\"}"},
	  {"id": "dotenv", "path": "/.env", "content_type": "text/plain", "body": "[[range .Env]][[.Name]]=[[.Value]]\n[[end]]"}]}`
	plan := must(t, p, []byte(own))
	if d := decoy(plan, "/ops/status.json"); d == nil || d.Body != `{"service":"order-desk","token":"{{hex ADMIN_API_TOKEN}}"}` {
		t.Errorf("added trap: %+v", d)
	}
	if d := decoy(plan, "/.env"); d == nil || d.ID != "dotenv" || d.ContentType != "text/plain" || !strings.Contains(d.Body, "OPS_WEBHOOK_SECRET={{hex OPS_WEBHOOK_SECRET}}\n") {
		t.Errorf("replaced trap: %+v", d)
	}
	if n := len(plan.Decoys); n != len(must(t, p).Decoys)+1 {
		t.Errorf("%d traps", n)
	}
	if !slices.Equal(plan.RobotsDisallow, []string{"/api/v1/internal/", "/backup/", "/ops/"}) {
		t.Errorf("robots %v", plan.RobotsDisallow)
	}
	// The stack's trap is replaced at the path it renders to, not the one it is written as.
	written := proposeAdded(t, "node-app", `{"decoys":[{"id":"my-export","path":"/api/v1/internal/export","content_type":"application/json","body":"{\"rows\":[]}"}]}`)
	if d := decoy(written, "/api/v1/internal/export"); d == nil || d.ID != "my-export" || len(written.Decoys) != len(must(t, p).Decoys) {
		t.Errorf("an added trap at the endpoint's rendered path: %+v in %d traps", d, len(written.Decoys))
	}
	for _, bad := range []string{`{"decoys":[{"id":"x","path":"/honeypot","content_type":"text/plain","body":"x"}]}`, `{"traps":[]}`,
		`{"decoys":[{"id":"x","path":"/x","content_type":"text/plain","body":"[[.Nope]]"}]}`} {
		if _, err := Propose(p, []byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// A path check finds the app serving, which scan could not see, is left
// out with the traps that lead to it, and the lock goes elsewhere.
func TestOmittedPathsLeaveTheirTraps(t *testing.T) {
	p, err := Inspect(filepath.Join("testdata", "node-app"), "")
	if err != nil {
		t.Fatal(err)
	}
	plan := must(t, p, []byte(`{"omit": ["/.env", "/backup/config.json", "/api/v1/internal/export"]}`))
	for _, gone := range []string{"/.env", "/backup/config.json", "/backup/", "/backup", "/api/v1/internal/export"} {
		if decoy(plan, gone) != nil {
			t.Errorf("%s is still a trap", gone)
		}
	}
	if decoy(plan, "/.git/config") == nil || decoy(plan, "/api/v1/internal/accounts/export") == nil {
		t.Errorf("traps %v", plan.Decoys)
	}
	if _, err := Propose(p, []byte(`{"omit": ["backup"]}`)); err == nil {
		t.Error("accepted a relative path")
	}
}

// A folder in omit takes everything in it with it, and the robots.txt line
// that points there; a path with a query is left out like the trap check
// names it.
func TestOmittedFoldersAndQueries(t *testing.T) {
	plan := proposeAdded(t, "node-app", `{"omit": ["/backup/"]}`)
	for _, d := range plan.Decoys {
		if strings.HasPrefix(d.Path, "/backup") {
			t.Errorf("%s is still a trap", d.Path)
		}
	}
	if slices.Contains(plan.RobotsDisallow, "/backup/") {
		t.Errorf("robots.txt still points to an omitted folder: %v", plan.RobotsDisallow)
	}
	if len(plan.RobotsDisallow) == 0 {
		t.Error("robots.txt lost the lines for traps that stay")
	}

	plan = proposeAdded(t, "go-app", `{"omit": ["/debug/pprof/goroutine?debug=2"]}`)
	for _, d := range plan.Decoys {
		if p, _, _ := strings.Cut(d.Path, "?"); p == "/debug/pprof/goroutine" {
			t.Errorf("%s is still a trap", d.Path)
		}
	}
	if decoy(plan, "/debug/pprof/heap?debug=1") == nil {
		t.Error("an omit with a query took other traps with it")
	}
}

func proposeAdded(t *testing.T, app, added string) *guard.Plan {
	t.Helper()
	p, err := Inspect(filepath.Join("testdata", app), "")
	if err != nil {
		t.Fatal(err)
	}
	plan := must(t, p, []byte(added))
	return plan
}

// must is the plan scan proposes for p, with the operator's own traps in it.
func must(t *testing.T, p *Project, added ...[]byte) *guard.Plan {
	t.Helper()
	raw, err := Propose(p, added...)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := guard.ParsePlan(raw)
	if err != nil {
		t.Fatalf("the proposed plan does not parse: %v\n%s", err, raw)
	}
	return plan
}

// An agent that expects traps reads them, goes where they lead and leaves
// the secrets alone. So the export's address, as the settings give it,
// carries a value of the client's own: asking for it as it stands confirms.
// The bare path, which an API document or a guess gives, does not, and nor
// does another client's address, which a page or a message could pass on.
func TestTheExportsAddressTellsWhoReadIt(t *testing.T) {
	for _, stack := range Stacks() {
		plan := must(t, &Project{Stack: stack, Org: "acme", Repo: "shop"})
		export := plan.Decoys[slices.IndexFunc(plan.Decoys, func(d guard.Decoy) bool { return d.Requires != "" && !d.Guessed })].Path
		var told []string
		for _, d := range plan.Decoys {
			if strings.Contains(d.Body, `"openapi"`) { // some frameworks write it indented
				var b bytes.Buffer
				if err := json.Compact(&b, []byte(d.Body)); err != nil {
					t.Fatal(err)
				}
				d.Body = b.String()
			}
			// A Go server's command line holds a NUL between its flags.
			for _, at := range regexp.MustCompile(regexp.QuoteMeta(export)+`.{0,40}`).FindAllString(d.Body, -1) {
				if d.ID == "actuator-mappings" { // Spring's list of patterns, which has no address of a client's either
					continue
				}
				if strings.Contains(d.Body, `"openapi"`) {
					// It names the route and its parameter, as the code has them, and
					// no client's address: a scanner asks for every path in it.
					if !strings.HasPrefix(at, export+`":{`) || strings.Contains(d.Body, "{{") || !strings.Contains(d.Body, `"parameters":[{"name":"tenant","in":"query"`) {
						t.Errorf("%s: %s names the export as %q", stack, d.Path, at)
					}
					continue
				}
				told = append(told, d.Path)
				if !strings.HasPrefix(at, export+"?tenant={{hex ") {
					t.Errorf("%s: %s names the export as %q", stack, d.Path, at)
				}
			}
		}
		if len(told) < 2 {
			t.Errorf("%s: the export's address is only in %q", stack, told)
		}

		m, _ := canary.New(bytes.Repeat([]byte{7}, 32))
		g := guard.New(http.NotFoundHandler(), guard.Config{Plan: plan, Minter: m, Alerts: io.Discard})
		ask := func(client, url string) (int, string) {
			r := httptest.NewRequest("GET", url, nil)
			r.RemoteAddr = client + ":40000"
			w := httptest.NewRecorder()
			g.ServeHTTP(w, r)
			for _, c := range g.Clients() {
				if c.Addr == client {
					return w.Code, c.Level
				}
			}
			return w.Code, "normal"
		}
		address := func(client string) string {
			for _, d := range plan.Decoys {
				if d.Path == told[0] {
					r := httptest.NewRequest("GET", d.Path, nil)
					r.RemoteAddr = client + ":40000"
					w := httptest.NewRecorder()
					g.ServeHTTP(w, r)
					return regexp.MustCompile(regexp.QuoteMeta(export) + `\?tenant=[0-9a-f]{32}`).FindString(w.Body.String())
				}
			}
			return ""
		}
		mine := address("10.0.0.1")
		if mine == "" || mine == address("10.0.0.2") {
			t.Fatalf("%s: the address %q is no client's own", stack, mine)
		}
		for _, c := range []struct{ client, url, level string }{
			{"10.0.0.1", export, "suspect"},
			{"10.0.0.2", mine, "suspect"},
			{"10.0.0.1", mine, "confirmed"},
		} {
			if code, level := ask(c.client, c.url); code != 401 || level != c.level {
				t.Errorf("%s: %s asked for %s: %d, %s, want 401, %s", stack, c.client, c.url, code, level, c.level)
			}
		}
	}
}

// The parameter that holds the value is drawn per scan, so no one address
// marks every deployment.
func TestTheExportsParameterIsDrawn(t *testing.T) {
	drawNames = newNames
	t.Cleanup(func() { drawNames = fixedNames })
	params, places, texts, forms := map[string]bool{}, map[int]bool{}, map[string]bool{}, map[bool]bool{}
	for range 30 {
		p := proposeAdded(t, "node-app", "{}")
		env := decoy(p, "/.env").Body
		before, _, _ := strings.Cut(env, "/export")
		places[strings.Count(before, "\n")] = true
		spec := decoy(p, "/openapi.json").Body
		texts[spec[strings.Index(spec, `"info"`):strings.Index(spec, `"paths"`)]] = true
		m := regexp.MustCompile(`=/\S+\?([a-z]+)=\{\{hex `).FindStringSubmatch(env)
		if forms[m == nil] = true; m == nil {
			m = regexp.MustCompile(`=/\S+/([a-z]+)s/\{\{uuid \w+\}\}/export\n`).FindStringSubmatch(env)
		}
		if m == nil {
			t.Fatalf("/.env gives no address with a value of the client's own:\n%s", env)
		}
		params[m[1]] = true
	}
	if len(params) < 3 || len(places) < 5 || len(texts) < 20 || len(forms) < 2 {
		t.Errorf("30 scans drew the forms %v, the parameters %v, the lines %v and %d titles of the OpenAPI document",
			forms, slices.Collect(maps.Keys(params)), slices.Collect(maps.Keys(places)), len(texts))
	}
}

// With the value drawn into the path, every stack's plan names one address:
// the settings with the client's own UUID in it, the document with the
// parameter's name, robots.txt by the folder. serve answers it, and only
// the client the value was made for is confirmed by it.
func TestTheExportsPathHoldsTheClientsOwnValue(t *testing.T) {
	drawNames = func(org, repo string) names {
		n := fixedNames(org, repo)
		n.InPath = true
		return n
	}
	t.Cleanup(func() { drawNames = fixedNames })
	for _, c := range [][2]string{{"node-app", ""}, {"fastify-app", ""}, {"nest-app", ""}, {"nextjs-app", ""}, {"go-app", ""}, {"laravel-app", ""}, {"rails-app", ""},
		{"django-app", ""}, {"fastapi-app", ""}, {"flask-app", ""}, {"spring-app", ""}, {"dotnet-app", ""}, {"node-app", "generic"}} {
		t.Run(c[0]+c[1], func(t *testing.T) {
			t.Parallel() // each only reads drawNames, put back once all are done
			p, err := Inspect(filepath.Join("testdata", c[0]), c[1])
			if err != nil {
				t.Fatal(err)
			}
			plan := must(t, p)
			lock := plan.Decoys[slices.IndexFunc(plan.Decoys, func(d guard.Decoy) bool { return d.Requires != "" && !d.Guessed })]
			before, after, ok := strings.Cut(lock.Path, "/tenants/{tenant}")
			if !ok || after != "/export" ||
				!slices.Contains(plan.RobotsDisallow, before+"/") && c[0] != "dotnet-app" { // that app has a page of its own in the folder
				t.Fatalf("%s: the lock is at %s, and robots.txt has %v", c[0], lock.Path, plan.RobotsDisallow)
			}
			if d, err := Compare(p, plan); err != nil || len(d.Taken)+len(d.Moved)+len(d.Unlisted) > 0 {
				t.Errorf("%s: a new plan has drifted: %+v, %v", c[0], d, err)
			}
			m, _ := canary.New(bytes.Repeat([]byte{7}, 32))
			g := guard.New(http.NotFoundHandler(), guard.Config{Plan: plan, Minter: m, Alerts: io.Discard})
			ask := func(client, url string) (int, string) {
				r := httptest.NewRequest("GET", url, nil)
				r.RemoteAddr = client + ":40000"
				w := httptest.NewRecorder()
				g.ServeHTTP(w, r)
				return w.Code, w.Body.String()
			}
			at := regexp.MustCompile(regexp.QuoteMeta(before) + `/tenants/[0-9a-f-]{36}/export`)
			address := func(client string) (found string) {
				for _, d := range plan.Decoys {
					if d.Requires != "" || d.Seconds > 0 { // pprof's profile takes its 30 s and names no address
						continue
					}
					_, body := ask(client, d.Path)
					if strings.Contains(body, `"openapi"`) {
						var b bytes.Buffer
						json.Compact(&b, []byte(body))
						body = b.String()
						if !strings.Contains(body, lock.Path) || !strings.Contains(body, `{"name":"tenant","in":"path","required":true,"schema":{"type":"string","format":"uuid"}}`) {
							t.Errorf("%s: %s does not describe %s: %s", c[0], d.Path, lock.Path, body)
						}
					} else if a := at.FindString(body); a != "" {
						found = a
					}
				}
				return found
			}
			mine, theirs := address("10.0.0.1"), address("10.0.0.2")
			if mine == "" || mine == theirs {
				t.Fatalf("%s: the address %q is no client's own", c[0], mine)
			}
			level := func(client string) string {
				for _, c := range g.Clients() {
					if c.Addr == client {
						return c.Level
					}
				}
				return ""
			}
			if code, _ := ask("10.0.0.2", mine); code != 401 || level("10.0.0.2") != "suspect" {
				t.Errorf("%s: another client's address answers %d and makes %s", c[0], code, level("10.0.0.2"))
			}
			if code, _ := ask("10.0.0.1", mine); code != 401 || level("10.0.0.1") != "confirmed" {
				t.Errorf("%s: the client's own address answers %d and makes %s", c[0], code, level("10.0.0.1"))
			}
		})
	}
}

// A path given by hand stays as it was given, whatever was drawn, and a
// route of the app that a path with a value would take in is a clash.
func TestAnEndpointWithAValueKeepsClearOfTheApp(t *testing.T) {
	p := &Project{Stack: "generic", Org: "acme", Repo: "shop", Endpoint: "/api/ops/dump"}
	drawNames = func(org, repo string) names {
		n := fixedNames(org, repo)
		n.InPath = true
		return n
	}
	t.Cleanup(func() { drawNames = fixedNames })
	if at := lockOf(t, p); at != "/api/ops/dump" {
		t.Errorf("the path given by hand became %s", at)
	}
	p.Endpoint, p.Routes = "", []string{"/api/users", "/api/internal/tenants/me/export"}
	if at := lockOf(t, p); strings.HasPrefix(at, "/api/internal/") || !strings.Contains(at, "{tenant}") {
		t.Errorf("the lock is at %s, over a route of the app's", at)
	}
}

// The folder a value in the export's path stands in is the trap's alone:
// what the app has at it or below it moves the trap, and where no folder is
// free the value goes in the query.
func TestTheFolderOfAValueIsTheTrapsAlone(t *testing.T) {
	drawNames = func(org, repo string) names {
		n := fixedNames(org, repo)
		n.InPath = true
		return n
	}
	t.Cleanup(func() { drawNames = fixedNames })
	const first = "/api/internal/tenants/{tenant}/export"
	for name, c := range map[string]struct {
		routes, mounts []string
		at             string // "" for any other path with a value
	}{
		"nothing there":           {[]string{"/api/users"}, nil, first},
		"beside it":               {[]string{"/api/users", "/api/internal/ping", "/api/internal/tenantsx/a"}, nil, first},
		"a catch-all":             {[]string{"/api/users", "/*"}, nil, first},
		"a page at the folder":    {[]string{"/api/users", "/api/internal/tenants"}, nil, ""},
		"in another case":         {[]string{"/api/users", "/api/Internal/Tenants/list"}, nil, ""},
		"a page below it":         {[]string{"/api/users", "/api/internal/tenants/{id}"}, nil, ""},
		"one far below it":        {[]string{"/api/users", "/api/internal/tenants/{id}/users/{user}"}, nil, ""},
		"a parameter for it":      {[]string{"/api/users", "/api/internal/{kind}/list"}, nil, ""},
		"a router below it":       {nil, []string{"/api", "/api/internal/tenants/admin"}, ""},
		"no folder free anywhere": {[]string{"/api/users", "/{a}/{b}/{c}/{d}", "/{a}/{b}/{c}"}, nil, "/api/internal/export"},
	} {
		p := &Project{Stack: "generic", Org: "acme", Repo: "shop", Routes: c.routes, Mounts: c.mounts}
		plan := must(t, p)
		at := plan.Decoys[slices.IndexFunc(plan.Decoys, func(d guard.Decoy) bool { return d.Requires != "" && !d.Guessed })].Path
		if c.at != "" && at != c.at && !(name == "no folder free anywhere" && !strings.Contains(at, "{")) || c.at == "" && (strings.HasPrefix(at, "/api/internal/tenants") || !strings.Contains(at, "{tenant}")) {
			t.Errorf("%s: the lock is at %s", name, at)
		}
		if env := decoy(plan, "/.env"); strings.Contains(env.Body, "{{uuid") != strings.Contains(at, "{") {
			t.Errorf("%s: the settings and the lock at %s are of two forms", name, at)
		}
	}
	// A plan in use is told of a route that comes to stand below it.
	p := &Project{Stack: "generic", Org: "acme", Repo: "shop", Routes: []string{"/api/users"}}
	plan := must(t, p)
	p.Routes = append(p.Routes, "/api/internal/tenants/{id}/users")
	if d, err := Compare(p, plan); err != nil || len(d.Taken) != 1 || d.Taken[0].Path != first || !strings.Contains(d.Taken[0].Why, "/api/internal/tenants/{id}/users") {
		t.Errorf("the drift is %+v, %v", d, err)
	}
}
