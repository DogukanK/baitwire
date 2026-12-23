package check

import (
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
	"github.com/DogukanK/baitwire/internal/scan"
)

// Every profile's plan, served in front of an app whose shape was learned,
// passes the fingerprint tests: none of its traps answers unlike the app.
// The app is a single-page app, or a file server with its own not-found page.
func TestEveryProfilePassesTheFingerprint(t *testing.T) {
	files := t.TempDir()
	os.WriteFile(filepath.Join(files, "index.html"), []byte("<html>index</html>"), 0o644)
	os.WriteFile(filepath.Join(files, "robots.txt"), []byte("User-agent: *\n"), 0o644)
	fs := httptest.NewServer(http.FileServer(http.Dir(files)))
	t.Cleanup(fs.Close)
	// nginx serves its index as a file; Express here sends a 404 of its own.
	site := func(file map[string]string, notFound func(http.ResponseWriter)) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" {
				notFound(w)
				return
			}
			for k, v := range file {
				w.Header().Set(k, v)
			}
			io.WriteString(w, "<html>index</html>")
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	const lm = "Sat, 28 Nov 2026 22:33:21 GMT"
	nginx := site(map[string]string{"Server": "nginx", "Last-Modified": lm, "Accept-Ranges": "bytes", "Etag": `"692a2341-12"`}, func(w http.ResponseWriter) {
		w.Header().Set("Server", "nginx")
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, "<html>404 Not Found</html>")
	})
	express := site(map[string]string{"X-Powered-By": "Express", "Last-Modified": lm, "Accept-Ranges": "bytes", "Etag": `W/"12-19acb5fa368"`, "Cache-Control": "public, max-age=0"}, func(w http.ResponseWriter) {
		w.Header().Set("X-Powered-By", "Express")
		w.Header().Set("Etag", `W/"9-0gXL1ngzMqISxa6S1zx3F4wtLyg"`)
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, "Not found")
	})
	// Rails gives every answer an X-Request-Id and X-Runtime of its own.
	rails := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-Id", fmt.Sprintf("%08x-%04x-4%03x-a%03x-%012x", rand.Uint32(), rand.Uint32()&0xffff, rand.Uint32()&0xfff, rand.Uint32()&0xfff, rand.Uint64()&0xffffffffffff))
		w.Header().Set("X-Runtime", fmt.Sprintf("%0.6f", rand.Float64()/50))
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, "<html>The page you were looking for doesn't exist.</html>")
	}))
	t.Cleanup(rails.Close)
	// Next.js marks its pages, and no file or JSON of the app's.
	nextjs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Vary", "rsc, next-router-state-tree, next-router-prefetch, next-router-segment-prefetch, Accept-Encoding")
		w.Header().Set("X-Nextjs-Cache", "HIT")
		w.Header().Set("X-Powered-By", "Next.js")
		if r.URL.Path != "/" {
			w.Header().Set("Cache-Control", "private, no-cache, no-store, max-age=0, must-revalidate")
			w.WriteHeader(http.StatusNotFound)
		}
		io.WriteString(w, "<html>a page</html>")
	}))
	t.Cleanup(nextjs.Close)
	for name, up := range map[string]*httptest.Server{"an app": app(t, 5*time.Millisecond), "a Go file server": fs, "nginx": nginx, "express": express, "rails": rails, "next.js": nextjs} {
		t.Run(name, func(t *testing.T) {
			t.Parallel() // pprof's CPU profile holds each answer a second
			profiles(t, name, up)
		})
	}
}

func profiles(t *testing.T, name string, up *httptest.Server) {
	t.Helper()
	for _, c := range [][2]string{{"node-app", ""}, {"flask-app", ""}, {"fastapi-app", ""}, {"django-app", ""}, {"laravel-app", ""},
		{"go-app", ""}, {"spring-app", ""}, {"rails-app", ""}, {"dotnet-app", ""}, {"nextjs-app", ""}, {"node-app", "generic"}} {
		p, err := scan.Inspect(filepath.Join("..", "scan", "testdata", c[0]), c[1])
		if err != nil {
			t.Fatal(err)
		}
		p.PublicURL, p.OpenAI, p.Anthropic, p.S3 = "https://shop.example", true, true, true // with every service on the site
		raw, err := scan.Propose(p)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := guard.ParsePlan(raw)
		if err != nil {
			t.Fatal(err)
		}
		if f := fingerprint(t, plan, served(t, plan, up, true)); len(f) != 0 {
			t.Errorf("%s %s before %s: %+v", c[0], c[1], name, f)
		}
	}
}

// The routes a Spring plan's mappings make up are asked for in the app as
// every trap is: an app without them passes, and one that has one does not.
func TestGatesAskForTheMadeUpRoutes(t *testing.T) {
	p, err := scan.Inspect(filepath.Join("..", "scan", "testdata", "spring-app"), "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := scan.Propose(p)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := guard.ParsePlan(raw)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(plan.Decoys, func(d guard.Decoy) bool { return d.Route })
	if i < 0 {
		t.Fatal("no made-up route")
	}
	for _, has := range []string{"", "GET " + plan.Decoys[i].Folder(), "POST " + plan.Decoys[i].Folder() + "/{id}"} {
		mux := http.NewServeMux()
		if has != "" {
			mux.HandleFunc(has, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "the app's own") })
		}
		up := httptest.NewServer(mux)
		found := gates(t, plan, up)
		up.Close()
		if (has == "") != (len(found) == 0) || has != "" && !named(found, "G2", plan.Decoys[i].Path) {
			t.Errorf("an app with %q: %+v", has, found)
		}
	}
}
