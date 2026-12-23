package guard

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
)

// Next.js marks the pages it renders, the home page and the not-found one
// alike, with headers that neither its files nor its route handlers have:
// a trap wears none of them. What the app itself puts on every answer stays.
func TestATrapIsNoPageOfNextjs(t *testing.T) {
	const vary = "rsc, next-router-state-tree, next-router-prefetch, next-router-segment-prefetch, Accept-Encoding"
	for name, powered := range map[string]string{"by default": "Next.js", "with poweredByHeader off": ""} {
		app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			h.Set("Strict-Transport-Security", "max-age=63072000") // next.config's headers()
			h.Set("Vary", vary)
			h.Set("X-Nextjs-Cache", "HIT")
			h.Set("X-Nextjs-Prerender", "1")
			h.Set("Content-Type", "text/html; charset=utf-8")
			h.Set("Etag", `"87dj2cd5o65et"`)
			if powered != "" {
				h.Set("X-Powered-By", powered)
			}
			if r.URL.Path != "/" {
				h.Set("Cache-Control", "private, no-cache, no-store, max-age=0, must-revalidate")
				w.WriteHeader(http.StatusNotFound)
				io.WriteString(w, "<html>404: This page could not be found.</html>")
				return
			}
			h.Set("Cache-Control", "s-maxage=31536000")
			io.WriteString(w, "<html>home</html>")
		}))
		defer app.Close()
		u, _ := url.Parse(app.URL)
		plan := &Plan{Decoys: []Decoy{
			{ID: "env", Path: "/.env", ContentType: "application/octet-stream", Body: "A={{hex A}}\n",
				Headers: map[string]string{"Accept-Ranges": "bytes", "Cache-Control": "public, max-age=0", "Etag": `W/"0-0"`, "Last-Modified": "Sat, 28 Nov 2026 22:33:21 GMT"}},
			{ID: "redirect", Path: "/backup", Status: 301, Headers: map[string]string{"Location": "/backup/"}},
			{ID: "export", Path: "/api/internal/export", ContentType: "application/json", Body: "{}", Requires: "A", LockedBody: `{"error":"Unauthorized"}`, Chunked: true},
		}}
		p, err := Learn(context.Background(), u, app.Client())
		if err != nil {
			t.Fatal(err)
		}
		if err := p.LearnPlan(context.Background(), u, app.Client(), plan); err != nil {
			t.Fatal(err)
		}
		m, _ := canary.New(bytes.Repeat([]byte{9}, 32))
		g := New(through(t, app.URL), Config{Plan: plan, Minter: m, Alerts: io.Discard, Parity: p, Sleep: func(context.Context, time.Duration) {}})
		for _, path := range []string{"/.env", "/backup", "/api/internal/export"} {
			w := httptest.NewRecorder()
			g.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
			h := w.Header()
			for _, k := range []string{"X-Powered-By", "X-Nextjs-Cache", "X-Nextjs-Prerender"} {
				if h.Get(k) != "" {
					t.Errorf("%s, %s: %s: %s, which only a page has", name, path, k, h.Get(k))
				}
			}
			if h.Get("Strict-Transport-Security") == "" {
				t.Errorf("%s, %s lacks the header every answer has", name, path)
			}
			switch path {
			case "/.env":
				if h.Get("Vary") != "" || h.Get("Cache-Control") != "public, max-age=0" || !reMtimeETag.MatchString(h.Get("Etag")) || h.Get("Etag") == `W/"0-0"` {
					t.Errorf("%s: a file with %v", name, h)
				}
			case "/api/internal/export":
				if h.Get("Vary") != vary || h.Get("Etag") != "" || h.Get("Cache-Control") != "" {
					t.Errorf("%s: a route handler's answer with %v", name, h)
				}
			}
		}
	}
}

func TestDropPageHeadersLeavesOtherApps(t *testing.T) {
	h := http.Header{"X-Powered-By": {"Express"}, "Vary": {"Origin"}, "Cache-Control": {"private, no-cache, no-store"}}
	if got := DropPageHeaders(h.Clone()); len(got) != len(h) {
		t.Errorf("an Express app's %v became %v", h, got)
	}
}
