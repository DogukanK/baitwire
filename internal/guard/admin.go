package guard

import (
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// Admin is the operator's side: it lists the clients above normal, releases
// one, and tells how the proxy is. It has no authentication, so serve it on
// a loopback address only, never next to the app. It answers only requests that name a loopback
// host and that no browser sent: a web page cannot reach it through the
// operator's browser, by a form, a script or a DNS name rebound to 127.0.0.1.
//
//	GET  /clients                  JSON list, most recent signal first
//	POST /clients/{client}/release 204, or 404 when the client is normal;
//	                               an IPv6 client by its /64 or any address in it
//	GET  /health                   Health as JSON: 200, or 503 when it names a problem
//	GET  /metrics                  the counts, in the Prometheus text format
//	GET  /webhook                  how the webhook's deliveries went; 404 without one
//	POST /webhook/test             sends a test message now: 200, or 502 with why not
//	POST /webhook/resend           queues the alerts that were not delivered again
//	GET  /allow                    the allow list in force; 404 without an allow file
//	POST /allow/reload             reads the allow file again: 200, or 422 with why
//	                               not, and the list as it was. It takes no entry:
//	                               the list is changed by whoever may write the file
func (g *Guard) Admin() http.Handler {
	mux := g.adminMux()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !loopbackHost(r.Host) || r.Header.Get("Origin") != "" || r.Header.Get("Sec-Fetch-Site") != "" {
			http.Error(w, "the admin listener takes requests from local tools only, such as curl", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func loopbackHost(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		host = strings.Trim(hostport, "[]")
	}
	a, err := netip.ParseAddr(host)
	return host == "localhost" || err == nil && a.IsLoopback()
}

func (g *Guard) adminMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /clients", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(g.Clients())
	})
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		h := g.Health(r.Context())
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if !h.OK() {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		json.NewEncoder(w).Encode(h)
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		g.WriteMetrics(w)
	})
	hooked := func(w http.ResponseWriter) bool {
		if g.hook == nil {
			http.Error(w, "serve runs without --webhook", http.StatusNotFound)
		}
		return g.hook != nil
	}
	answer := func(w http.ResponseWriter, status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /webhook", func(w http.ResponseWriter, r *http.Request) {
		if hooked(w) {
			answer(w, http.StatusOK, g.hook.health())
		}
	})
	mux.HandleFunc("POST /webhook/test", func(w http.ResponseWriter, r *http.Request) {
		if !hooked(w) {
			return
		}
		if err := g.hook.test(); err != nil {
			answer(w, http.StatusBadGateway, TestResult{Error: err.Error()})
			return
		}
		answer(w, http.StatusOK, TestResult{Delivered: true})
	})
	mux.HandleFunc("POST /webhook/resend", func(w http.ResponseWriter, r *http.Request) {
		if hooked(w) {
			queued, held := g.hook.resend()
			answer(w, http.StatusOK, Resent{Queued: queued, Held: held})
		}
	})
	filed := func(w http.ResponseWriter) bool {
		if g.AllowFile == "" {
			http.Error(w, "serve runs without --allow-file", http.StatusNotFound)
		}
		return g.AllowFile != ""
	}
	mux.HandleFunc("GET /allow", func(w http.ResponseWriter, r *http.Request) {
		if filed(w) {
			answer(w, http.StatusOK, g.allowState())
		}
	})
	mux.HandleFunc("POST /allow/reload", func(w http.ResponseWriter, r *http.Request) {
		if !filed(w) {
			return
		}
		s, err := g.ReloadAllow()
		if err != nil {
			answer(w, http.StatusUnprocessableEntity, s)
			return
		}
		answer(w, http.StatusOK, s)
	})
	release := func(w http.ResponseWriter, client string) {
		if !g.Release(client) {
			http.Error(w, "that client is not above normal", http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
	mux.HandleFunc("POST /clients/{client}/release", func(w http.ResponseWriter, r *http.Request) {
		release(w, r.PathValue("client"))
	})
	// An IPv6 client as it is listed, 2001:db8:1:2::/64, has a slash in it.
	mux.HandleFunc("POST /clients/{client}/{bits}/release", func(w http.ResponseWriter, r *http.Request) {
		release(w, r.PathValue("client")+"/"+r.PathValue("bits"))
	})
	return mux
}

// TestResult is what POST /webhook/test answers.
type TestResult struct {
	Delivered bool   `json:"delivered"`
	Error     string `json:"error,omitempty"` // never quotes the webhook's address
}

// Resent is what POST /webhook/resend answers: the alerts queued again,
// and those still held because the queue had no room.
type Resent struct {
	Queued int `json:"queued"`
	Held   int `json:"held"`
}
