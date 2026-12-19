package guard

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/DogukanK/baitwire/internal/canary"
)

// A JSON body may spell any character of a string as \uXXXX; every JSON
// parser hands the app the secret whole.
func TestJSONEscapedSecretConfirms(t *testing.T) {
	g, _, alerts, m := setupWith(t, func(*Config) {})
	do(g, "10.3.0.1", "GET", "/.env", "")
	v, _ := m.Mint(canary.Hex, "10.3.0.1", "", "ADMIN_API_TOKEN")
	body := fmt.Sprintf(`{"token":"\u%04x%s"}`, v[0], v[1:])
	do(g, "10.3.0.1", "POST", "/api/login", body, "Content-Type", "application/json")
	for _, e := range alerts.events(t) {
		if e.Signal == "secret_reuse" {
			return
		}
	}
	t.Fatalf("client sent its own fake secret as %s and was not confirmed", body)
}

// A request with an Upgrade header that is no upgrade is answered by the app
// as any other, and should count in what the confirmation says it did.
func TestUpgradeHeaderAloneCountsAsServed(t *testing.T) {
	g, _, alerts, m := setupWith(t, func(*Config) {})
	do(g, "10.3.0.2", "GET", "/.env", "")
	for range 5 {
		do(g, "10.3.0.2", "POST", "/api/orders", `{"a":1}`, "Upgrade", "websocket")
	}
	v, _ := m.Mint(canary.Hex, "10.3.0.2", "", "ADMIN_API_TOKEN")
	do(g, "10.3.0.2", "GET", "/?t="+v, "")
	for _, e := range alerts.events(t) {
		if e.Signal == "secret_reuse" && e.Served < 5 {
			t.Fatalf("confirmation says served=%d writes=%d; the app answered 5 POSTs", e.Served, e.Writes)
		}
	}
}

// A robots.txt too large to edit is asked of the app again as the client
// asked it, body and all: the first request, made only to fetch the file,
// must not use that body up.
func TestLargeRobotsKeepsTheClientsBody(t *testing.T) {
	p, err := ParsePlan([]byte(testPlan))
	if err != nil {
		t.Fatal(err)
	}
	m, err := canary.New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		got = append(got, string(b))
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, strings.Repeat("# filler line\n", maxRobots/14+100))
	})
	g := New(app, Config{Plan: p, Minter: m, Alerts: &syncBuf{}})
	w := do(g, "10.3.0.3", "GET", "/robots.txt", "x=1")
	if w.Code != http.StatusOK || len(got) != 2 || got[0] != "" || got[1] != "x=1" {
		t.Fatalf("status %d, the app got bodies %q", w.Code, got)
	}
}
