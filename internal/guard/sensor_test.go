package guard

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
)

// A sensor's alerts say that a sensor wrote them, and none of its requests
// counts as one that blocking would have refused: it sees the trap paths
// alone, and can refuse nothing.
func TestASensorSaysSoOnEachAlertAndCountsNoDryRun(t *testing.T) {
	for _, sensor := range []bool{false, true} {
		p, err := ParsePlan([]byte(`{"decoys":[{"id":"env","path":"/.env","content_type":"text/plain","body":"KEY={{hex KEY}}\n"}]}`))
		if err != nil {
			t.Fatal(err)
		}
		m, _ := canary.New(bytes.Repeat([]byte{7}, 32))
		var alerts bytes.Buffer
		g := New(http.NotFoundHandler(), Config{Plan: p, Minter: m, Alerts: &alerts, Sensor: sensor})
		for _, path := range []string{"/.env", "/cart", "/cart"} {
			r := httptest.NewRequest(http.MethodGet, path, nil)
			r.RemoteAddr = "203.0.113.5:4000"
			g.ServeHTTP(httptest.NewRecorder(), r)
		}
		var e Event
		if err := json.Unmarshal(bytes.TrimSpace(alerts.Bytes()), &e); err != nil {
			t.Fatalf("%v: %s", err, alerts.String())
		}
		if e.Sensor != sensor || strings.Contains(alerts.String(), `"sensor"`) != sensor {
			t.Errorf("sensor %v: the alert says %s", sensor, alerts.String())
		}
		list := g.Clients()
		if len(list) != 1 {
			t.Fatalf("sensor %v: %d clients", sensor, len(list))
		}
		if want := map[bool]int{false: 2, true: 0}[sensor]; list[0].PassedAsSuspect != want {
			t.Errorf("sensor %v: %d requests counted as passed on while suspect, want %d", sensor, list[0].PassedAsSuspect, want)
		}
	}
}

// What a message says of a client a sensor confirmed: not how many of its
// requests the app answered, which a sensor does not see, and not to turn
// on a policy that a sensor refuses.
func TestAMessageFromASensorDoesNotSpeakForTheApp(t *testing.T) {
	at := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	e := Event{V: AlertSchema, ID: "a1", TS: at, Client: "203.0.113.5", ClientKeyType: "ip", Signal: "secret_reuse", From: "suspect", Level: "confirmed",
		Method: "GET", Path: "/api/internal/export", IDs: []string{"KEY"}, Since: at.Add(-2 * time.Minute), Served: 1}
	plain := e.Reach()
	if !strings.Contains(plain, "the app answered 1 of its requests") {
		t.Fatalf("in front of the app: %q", plain)
	}
	e.Sensor = true
	if got := e.Reach(); strings.Contains(got, "the app answered") || !strings.Contains(got, "as a sensor does") || !strings.Contains(got, "the log of the edge in front") {
		t.Errorf("a sensor: %q", got)
	}
	line, _ := json.Marshal(e)
	text := string(chat("slack", line))
	if strings.Contains(text, "--policy block.") && !strings.Contains(text, "a sensor cannot block") || strings.Contains(text, "only alerts until serve runs with") {
		t.Errorf("the message sends a sensor's operator to --policy block:\n%s", text)
	}
	if !strings.Contains(text, "It is still served: a sensor cannot block.") {
		t.Errorf("the message does not say what a sensor cannot do:\n%s", text)
	}
	e.Sensor = false
	line, _ = json.Marshal(e)
	if text := string(chat("slack", line)); !strings.Contains(text, "baitwire only alerts until serve runs with --policy block.") {
		t.Errorf("in front of the app:\n%s", text)
	}
}
