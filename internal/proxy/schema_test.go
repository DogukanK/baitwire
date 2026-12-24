package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/DogukanK/baitwire/internal/wiretest"
)

// The lines of version 1 of the access log, as they are written: each
// field's name and what it holds, with a ? after one left out when empty.
// A field that is here and gone from what is written, or that holds
// something else, was removed, renamed or changed: that is a new version. Raise AccessSchema, say in docs/reference/logs.md what
// changed, and then write the new list here. A field only added needs no
// new number: add it to the list.
func TestTheAccessLogsFieldsAreThoseOfItsVersion(t *testing.T) {
	if AccessSchema != 1 {
		t.Fatalf("AccessSchema is %d: write the fields of that version below, and this number", AccessSchema)
	}
	got := wiretest.Shape(Entry{})
	const want = "aborted bool?, blocked bool?, bytes number, client string, deferred bool?, dur_ms number, level string?, method string, path string, query string, sensor bool?, status number, tap bool?, trail bool?, ts time, ua string, v number"
	for _, f := range strings.Split(want, ", ") {
		if !strings.Contains(", "+got+", ", ", "+f+", ") {
			t.Errorf("a line lost the field %q, or it changed: that is a new version of the access log, see this test's comment", f)
		}
	}
	if got != want {
		t.Errorf("a line is written as\n  %s\nand this test lists\n  %s", got, want)
	}
}

func TestEveryAccessLineStartsWithItsVersion(t *testing.T) {
	log := &syncBuf{}
	px := httptest.NewServer(Logged(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }), log, false))
	for _, path := range []string{"/", "/a?b=c"} {
		resp, err := http.Get(px.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	px.Close() // waits for handlers, so every line is written
	lines := strings.Split(strings.TrimSpace(log.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines: %q", lines)
	}
	for _, line := range lines {
		if !strings.HasPrefix(line, `{"v":1,"ts":"`) {
			t.Errorf("a line that does not start with its version: %s", line)
		}
	}
}
