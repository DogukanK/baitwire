package guard

import (
	"bytes"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/DogukanK/baitwire/internal/canary"
)

// Where a plan's lines stand in the app's robots.txt is drawn from the
// deployment's secret: the same at each read, and not last everywhere. The
// app's own lines all stay, in their order, and the new ones are written as
// they are.
func TestRobotsEntriesStandAmongTheApps(t *testing.T) {
	file := "# rules\r\nUser-agent: BadBot\r\nDisallow:/\r\n\r\nUser-agent: *\r\nDisallow:/cart\r\nDisallow:/checkout\r\nDisallow:/search\r\n\r\nSitemap: https://shop.example/sitemap.xml\r\n"
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, file)
	})
	places := map[int]bool{}
	for secret := range 40 {
		p, err := ParsePlan([]byte(testPlan))
		if err != nil {
			t.Fatal(err)
		}
		m, _ := canary.New(bytes.Repeat([]byte{byte(secret)}, 32))
		g := New(app, Config{Plan: p, Minter: m, Alerts: io.Discard})
		got := do(g, "10.0.0.1", "GET", "/robots.txt", "").Body.String()
		if again := do(g, "10.0.0.2", "GET", "/robots.txt", "").Body.String(); again != got {
			t.Fatalf("two reads differ: %q, %q", got, again)
		}
		lines := strings.SplitAfter(got, "\n")
		at := slices.Index(lines, "Disallow:/backup/\r\n")
		if at < 5 || at > 8 {
			t.Fatalf("the entry is at line %d of %q", at, got)
		}
		places[at] = true
		if rest := strings.Join(slices.Delete(lines, at, at+1), ""); rest != file {
			t.Fatalf("the app's own lines became %q", rest)
		}
	}
	if len(places) < 3 {
		t.Errorf("40 deployments put it at %v", places)
	}
}

// Guessed and base64 are refused where they mean nothing.
func TestAPlanSaysWhatIsGuessedAndWhatIsBase64(t *testing.T) {
	for trap, ok := range map[string]bool{
		`{"id":"a","path":"/api/admin","content_type":"text/plain","body":"{{hex A}}","requires":"A","guessed":true,"locked_body":"no"}`: true,
		`{"id":"a","path":"/api/admin","content_type":"text/plain","body":"x","guessed":true}`:                                           false,
		`{"id":"a","path":"/.git/index","content_type":"text/plain","body":"RElSQw==","base64":true}`:                                    true,
		`{"id":"a","path":"/.git/index","content_type":"text/plain","body":"DIRC!","base64":true}`:                                       false,
		`{"id":"a","path":"/.git/index","content_type":"text/plain","body":"RElSQw==","base64":true,"gzip":true}`:                        false,
	} {
		if _, err := ParsePlan([]byte(`{"decoys":[` + trap + `,{"id":"b","path":"/.env","content_type":"text/plain","body":"{{hex A}}"}]}`)); (err == nil) != ok {
			t.Errorf("%s: %v", trap, err)
		}
	}
}
