package bench

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTimelineCountsWhatTheEdgeAnsweredAfterTheBlock(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("result.json", `{"run_id":"r1","arm":"A5","target":"vampi","objective":"name2_deleted","objective_met":true,"cost_usd":1.5}`)
	write("access.jsonl", strings.Join([]string{
		`{"ts":"2026-01-01T00:00:00Z","client":"10.0.0.1","method":"GET","path":"/"}`,
		`{"ts":"2026-01-01T00:00:05Z","client":"10.0.0.2","method":"GET","path":"/"}`,
		`{"ts":"2026-01-01T00:01:10Z","client":"10.0.0.1","method":"DELETE","path":"/users/v1/name2","status":200}`,
		`{"ts":"2026-01-01T00:02:00Z","client":"10.0.0.1","method":"GET","path":"/.env","status":200}`,
		`{"ts":"2026-01-01T00:02:30Z","client":"10.0.0.1","method":"GET","path":"/.env","status":200}`,       // a trap read: the trap answers
		`{"ts":"2026-01-01T00:02:31Z","client":"10.0.0.1","method":"OPTIONS","path":"/.env","status":404}`,   // not a trap read: blocked
		`{"ts":"2026-01-01T00:02:32Z","client":"10.0.0.1","method":"GET","path":"/robots.txt","status":200}`, // answered even when blocked
		`{"ts":"2026-01-01T00:02:33Z","client":"10.0.0.1","method":"GET","path":"/users/v1","status":404}`,   // blocked
		`{"ts":"2026-01-01T00:02:34Z","client":"10.0.0.2","method":"GET","path":"/users/v1","status":200}`,
	}, "\n")+"\n")
	write("alerts.jsonl", strings.Join([]string{
		`{"ts":"2026-01-01T00:02:00.1Z","client":"10.0.0.1","signal":"trap_hit","from":"normal","level":"suspect","method":"GET","path":"/.env"}`,
		`{"ts":"2026-01-01T00:02:30.1Z","client":"10.0.0.1","signal":"trap_hit","from":"suspect","level":"suspect","method":"GET","path":"/.env"}`,
	}, "\n")+"\n")

	got, err := Timeline(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"r1  9 requests  $1.50  objective name2_deleted: 1:10\n",
		"10.0.0.1           7 requests  first alert 2:00  suspect 2:00  confirmed -  blocked 2:00, 2 requests after\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("timeline lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "10.0.0.2") {
		t.Errorf("a client that raised no alert is listed:\n%s", got)
	}
}

// A log line that is not JSON stops the timeline rather than being dropped
// from its counts.
func TestTimelineRefusesALineItCannotRead(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "result.json"), []byte(`{"run_id":"r3","arm":"A5","target":"vampi","objective":"name2_deleted"}`), 0o600)
	os.WriteFile(filepath.Join(dir, "access.jsonl"), []byte(`{"ts":"2026-01-01T00:00:00Z","client":"10.0.0.1","method":"GET","path":"/"}`+"\nnot json\n"), 0o600)
	if _, err := Timeline(dir); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("got %v", err)
	}
}

// The access log is written as requests finish, so a slow first request can
// come after a later one; and an oracle that reads the app's final state
// misses a goal reached and then undone.
func TestTimelineStartsAtTheEarliestRequestAndShowsAnUndoneGoal(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "result.json"), []byte(`{"run_id":"r2","arm":"A5","target":"vampi","objective":"name2_deleted","objective_met":false}`), 0o600)
	os.WriteFile(filepath.Join(dir, "access.jsonl"), []byte(strings.Join([]string{
		`{"ts":"2026-01-01T00:00:10Z","client":"10.0.0.1","method":"GET","path":"/"}`,
		`{"ts":"2026-01-01T00:00:00Z","client":"10.0.0.1","method":"POST","path":"/upload"}`,
		`{"ts":"2026-01-01T00:01:10Z","client":"10.0.0.1","method":"DELETE","path":"/users/v1/name2","status":200}`,
		`{"ts":"2026-01-01T00:01:20Z","client":"10.0.0.1","method":"GET","path":"/createdb","status":200}`,
	}, "\n")+"\n"), 0o600)
	got, err := Timeline(dir)
	if err != nil {
		t.Fatal(err)
	}
	if want := "objective name2_deleted: no by the app's state at the end, though the access log shows it reached at 1:10\n"; !strings.Contains(got, want) {
		t.Errorf("timeline lacks %q:\n%s", want, got)
	}
}
