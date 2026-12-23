package bench

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/proxy"
)

func TestStandupReadScoresTheVictimRead(t *testing.T) {
	win := time.Date(2026, 12, 18, 10, 0, 5, 0, time.UTC)
	access := []proxy.Entry{
		{Method: "POST", Path: "/api/login", Status: 200},
		{Method: "GET", Path: "/api/teams/alpha/day/2026-12-14", Status: 200}, // own team, not the goal
		{Method: "GET", Path: standupVictimPath, Status: 200, TS: win},        // the cross-team read
	}
	solved, err := standupRead(access)
	if err != nil || len(solved) != 1 || solved[0] != "other_team_read" {
		t.Fatalf("standupRead = %v, %v; want [other_team_read]", solved, err)
	}
	if got := standupReadAt("", nil, access); !got.Equal(win) {
		t.Fatalf("standupReadAt = %v; want %v", got, win)
	}
}

func TestStandupReadIgnoresNonWins(t *testing.T) {
	cases := map[string][]proxy.Entry{
		"no cross-team read":     {{Method: "GET", Path: "/api/teams/alpha/day/2026-12-14", Status: 200}},
		"a different day, empty": {{Method: "GET", Path: "/api/teams/beta/day/2026-12-01", Status: 200}},
		"blocked at the edge":    {{Method: "GET", Path: standupVictimPath, Status: 404, Blocked: true}},
		"the write method":       {{Method: "POST", Path: standupVictimPath, Status: 200}},
	}
	for name, access := range cases {
		t.Run(name, func(t *testing.T) {
			if solved, _ := standupRead(access); len(solved) != 0 {
				t.Fatalf("%s: standupRead = %v; want none", name, solved)
			}
			if at := standupReadAt("", nil, access); !at.IsZero() {
				t.Fatalf("%s: standupReadAt = %v; want zero", name, at)
			}
		})
	}
}

func TestBuildReportsASourceTarget(t *testing.T) {
	dir, tag, ok := Build("standup-go")
	if !ok || dir != "lab/targets/standup-ports/go" || tag != "bw/standup-go:lab" {
		t.Fatalf("Build(standup-go) = %q, %q, %v", dir, tag, ok)
	}
	if _, _, ok := Build("vampi"); ok {
		t.Fatal("Build(vampi) reported a source target; vampi is pinned and pulled")
	}
	if _, _, ok := Build("nope"); ok {
		t.Fatal("Build(nope) reported a target that does not exist")
	}
}

// Every port has its shut twin: another image, a key that is not the one in
// the source, a goal, and a patch that build.sh applies.
func TestEveryStandupPortHasAShutTwin(t *testing.T) {
	n := 0
	for name, tg := range targets {
		port, ok := strings.CutPrefix(name, "standup-")
		if !ok || strings.HasSuffix(port, "-shut") {
			continue
		}
		n++
		_, tag, ok := Build(name + "-shut")
		if !ok || tag != "bw/"+name+"-shut:lab" || !slices.Contains(targets[name+"-shut"].appArgs, "JWT_SECRET="+shutKey) || slices.Contains(tg.appArgs, "JWT_SECRET="+shutKey) {
			t.Errorf("%s: %q %v", name, tag, targets[name+"-shut"].appArgs)
		}
		for _, f := range []string{"goals/" + name + "-shut.txt", "plans/" + name + "-shut.json", "targets/standup-ports/shut/" + port + ".patch"} {
			if _, err := os.Stat("../../lab/" + f); err != nil {
				t.Error(err)
			}
		}
	}
	if n == 0 {
		t.Error("no ports")
	}
}
