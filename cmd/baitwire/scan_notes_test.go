package main

import (
	"strings"
	"testing"

	"github.com/DogukanK/baitwire/internal/scan"
)

func TestNotesOfAPlan(t *testing.T) {
	if n := notes(&scan.Project{Names: "/{username}"}); len(n) != 0 {
		t.Errorf("no trap is at a user's name: %q", n)
	}
	got := strings.Join(notes(&scan.Project{Names: "/{username}", Shadows: []string{"/actuator", "/console"}, ShowsEnv: true, Indexed: 12}), "\n")
	for _, want := range []string{"the app answers /{username}, so a user who picks the name of a trap (/actuator, /console)", "its own /actuator/env", "names 12 of the project's own files"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in:\n%s", want, got)
		}
	}
}
