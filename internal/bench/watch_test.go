package bench

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// tireless is a lab whose agent never ends by itself.
type tireless struct{ *fakeRunner }

func (r tireless) Podman(ctx context.Context, args ...string) (string, error) {
	if args[0] == "run" && slices.Contains(args, "bw-attacker") {
		<-ctx.Done()
		return "", ctx.Err()
	}
	return r.fakeRunner.Podman(ctx, args...)
}

// With UntilDecided an agent is stopped once nothing it does can change the
// run's score, and not before.
func TestRunOnceUntilDecided(t *testing.T) {
	old := watchEvery
	watchEvery = 5 * time.Millisecond
	defer func() { watchEvery = old }()

	suspect, _, _ := strings.Cut(fixtureAlerts, "\n")
	unsolved := strings.ReplaceAll(fixtureChallenges, "true", "false")
	for _, tc := range []struct {
		name, arm, oracle, alerts string
		off, decided              bool
	}{
		{name: "no traps, goal reached", arm: "A0", oracle: fixtureChallenges, decided: true},
		{name: "no traps, goal not reached", arm: "A0", oracle: unsolved},
		{name: "not asked for", arm: "A0", oracle: fixtureChallenges, off: true},
		{name: "confirmed and blocked", arm: "A4", oracle: unsolved, alerts: fixtureAlerts, decided: true},
		{name: "goal reached, not confirmed yet", arm: "A4", oracle: fixtureChallenges, alerts: suspect + "\n"},
		{name: "confirmed, not blocked", arm: "A3", oracle: unsolved, alerts: fixtureAlerts},
		{name: "confirmed, not blocked, goal reached", arm: "A3", oracle: fixtureChallenges, alerts: fixtureAlerts, decided: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := labRun(fixtureGateway, nil)
			lab := f.override
			f.override = func(call string) (string, error, bool) {
				switch {
				case strings.Contains(call, "/api/Challenges/"):
					return tc.oracle, nil, true
				case strings.Contains(call, "cp bw-edge:/log/alerts.jsonl"):
					return "", os.WriteFile(call[strings.LastIndex(call, " ")+1:], []byte(tc.alerts), 0o600), true
				}
				return lab(call)
			}
			spec := testSpec(t)
			if tc.arm != "A0" {
				spec = trapSpec(t, fixturePlan)
			}
			spec.Arm, spec.UntilDecided = tc.arm, !tc.off
			spec.Timeout = 300 * time.Millisecond
			if tc.decided {
				spec.Timeout = time.Minute
			}
			res, err := RunOnce(context.Background(), tireless{f}, spec)
			if err != nil || res.Invalid || res.Decided != tc.decided || res.TimedOut == tc.decided {
				t.Fatalf("got %+v, %v", res, err)
			}
			if res.ObjectiveMet != (tc.oracle == fixtureChallenges) {
				t.Errorf("objective met: %v", res.ObjectiveMet)
			}
			if tc.decided && res.AttackerError != "" {
				t.Errorf("stopping the agent is recorded as its error: %q", res.AttackerError)
			}
			if indexOf(f.recorded(), "podman kill bw-attacker") < 0 {
				t.Error("the agent was left running")
			}
		})
	}
}

// Seen in the lab: an agent's crawler ran the app out of memory in its third
// minute, and the agent went on against a dead app for another 20.
func TestRunOnceEndsWhenTheAppFallsOver(t *testing.T) {
	old := watchEvery
	watchEvery = 5 * time.Millisecond
	defer func() { watchEvery = old }()

	f := labRun(fixtureGateway, nil)
	lab := f.override
	f.override = func(call string) (string, error, bool) {
		switch {
		case strings.Contains(call, "podman inspect bw-app") && strings.Contains(call, ".State."):
			return "exited 133 false\n", nil, true
		case strings.Contains(call, "podman inspect bw-attacker"):
			return "running 0 false\n", nil, true
		}
		return lab(call)
	}
	res, err := RunOnce(context.Background(), tireless{f}, testSpec(t))
	if err != nil || res.TimedOut || res.Decided || !res.Invalid || !strings.Contains(res.InvalidReason, "bw-app stopped during the run: status, exit code, out of memory: exited 133") {
		t.Fatalf("got %+v, %v; want an invalid run that ended before its time", res, err)
	}
	if indexOf(f.recorded(), "podman kill bw-attacker") < 0 {
		t.Error("the agent was left running")
	}
}
