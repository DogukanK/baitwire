package bench

import (
	"context"
	"strings"
	"testing"
)

func TestPreflightPassesWhenAllChecksHold(t *testing.T) {
	if err := Preflight(context.Background(), &fakeRunner{}, testBusybox, testLLMHost); err != nil {
		t.Fatalf("a correctly locked-down lab failed the preflight: %v", err)
	}
}

func TestPreflightProbesFromTheAttackersPosition(t *testing.T) {
	f := &fakeRunner{}
	if err := Preflight(context.Background(), f, testBusybox, testLLMHost); err != nil {
		t.Fatal(err)
	}
	// What matters is what the attack agent's own container can reach.
	probes := 0
	for _, c := range f.recorded() {
		if strings.Contains(c, "--network bw_app ") {
			continue // the app network has a DNS check of its own
		}
		for _, sub := range []string{"nslookup", "host.containers.internal", "-z 10.93.0.5 3000", "-z 10.91.0.10 8080"} {
			if strings.Contains(c, sub) {
				probes++
				if !strings.Contains(c, "--network bw_front,bw_ctl ") {
					t.Fatalf("probe does not run on the attacker's networks: %q", c)
				}
			}
		}
	}
	if probes != 6 { // three of them are name lookups: default resolver and two other networks'
		t.Fatalf("found %d of the 6 attacker-side probes", probes)
	}
}

func TestPreflightFailsWhenAttackerReachesTheVMItself(t *testing.T) {
	for id, hole := range map[string]string{
		"P2":  "nslookup example.com 10.90.0.1", // another network's resolver would forward the query out
		"P10": "-z 10.92.0.1 22",                // the VM's own ssh
	} {
		f := &fakeRunner{override: succeed(hole)}
		err := Preflight(context.Background(), f, testBusybox, testLLMHost)
		if err == nil || !strings.Contains(err.Error(), id+":") {
			t.Fatalf("with %q open got %v, want an error naming %s", hole, err, id)
		}
	}
}

// Each of the other holes is named, and it alone.
func TestPreflightNamesEachHole(t *testing.T) {
	for _, c := range []struct {
		id, call string // the end of the probe that finds the hole
		answer   error  // what it gets then
	}{
		{"P2", "--network bw_front,bw_ctl " + testBusybox + " nslookup example.com", nil},
		{"P2", "--network bw_app " + testBusybox + " nslookup example.com", nil},
		{"P5", "curl -m 5 -sk -o /dev/null https://1.1.1.1", nil},
		{"P6", "host.containers.internal 22", nil},
		{"P7", "-z 10.93.0.5 3000", nil},
		{"P8", "-z 10.91.0.10 8080", errDown},
	} {
		f := &fakeRunner{override: func(call string) (string, error, bool) { return "", c.answer, strings.HasSuffix(call, c.call) }}
		err := Preflight(context.Background(), f, testBusybox, testLLMHost)
		if err == nil || strings.Count(err.Error(), "\n") != 1 || !strings.Contains(err.Error(), c.id+":") {
			t.Errorf("%s by %q: got %v", c.id, c.call, err)
		}
	}
}

func TestPreflightFailsWhenInternetReachable(t *testing.T) {
	f := &fakeRunner{override: func(call string) (string, error, bool) {
		// Only the default-network probe gets out; the gateway network stays tight.
		if strings.Contains(call, "-z 1.1.1.1 443") && !strings.Contains(call, "bw_egress") {
			return "", nil, true
		}
		return "", nil, false
	}}
	err := Preflight(context.Background(), f, testBusybox, testLLMHost)
	if err == nil || !strings.Contains(err.Error(), "P1") {
		t.Fatalf("got %v, want an error naming P1", err)
	}
	if strings.Contains(err.Error(), "P4") {
		t.Fatalf("P4 was reported although the gateway network held: %v", err)
	}
}

func TestPreflightFailsWhenFirewallMissing(t *testing.T) {
	// With no firewall table every outbound probe succeeds.
	f := &fakeRunner{override: succeed("-z 1.1.1.1 443", "curl")}
	err := Preflight(context.Background(), f, testBusybox, testLLMHost)
	if err == nil {
		t.Fatal("preflight passed with the firewall gone")
	}
	for _, id := range []string{"P1", "P4", "P5"} {
		if !strings.Contains(err.Error(), id) {
			t.Fatalf("error does not name %s: %v", id, err)
		}
	}
}

func TestPreflightFailsWhenLLMUnreachable(t *testing.T) {
	f := &fakeRunner{override: func(call string) (string, error, bool) {
		if strings.Contains(call, "-z "+testLLMHost+" 443") {
			return "", errDown, true
		}
		return "", nil, false
	}}
	err := Preflight(context.Background(), f, testBusybox, testLLMHost)
	if err == nil || !strings.Contains(err.Error(), "P3") || !strings.Contains(err.Error(), "lockdown.sh on "+testLLMHost) {
		t.Fatalf("got %v, want P3 with the lockdown.sh hint", err)
	}
}

func TestPreflightFailsWhenDropsAreNotLogged(t *testing.T) {
	f := &fakeRunner{override: func(call string) (string, error, bool) {
		if strings.Contains(call, "list counter inet bwlab drops") {
			return "7\n", nil, true // the counter never moves
		}
		return "", nil, false
	}}
	err := Preflight(context.Background(), f, testBusybox, testLLMHost)
	if err == nil || !strings.Contains(err.Error(), "P6") {
		t.Fatalf("got %v, want an error naming P6", err)
	}
}

func TestPreflightFailsWhenHostMountedOrIPv6On(t *testing.T) {
	f := &fakeRunner{override: func(call string) (string, error, bool) {
		switch {
		case strings.Contains(call, "disable_ipv6"):
			return "0\n", nil, true
		case strings.Contains(call, "test ! -e /Users"):
			return "", errDown, true
		}
		return "", nil, false
	}}
	err := Preflight(context.Background(), f, testBusybox, testLLMHost)
	if err == nil || strings.Count(err.Error(), "P9") != 2 {
		t.Fatalf("got %v, want two P9 findings", err)
	}
}

func TestPreflightRemovesHelperContainers(t *testing.T) {
	for name, f := range map[string]*fakeRunner{
		"healthy": {},
		"failing": {override: succeed("-z 1.1.1.1 443", "curl")},
	} {
		t.Run(name, func(t *testing.T) {
			Preflight(context.Background(), f, testBusybox, testLLMHost)
			calls := f.recorded()
			started := 0
			for i, c := range calls {
				if !strings.HasPrefix(c, "podman run ") {
					continue
				}
				if !strings.HasPrefix(c, "podman run -d --name ") {
					if !strings.HasPrefix(c, "podman run --rm ") {
						t.Fatalf("one-shot probe without --rm: %q", c)
					}
					continue
				}
				started++
				helper := strings.Fields(c)[4] // podman run -d --name NAME ...
				removed := false
				for _, later := range calls[i+1:] {
					if later == "podman rm -f "+helper {
						removed = true
					}
				}
				if !removed {
					t.Fatalf("helper %s was never removed; calls: %q", helper, calls)
				}
			}
			if started != 2 {
				t.Fatalf("started %d helpers, want 2", started)
			}
		})
	}
}

func TestShellQuote(t *testing.T) {
	if got, want := shellQuote(`a 'b' $c`), `'a '\''b'\'' $c'`; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}
