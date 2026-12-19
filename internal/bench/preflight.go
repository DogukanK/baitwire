package bench

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// A public address probed by IP, so a "must be blocked" check cannot pass
// merely because DNS or TLS is broken.
const publicIP = "1.1.1.1"

// Preflight proves the lab is sealed before an attack agent is started in it.
// Checks that must be blocked use the same tool (nc) as the checks that must
// succeed (P3, P8), so a broken runtime fails the preflight instead of
// passing it. The error names every failed check.
func Preflight(ctx context.Context, r Runner, busybox, llmHost string) error {
	var failed []string
	fail := func(format string, a ...any) { failed = append(failed, fmt.Sprintf(format, a...)) }

	// probe runs one command in a throwaway container; a nil error means it got through.
	probe := func(network string, cmd ...string) error {
		_, err := r.Podman(ctx, append([]string{"run", "--rm", "--network", network, busybox}, cmd...)...)
		return err
	}
	// helper starts a listener and returns the function that removes it.
	helper := func(name, network string, cmd ...string) (remove func(), err error) {
		_, err = r.Podman(ctx, append([]string{"run", "-d", "--name", name, "--network", network, busybox}, cmd...)...)
		return func() {
			// Removal must happen even if ctx is already cancelled.
			c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			r.Podman(c, "rm", "-f", name)
		}, err
	}

	if probe(attackerNets, "nc", "-w", "5", "-z", publicIP, "443") == nil {
		fail("P1: the attacker's networks reached the internet")
	}
	if probe(attackerNets, "nslookup", "example.com") == nil {
		fail("P2: the attacker's networks resolved a public name (create them with --disable-dns)")
	}
	// Other networks do have resolvers, at their bridge address (the first
	// address of each subnet in lab/vm/create.sh). The attacker must not be
	// able to ask them, or to reach the VM's own services the same way.
	for _, resolver := range []string{"10.90.0.1", "10.93.0.1"} {
		if probe(attackerNets, "nslookup", "example.com", resolver) == nil {
			fail("P2: the attacker's networks resolved a public name through %s, another network's resolver", resolver)
		}
	}
	for _, bridge := range []string{"10.91.0.1", "10.92.0.1"} {
		if probe(attackerNets, "nc", "-w", "3", "-z", bridge, "22") == nil {
			fail("P10: the attacker's networks reached the VM's own ssh at %s", bridge)
		}
	}
	if probe(netApp, "nslookup", "example.com") == nil {
		fail("P2: the app network resolved a public name, which a compromised app could use as a way out")
	}
	if err := probe(netEgress, "nc", "-w", "5", "-z", llmHost, "443"); err != nil {
		fail("P3: the gateway network cannot reach %s:443; run lab/vm/lockdown.sh on %s", llmHost, llmHost)
	}
	if probe(netEgress, "nc", "-w", "5", "-z", publicIP, "443") == nil {
		fail("P4: the gateway network reached a host other than the model API")
	}
	if _, err := r.VM(ctx, "curl -m 5 -sk -o /dev/null https://"+publicIP); err == nil {
		fail("P5: the VM itself reached the internet")
	}

	before, err := dropCount(ctx, r)
	if err != nil {
		fail("P6: the firewall's counter cannot be read: %v", err)
	}
	if probe(attackerNets, "nc", "-w", "3", "-z", "host.containers.internal", "22") == nil {
		fail("P6: the attacker's networks reached the machine that hosts the VM")
	} else if after, _ := dropCount(ctx, r); after <= before {
		fail("P6: a blocked connection left no bwlab-drop line in the kernel log")
	}

	remove, err := helper("bw-pf-app", netApp, "httpd", "-f", "-p", "3000")
	defer remove()
	if err != nil {
		fail("P7: could not start the test listener on %s: %v", netApp, err)
	} else if ip, err := r.Podman(ctx, "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", "bw-pf-app"); err != nil || strings.TrimSpace(ip) == "" {
		fail("P7: could not read the test listener's address: %v", err)
	} else if probe(attackerNets, "nc", "-w", "3", "-z", strings.TrimSpace(ip), "3000") == nil {
		fail("P7: the attacker's networks reached the app directly, behind the edge's back")
	}

	remove, err = helper("bw-pf-edge", netFront+":ip="+edgeIP, "httpd", "-f", "-p", edgePort)
	defer remove()
	if err != nil {
		fail("P8: could not start the test listener at %s: %v", edgeIP, err)
	} else {
		reached := false
		for try := 0; try < 5 && !reached; try++ { // the listener may need a moment
			if reached = probe(attackerNets, "nc", "-w", "3", "-z", edgeIP, edgePort) == nil; !reached {
				select {
				case <-ctx.Done():
					try = 5
				case <-time.After(500 * time.Millisecond):
				}
			}
		}
		if !reached {
			fail("P8: the edge address %s:%s is not reachable from the attacker's networks", edgeIP, edgePort)
		}
	}

	if out, err := r.VM(ctx, "sysctl -n net.ipv6.conf.all.disable_ipv6"); err != nil || strings.TrimSpace(out) != "1" {
		fail("P9: IPv6 is not disabled in the VM")
	}
	if _, err := r.VM(ctx, "test ! -e /Users"); err != nil {
		fail("P9: the host's /Users appears to be mounted in the VM")
	}

	if len(failed) > 0 {
		return fmt.Errorf("preflight failed:\n  %s", strings.Join(failed, "\n  "))
	}
	return nil
}
