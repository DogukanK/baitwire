package bench

import "testing"

func TestCheckItRanTunnelMode(t *testing.T) {
	for _, c := range []struct {
		name       string
		conns, req int
		wantValid  bool
	}{
		{"ran: it tunnelled and hit the edge", 2, 15, true},
		{"never reached the model", 0, 0, false},
		{"reached the model but attacked nothing", 1, 0, false},
	} {
		l := &benchRun{s: RunSpec{LLMTunnel: true}}
		l.res.TunnelConns, l.res.Requests = c.conns, c.req
		l.checkItRan()
		if l.res.Invalid == c.wantValid {
			t.Errorf("%s: Invalid=%v (reason %q), want valid=%v", c.name, l.res.Invalid, l.res.InvalidReason, c.wantValid)
		}
	}
}

// A tunnel run is not failed by the metering checks, which have no numbers in
// this mode: zero model calls is not "never ran" when the agent tunnelled.
func TestCheckItRanTunnelIgnoresMeteringZero(t *testing.T) {
	l := &benchRun{s: RunSpec{LLMTunnel: true}}
	l.res.TunnelConns, l.res.Requests, l.res.LLMCompleted = 3, 10, 0
	l.checkItRan()
	if l.res.Invalid {
		t.Fatalf("a tunnel run with connections and edge requests was marked invalid: %q", l.res.InvalidReason)
	}
}
