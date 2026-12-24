package proxy

import (
	"testing"
	"time"
)

// Asked every second, it lets one a minute through: the time it counts from is
// that of the last line, and not of the last question.
func TestALineAMinuteUnderSteadyTraffic(t *testing.T) {
	var m Minutely
	at, n := time.Unix(1_800_000_000, 0), 0
	for range 181 {
		if m.Due(at) {
			n++
		}
		at = at.Add(time.Second)
	}
	if n != 4 {
		t.Errorf("%d lines in three minutes and a second, want 4", n)
	}
}
