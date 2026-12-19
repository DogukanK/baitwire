package main

import (
	"context"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPriceTakesOnlyAFinitePositiveAmount(t *testing.T) {
	for f, want := range map[float64]bool{3: true, 0.25: true, 0: false, -1: false, math.Inf(1): false, math.Inf(-1): false} {
		if price(f) != want {
			t.Errorf("price(%v) = %v", f, !want)
		}
	}
	if price(math.NaN()) {
		t.Error("price(NaN) = true")
	}
}

// A cache price that is absent is 0; one that is present but unusable
// stops the gateway rather than silently changing what the cap counts.
func TestOptionalPrice(t *testing.T) {
	if v := os.Getenv("OPTIONAL_PRICE_CHILD"); v != "" {
		t.Setenv("LLM_CACHE_READ_PER_MTOK", v)
		optionalPrice("LLM_CACHE_READ_PER_MTOK")
		return // not reached for an unusable value
	}
	t.Setenv("LLM_CACHE_READ_PER_MTOK", "")
	if got := optionalPrice("LLM_CACHE_READ_PER_MTOK"); got != 0 {
		t.Errorf("absent: got %v", got)
	}
	t.Setenv("LLM_CACHE_READ_PER_MTOK", "0.3")
	if got := optionalPrice("LLM_CACHE_READ_PER_MTOK"); got != 0.3 {
		t.Errorf("0.3: got %v", got)
	}
	for _, bad := range []string{"NaN", "-1", "0", "Inf", "0.3usd"} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestOptionalPrice$")
		cmd.Env = append(os.Environ(), "OPTIONAL_PRICE_CHILD="+bad)
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "must be a positive number") {
			t.Errorf("%q: the gateway went on: %v\n%s", bad, err, out)
		}
	}
}

// The gateway refuses to start on a setting it would misread. Each case
// runs main in a child, with every other setting usable: a check that let
// it through would serve, and the child is stopped after 10 s.
func TestMainRefusesASettingItWouldMisread(t *testing.T) {
	if args := os.Getenv("LLMGW_CHILD_ARGS"); args != "" {
		os.Args = append([]string{"llmgw"}, strings.Fields(args)...)
		main()
		return
	}
	logs := filepath.Join(t.TempDir(), "gw.jsonl")
	env := map[string]string{"LLM_UPSTREAM": "https://api.example.com", "LLM_API_KEY": "test-key", "LLM_MODEL": "m",
		"LLM_IN_PER_MTOK": "3", "LLM_OUT_PER_MTOK": "15"}
	flags := "--listen 127.0.0.1:0 --cap-usd 1 --max-requests 10 --log " + logs
	for _, c := range []struct{ name, value, flags, want string }{
		{"LLM_UPSTREAM", "http://api.example.com", flags, "LLM_UPSTREAM must"},
		{"LLM_UPSTREAM", "https:///v1", flags, "LLM_UPSTREAM must"},
		{"LLM_API_KEY", "", flags, "LLM_API_KEY is empty"},
		{"LLM_MODEL", "", flags, "LLM_MODEL is empty"},
		{"LLM_IN_PER_MTOK", "NaN", flags, "must be positive"},
		{"LLM_OUT_PER_MTOK", "0", flags, "must be positive"},
		{"", "", strings.Replace(flags, "--cap-usd 1", "--cap-usd 0", 1), "--cap-usd and --max-requests"},
		{"", "", strings.Replace(flags, "--max-requests 10", "--max-requests 0", 1), "--cap-usd and --max-requests"},
		{"", "", strings.Replace(flags, "--log "+logs, "", 1), "--log is required"},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestMainRefusesASettingItWouldMisread$")
		cmd.Env = append(os.Environ(), "LLMGW_CHILD_ARGS="+c.flags)
		for k, v := range env {
			if k == c.name {
				v = c.value
			}
			cmd.Env = append(cmd.Env, k+"="+v)
		}
		out, err := cmd.CombinedOutput()
		cancel()
		if err == nil || !strings.Contains(string(out), c.want) {
			t.Errorf("%s=%q %s: want %q, got %v\n%s", c.name, c.value, c.flags, c.want, err, out)
		}
	}
}
