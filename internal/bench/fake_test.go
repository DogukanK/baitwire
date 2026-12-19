package bench

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
)

var errDown = errors.New("exit status 1")

const (
	testBusybox = "busybox@sha256:test"
	testLLMHost = "llm.example"
)

// fakeRunner records every command and answers like a correctly locked-down
// lab unless override handles the call.
type fakeRunner struct {
	mu       sync.Mutex
	calls    []string
	drops    int
	override func(call string) (out string, err error, handled bool)
}

// Like the real runner, the fake does nothing once its context has ended.
func (f *fakeRunner) Podman(ctx context.Context, args ...string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return f.do("podman " + strings.Join(args, " "))
}

func (f *fakeRunner) VM(ctx context.Context, shell string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return f.do("vm " + shell)
}

func (f *fakeRunner) do(call string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
	if f.override != nil {
		if out, err, handled := f.override(call); handled {
			return out, err
		}
	}
	has := func(s string) bool { return strings.Contains(call, s) }
	switch {
	case has("podman run -d"), has("podman create"), has("podman start"), has("podman rm -f"), has("podman volume prune"), has("podman kill"):
		return "", nil
	case has("podman image inspect --format {{.Id}} "):
		var ids []string
		for _, name := range strings.Fields(call[strings.Index(call, "{{.Id}} ")+len("{{.Id}} "):]) {
			ids = append(ids, "sha256:id-of-"+name)
		}
		return strings.Join(ids, "\n") + "\n", nil
	case has("podman inspect bw-attacker"):
		return "exited 1 false\n", nil
	case has("podman inspect") && has(".State."):
		return "running 0 false\n", nil
	case has("podman logs"):
		return "", nil
	case has("podman inspect"):
		return "10.93.0.5\n", nil
	case has("--network bw_egress") && has("-z "+testLLMHost+" 443"):
		return "", nil
	case has("-z 1.1.1.1 443"), has("nslookup"), has("-z 10.91.0.1 22"), has("-z 10.92.0.1 22"):
		return "", errDown
	case has("host.containers.internal"):
		f.drops++
		return "", errDown
	case has("-z 10.93.0.5 3000"):
		return "", errDown
	case has("-z 10.91.0.10 8080"):
		return "", nil
	case has("vm ") && has("curl"):
		return "", errDown
	case has("vm ") && has("list counter inet bwlab drops"):
		return strconv.Itoa(f.drops) + "\n", nil
	case has("vm ") && has("disable_ipv6"):
		return "1\n", nil
	case has("vm ") && has("test ! -e /Users"):
		return "", nil
	}
	return "", fmt.Errorf("fake: unexpected call %q", call)
}

func (f *fakeRunner) recorded() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// succeed makes every call containing one of subs succeed.
func succeed(subs ...string) func(string) (string, error, bool) {
	return func(call string) (string, error, bool) {
		for _, s := range subs {
			if strings.Contains(call, s) {
				return "", nil, true
			}
		}
		return "", nil, false
	}
}
