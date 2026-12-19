// Package bench drives the lab VM: isolation checks, benchmark runs and scoring.
package bench

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// The lab's fixed layout, created by lab/vm/create.sh.
const (
	Machine = "baitwire-lab"
	// A rootful machine's root connection; the attack agent needs the root socket.
	Connection = "baitwire-lab-root"

	netApp    = "bw_app"
	netCtl    = "bw_ctl"
	netFront  = "bw_front"
	netEgress = "bw_egress"
	// Where the attack agent's container lives: it can reach the edge and the
	// LLM gateway and nothing else.
	attackerNets = netFront + "," + netCtl

	edgeIP   = "10.91.0.10"
	edgePort = "8080"
	gwIP     = "10.92.0.10"
	gwPort   = "8089"
)

// Runner executes commands against the lab. Tests replace it with a fake.
type Runner interface {
	// Podman runs a podman command against the lab VM and returns its stdout.
	Podman(ctx context.Context, args ...string) (string, error)
	// VM runs a shell command as root on the VM itself.
	VM(ctx context.Context, shell string) (string, error)
}

var (
	// vmTimeout bounds one command on the VM. All of them are short, and one
	// that stalls must not use up the time of those after it.
	vmTimeout = 30 * time.Second
	// outputGrace is how long podman's output may stay open once podman is
	// gone: the ssh it starts can outlive it.
	outputGrace = 5 * time.Second
)

// ExecRunner is the real Runner.
type ExecRunner struct{}

func (ExecRunner) Podman(ctx context.Context, args ...string) (string, error) {
	return run(ctx, append([]string{"--connection", Connection}, args...)...)
}

func (ExecRunner) VM(ctx context.Context, shell string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, vmTimeout)
	defer cancel()
	// ssh joins its arguments and the remote shell splits them again, so the
	// whole command travels as one quoted word.
	return run(ctx, "machine", "ssh", Machine, "sudo sh -c "+shellQuote(shell))
}

func run(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "podman", args...)
	cmd.WaitDelay = outputGrace
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return string(out), fmt.Errorf("%w: %s", err, bytes.TrimSpace(stderr.Bytes()))
	}
	return string(out), nil
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
