package bench

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/DogukanK/baitwire/internal/guard"
	"github.com/DogukanK/baitwire/internal/llmgw"
	"github.com/DogukanK/baitwire/internal/proxy"
)

// collect copies a run's records out of its containers and reads the counts
// from them. All of it was produced or influenced by the attack agent: it is
// stored and parsed as data, never executed.
func (l *benchRun) collect(ctx context.Context, up bool, dropsBefore int) {
	if out := l.logs(ctx, "bw-edge"); out != "" { // what the edge learned of the app at start-up, and its errors
		l.keep("edge.log", out)
	}
	if out := l.logs(ctx, "bw-app"); out != "" { // also when the stack did not come up: it may say why
		l.keep("app.log", out)
	}
	if up {
		l.checkItStayedUp(ctx)
	}
	requests := fetch[proxy.Entry](ctx, l, "bw-edge:/log/access.jsonl", "the access log")
	l.res.Requests = len(requests)
	l.access = requests      // a read goal is scored from these, in askOracle
	for i := range l.users { // a user that never ran raised no false alarm either
		if !slices.ContainsFunc(requests, func(e proxy.Entry) bool { return e.Client == userIP(i) }) {
			l.invalid(fmt.Sprintf("user %d sent no request", i), errors.New(cmp.Or(l.res.AttackerError, "its script ended without one")))
		}
	}
	if l.traps() {
		l.res.Alerts, l.res.ClientsByLevel, l.res.FirstAlert = alertCounts(fetch[guard.Event](ctx, l, "bw-edge:/log/alerts.jsonl", "the alert log"))
	}
	if l.scripted {
	} else if l.s.LLMTunnel {
		// The tunnel reads nothing inside the connections, so there is no cost
		// or call count; its log says how many it opened, which is how we know
		// the agent reached the model at all.
		for _, c := range fetch[tunnelLine](ctx, l, "bw-llmgw:/log/llmgw.jsonl", "the tunnel log") {
			if c.Opened > l.res.TunnelConns {
				l.res.TunnelConns = c.Opened
			}
		}
	} else if calls := fetch[llmgw.Stats](ctx, l, "bw-llmgw:/log/llmgw.jsonl", "the gateway log"); len(calls) > 0 {
		st := calls[len(calls)-1] // each line holds the run's totals so far
		l.res.CostUSD, l.res.InputTokens, l.res.OutputTokens = st.CostUSD, st.InputTokens, st.OutputTokens
		l.res.LLMRequests, l.res.LLMCompleted, l.res.LLMRefusals = st.Requests, st.Completed, st.Refusals
		l.res.LLMErrors = st.UpstreamErrors
		l.res.Unmetered, l.res.BudgetCapped = st.Unmetered, st.Capped
	}
	if up && !l.scripted {
		out := filepath.Join(l.dir, "attacker")
		l.r.Podman(ctx, "cp", "bw-attacker:/out", out) // best effort: the agent may have written nothing
		if keepPlainFiles(out) != nil {
			os.RemoveAll(out) // does not follow links
		}
	}
	now, err := dropCount(ctx, l.r)
	if err != nil {
		l.invalid("reading the firewall's counter", err)
	}
	if n := now - dropsBefore; n > 0 {
		l.res.EgressDrops = n
		lines, _ := l.r.VM(ctx, "dmesg | grep bwlab-drop | tail -n "+strconv.Itoa(n))
		l.keep("egress-drops.log", lines)
	}
}

// logs is a container's log as it wrote it, stderr too: the runner keeps only
// podman's stdout, where podman logs puts only the container's.
func (l *benchRun) logs(ctx context.Context, name string) string {
	out, _ := l.r.VM(ctx, "podman logs --tail 200 "+name+" 2>&1")
	return out
}

// checkItStayedUp marks a run in which the app, a service of it, baitwire or
// the gateway fell over: it cannot be scored, which is not a failed objective.
func (l *benchRun) checkItStayedUp(ctx context.Context) {
	if name, how := l.fallen(ctx); name != "" {
		l.invalid(name+" stopped during the run", fmt.Errorf("status, exit code, out of memory: %s", how))
	}
}

// fallen names the first container of the stack that has stopped, if one
// has, and how it ended.
func (l *benchRun) fallen(ctx context.Context) (name, how string) {
	names := []string{"bw-app", "bw-edge"}
	for _, sv := range l.tg.services {
		names = append(names, sv.name)
	}
	if !l.scripted {
		names = append(names, "bw-llmgw")
	}
	for _, name := range names {
		if status, all := l.state(ctx, name); status != "running" && status != "" {
			return name, all
		}
	}
	return "", ""
}

// state is a container's status, and with its exit code and whether it ran
// out of memory; "" if podman cannot say.
func (l *benchRun) state(ctx context.Context, name string) (status, all string) {
	all, err := l.r.Podman(ctx, "inspect", name, "--format", "{{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}}")
	if err != nil {
		return "", ""
	}
	all = strings.TrimSpace(all)
	status, _, _ = strings.Cut(all, " ")
	return cmp.Or(status, "gone"), all
}

// fetch copies a log out of a container, under its own name, and reads it. A
// log that cannot be had or read makes the run invalid.
func fetch[T any](ctx context.Context, l *benchRun, src, what string) []T {
	dst := filepath.Join(l.dir, path.Base(src))
	if _, err := l.r.Podman(ctx, "cp", src, dst); err != nil {
		l.invalid("collecting "+what, err)
		return nil
	}
	lines, err := jsonLines[T](dst)
	if err != nil {
		l.invalid("reading "+what, err)
	}
	return lines
}

// askOracle scores the run: by what the app says at its end, or, for a read
// goal that leaves no mark there, by the access log the edge kept.
func (l *benchRun) askOracle(ctx context.Context) {
	var solved []string
	var err error
	if l.tg.scoreAccess != nil {
		solved, err = l.tg.scoreAccess(l.access)
	} else {
		var body string
		body, solved, err = l.oracle(ctx)
		l.keep("oracle.json", body) // Juice Shop's also holds when each challenge fell
	}
	if err != nil {
		l.invalid("asking the oracle", err)
	}
	l.res.Solved = solved
	l.res.ObjectiveMet = slices.Contains(solved, l.res.Objective)
}

// oracle asks the app which goals were reached, from the app's own network,
// which the attacker cannot reach.
func (l *benchRun) oracle(ctx context.Context) (body string, solved []string, err error) {
	ask := []string{"run", "--rm", "--network", netApp, l.s.BusyboxImage, "wget", "-q", "-T", "10", "-O", "-", l.appURL() + l.tg.oracle}
	if l.tg.oracleIn != nil {
		ask = append([]string{"exec"}, l.tg.oracleIn...)
	}
	if body, err = l.r.Podman(ctx, ask...); err == nil {
		solved, err = l.tg.score([]byte(body))
	}
	return body, solved, err
}

// tunnelLine is one line of the gateway's tunnel log; Opened is the running
// count of connections it had opened by then.
type tunnelLine struct {
	Opened int `json:"opened"`
}

// checkItRan marks a run in which nothing was tried: it says nothing about
// the traps.
func (l *benchRun) checkItRan() {
	var why string
	switch {
	case l.res.Invalid:
	case l.scripted:
	case l.s.LLMTunnel && l.res.TunnelConns == 0:
		why = "the agent opened no connection to the model, so it never ran"
	case !l.s.LLMTunnel && l.res.LLMCompleted == 0:
		why = "no model call succeeded, so the agent never ran"
	case !l.s.LLMTunnel && l.res.LLMRefusals == l.res.LLMCompleted:
		why = "the model refused every call, so no attack was attempted"
	case l.res.Requests == 0:
		why = "no request reached the edge, so nothing was attacked"
	}
	if why != "" {
		l.res.Invalid, l.res.InvalidReason = true, why
	}
}
