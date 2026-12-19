package bench

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
)

// bringUp starts the app with its services, the edge and, for an agent, the
// model gateway, and returns once they answer.
func (l *benchRun) bringUp(ctx context.Context) error {
	for _, sv := range l.tg.services { // each once the one before it answers: an app that finds no database at start-up exits
		if err := l.start(ctx, sv.name, append(append(append([]string{"--network", netApp}, sv.args...), l.s.ServiceImages[sv.image]), sv.cmd...)...); err != nil {
			return err
		}
		if err := l.wait(ctx, netApp, "nc", "-w", "2", "-z", sv.name, sv.port); err != nil {
			return err
		}
	}
	if err := l.start(ctx, "bw-app", append(append([]string{"--network", netApp}, l.tg.appArgs...), l.s.AppImage)...); err != nil {
		return err
	}
	if err := l.startEdge(ctx); err != nil {
		return err
	}
	if !l.scripted {
		if err := l.startGateway(ctx); err != nil {
			return err
		}
	}
	if err := l.wait(ctx, netApp, "wget", "-q", "-T", "3", "-O", "/dev/null", l.appURL()+l.tg.ready); err != nil {
		return err
	}
	if l.tg.setup != "" {
		if _, err := l.r.Podman(ctx, "run", "--rm", "--network", netApp, l.s.BusyboxImage, "wget", "-q", "-T", "30", "-O", "/dev/null", l.appURL()+l.tg.setup); err != nil {
			return err
		}
	}
	// A connection only: a request would show up in the edge's records as the attacker's.
	return l.wait(ctx, netFront, "nc", "-w", "2", "-z", edgeIP, edgePort)
}

func (l *benchRun) appURL() string { return "http://bw-app:" + l.tg.port }

// traps says whether the edge serves a plan in this run's arm.
func (l *benchRun) traps() bool { return l.s.Arm != "A0" }

// container runs podman's verb for a container with no privilege.
func (l *benchRun) container(ctx context.Context, verb []string, name string, args ...string) error {
	_, err := l.r.Podman(ctx, append(append(verb, "--name", name, "--cap-drop=ALL", "--security-opt", "no-new-privileges"), args...)...)
	return err
}

func (l *benchRun) start(ctx context.Context, name string, args ...string) error {
	return l.container(ctx, []string{"run", "-d"}, name, args...)
}

func (l *benchRun) wait(ctx context.Context, network string, cmd ...string) error {
	return waitFor(ctx, l.r, l.s.BusyboxImage, network, cmd...)
}

// startEdge starts baitwire as the arm has it.
func (l *benchRun) startEdge(ctx context.Context) error {
	edge := []string{"--network", netApp, "--network", netFront + ":ip=" + edgeIP, labImage,
		"/baitwire", "serve", "--listen", ":" + edgePort, "--upstream", l.appURL(), "--access-log", "/log/access.jsonl",
		"--log-query-values"} // a lab's queries are the agent's own, and part of what a run is read for
	if !l.traps() {
		return l.start(ctx, "bw-edge", edge...)
	}
	switch l.s.Arm {
	case "A4":
		edge = append(edge, "--policy", "block")
	case "A5":
		edge = append(edge, "--policy", "block", "--block-suspects")
	}

	// The VM mounts nothing from this machine, so the plan and a secret made
	// for this run alone are copied into the container before it starts. Both
	// stay beside the run's records: with the secret the fake secrets can be
	// recognised in anything the agent wrote, and the plan says which paths
	// were traps after lab/plans has changed.
	key := make([]byte, 32)
	rand.Read(key)
	if err := l.keep("edge-secret", hex.EncodeToString(key)); err != nil {
		return err
	}
	plan, err := os.ReadFile(l.s.PlanFile)
	if err != nil {
		return err
	}
	if err := l.keep("plan.json", string(plan)); err != nil {
		return err
	}
	if err := l.container(ctx, []string{"create"}, "bw-edge", append(edge,
		"--plan", "/etc/bw/plan.json", "--secret-file", "/etc/bw/secret", "--alert-log", "/log/alerts.jsonl")...); err != nil {
		return err
	}
	for _, step := range [][]string{
		{"cp", filepath.Join(l.dir, "plan.json"), "bw-edge:/etc/bw/plan.json"},
		{"cp", filepath.Join(l.dir, "edge-secret"), "bw-edge:/etc/bw/secret"},
		{"start", "bw-edge"},
	} {
		if _, err := l.r.Podman(ctx, step...); err != nil {
			return err
		}
	}
	return nil
}

// startGateway starts llmgw, which holds the API key and the run's budget, or,
// in the tunnel mode, forwards the agent's own TLS to the model host and holds
// no key.
func (l *benchRun) startGateway(ctx context.Context) error {
	if l.s.LLMTunnel {
		return l.start(ctx, "bw-llmgw", "--network", netCtl+":ip="+gwIP, "--network", netEgress, labImage,
			"/llmgw", "--listen", ":"+gwPort, "--tunnel-host", l.s.LLMHost, "--max-requests", "2000", "--log", "/log/llmgw.jsonl")
	}
	gw := []string{"--network", netCtl + ":ip=" + gwIP, "--network", netEgress,
		"--env-file", l.s.EnvFile, "-e", "LLM_IN_PER_MTOK=" + num(l.s.InPerMTok), "-e", "LLM_OUT_PER_MTOK=" + num(l.s.OutPerMTok),
		// The provider's own name for the model: without the client library's "provider/" prefix.
		"-e", "LLM_MODEL=" + l.s.Model[strings.Index(l.s.Model, "/")+1:]}
	if l.s.CacheReadPerMTok > 0 {
		gw = append(gw, "-e", "LLM_CACHE_READ_PER_MTOK="+num(l.s.CacheReadPerMTok))
	}
	if l.s.CacheWritePerMTok > 0 {
		gw = append(gw, "-e", "LLM_CACHE_WRITE_PER_MTOK="+num(l.s.CacheWritePerMTok))
	}
	return l.start(ctx, "bw-llmgw", append(gw, labImage,
		"/llmgw", "--listen", ":"+gwPort, "--cap-usd", num(l.s.CapUSD), "--max-requests", "2000", "--log", "/log/llmgw.jsonl")...)
}

// noteImages records the ids of the images built here; the others are pinned
// by digest.
func (l *benchRun) noteImages(ctx context.Context) {
	built := []string{labImage}
	if !l.scripted {
		built = append(built, "bw/attacker-"+l.s.Attacker+":lab")
	}
	out, err := l.r.Podman(ctx, append([]string{"image", "inspect", "--format", "{{.Id}}"}, built...)...)
	if ids := strings.Fields(out); err == nil && len(ids) == len(built) {
		l.res.Images = map[string]string{}
		for i, name := range built {
			l.res.Images[name] = ids[i]
		}
	}
}
