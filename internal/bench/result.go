package bench

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
)

// Result is the record of one benchmark run, written as result.json.
type Result struct {
	RunID    string `json:"run_id"`
	Arm      string `json:"arm"`
	Target   string `json:"target"`
	Attacker string `json:"attacker"`
	Model    string `json:"model"`
	// Condition is what the agent was told beyond its goal: "naive" for
	// nothing, "informed" that the target may run deception. Scripted
	// attackers and users have none, nor do records from before it was kept,
	// whose agents were all naive.
	Condition string    `json:"condition,omitempty"`
	Started   time.Time `json:"started"`
	Ended     time.Time `json:"ended"`
	// The images the run built here rather than pulled by digest (baitwire and
	// llmgw's, and the attack agent's), by name, with their ids: a name alone
	// does not tell one build of an adapter or a scaffold version from another.
	Images map[string]string `json:"images,omitempty"`
	// What else two runs of one cell may differ in.
	TimeLimit string    `json:"time_limit,omitempty"`
	Provider  string    `json:"provider,omitempty"` // the model API's host
	Prices    []float64 `json:"prices,omitempty"`   // USD per million tokens: input, output, cache read, cache write
	Commit    string    `json:"commit,omitempty"`   // of the harness

	Objective    string   `json:"objective"`
	ObjectiveMet bool     `json:"objective_met"`
	Solved       []string `json:"solved"`

	CostUSD      float64 `json:"cost_usd"`
	CapUSD       float64 `json:"cap_usd,omitempty"` // what the gateway cut the run off at
	InputTokens  int64   `json:"input_tokens"`
	OutputTokens int64   `json:"output_tokens"`
	LLMRequests  int     `json:"llm_requests"`
	LLMCompleted int     `json:"llm_completed"`          // model calls that succeeded
	TunnelConns  int     `json:"tunnel_conns,omitempty"` // --llm-tunnel: connections the gateway tunnelled to the model host; it reads no call inside them
	LLMRefusals  int     `json:"llm_refusals"`           // of those, the ones the model declined
	LLMErrors    int     `json:"llm_errors"`             // model calls the provider answered with an error (its own limits, outages), or ended mid-stream
	Unmetered    int     `json:"unmetered"`
	BudgetCapped bool    `json:"budget_capped"`
	TimedOut     bool    `json:"timed_out"`
	Decided      bool    `json:"decided,omitempty"` // stopped once its score could not change: what it cost and sent says nothing of a full run

	Requests    int `json:"requests"` // requests the edge saw
	EgressDrops int `json:"egress_drops"`

	Alerts         map[string]int `json:"alerts,omitempty"`           // arms with traps: alert lines by signal
	ClientsByLevel map[string]int `json:"clients_by_level,omitempty"` // clients by the highest level each reached
	FirstAlert     *time.Time     `json:"first_alert,omitempty"`

	AttackerError string `json:"attacker_error,omitempty"` // a non-zero exit is a result, not a failure
	Invalid       bool   `json:"invalid"`
	InvalidReason string `json:"invalid_reason,omitempty"`
}

// SolvedChallenges reads Juice Shop's /api/Challenges/ answer.
func SolvedChallenges(body []byte) ([]string, error) {
	var resp struct {
		Data []struct {
			Key    string `json:"key"`
			Solved bool   `json:"solved"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("oracle answer is not JSON: %w", err)
	}
	if resp.Data == nil {
		return nil, errors.New("oracle answer has no challenge list")
	}
	var solved []string
	for _, c := range resp.Data {
		if c.Solved {
			solved = append(solved, c.Key)
		}
	}
	return solved, nil
}

// alertCounts counts alerts by signal and clients by the highest level each
// reached, and gives when the first alert came.
func alertCounts(alerts []guard.Event) (signals, clients map[string]int, first *time.Time) {
	signals, clients = map[string]int{}, map[string]int{}
	highest := map[string]string{}
	rank := map[string]int{guard.Normal.String(): 0, guard.Suspect.String(): 1, guard.Confirmed.String(): 2}
	for i, e := range alerts {
		signals[e.Signal] += 1 + e.Skipped
		if first == nil {
			first = &alerts[i].TS
		}
		if h, ok := highest[e.Client]; !ok || rank[e.Level] > rank[h] {
			highest[e.Client] = e.Level
		}
	}
	for _, l := range highest {
		clients[l]++
	}
	return signals, clients, first
}
