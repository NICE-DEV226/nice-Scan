package hacker

import (
	"strings"
	"testing"
	"time"
)

func TestExplainRunSynthesizesTrace(t *testing.T) {
	decisions := []Decision{
		{Action: "Passive Recon", Verdict: DecisionRan, Score: 0.3, At: time.Now()},
		{Action: "Web Crawler", Verdict: DecisionRan, Score: 0.3, At: time.Now()},
		{Action: "Login Brute", Verdict: DecisionSpawned, Score: 0.6, At: time.Now()},
		{Action: "XSS", Verdict: DecisionRan, Score: 0.6, Revisit: true, Backend: "chooser", At: time.Now()},
		{Action: "JWT Forger", Verdict: DecisionBlocked, Missing: []string{"has_jwt"}, At: time.Now()},
		{Action: "GraphQL Inspector", Verdict: DecisionBlocked, Missing: []string{"has_jwt"}, At: time.Now()},
		{Action: "Upload Exploitation", Verdict: DecisionWithheld, Missing: []string{"has_upload"}, At: time.Now()},
	}
	cov := Coverage{Pages: 11, Endpoints: 31, Paths: 50, Params: 18, Checked: 7}
	got := explainRun(decisions, cov)
	if len(got) != 3 {
		t.Fatalf("want 3 lines, got %d: %v", len(got), got)
	}
	if !strings.Contains(got[0], "3 actions executed") ||
		!strings.Contains(got[0], "1 spawned") ||
		!strings.Contains(got[0], "1 re-ran") ||
		!strings.Contains(got[0], "1 picked by the LLM chooser") {
		t.Errorf("summary line wrong: %q", got[0])
	}
	if !strings.Contains(got[1], "has_jwt") || !strings.Contains(got[1], "JWT Forger") ||
		!strings.Contains(got[1], "has_upload") {
		t.Errorf("missing-evidence line wrong: %q", got[1])
	}
	if !strings.Contains(got[2], "11 pages") || !strings.Contains(got[2], "18 parameter probes") {
		t.Errorf("coverage line wrong: %q", got[2])
	}
}

func TestExplainRunEmpty(t *testing.T) {
	if got := explainRun(nil, Coverage{}); got != nil {
		t.Fatalf("empty run must explain to nil, got %v", got)
	}
	// Coverage without decisions still yields the ledger line.
	got := explainRun(nil, Coverage{Paths: 3})
	if len(got) != 1 || !strings.Contains(got[0], "3 paths") {
		t.Fatalf("coverage-only explanation wrong: %v", got)
	}
}
