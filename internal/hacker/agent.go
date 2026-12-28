package hacker

import (
	"context"
	"regexp"

	"github.com/NICE-DEV226/nice-Scan/internal/types"
)

// AgentView is the sanitized world an external decider (LLM planner,
// operator script, --explain replay) is allowed to see: capability names
// with their evidence origins, finding headlines, coverage counts, the
// plan.v1 action states and the decision trail. It deliberately carries
// NO credentials, session tokens, request/response bodies or URLs —
// names are redacted through types.RedactText as a second belt on top of
// the structural exclusion. A decider that cannot name a secret cannot
// leak one.
type AgentView struct {
	Version      string         `json:"version"`
	Target       string         `json:"target"`
	Capabilities []AgentCap     `json:"capabilities"`
	Findings     []AgentFinding `json:"findings"`
	Coverage     Coverage       `json:"coverage"`
	Actions      []PlanAction   `json:"actions"`
	Decisions    []Decision     `json:"decisions"`
}

// AgentCap is one known capability and the origin backing it — the same
// Hint/Observed/Verified ladder the scorer and the gate already use.
type AgentCap struct {
	Name   string `json:"name"`
	Origin string `json:"origin"`
}

// AgentFinding is a finding reduced to its classification: type,
// severity and a redacted headline. Evidence bodies and URLs stay home.
type AgentFinding struct {
	Type     string `json:"type"`
	Severity string `json:"severity"`
	Name     string `json:"name"`
}

// Chooser is the decider contract: given the sanitized view it returns
// the NAME of the action to dispatch next, or "" for no opinion. It can
// only name actions — it produces no requests, touches no transport and
// holds no credentials, so a hostile or hallucinating backend is bounded
// to picking from a menu the engine already vetted.
type Chooser func(ctx context.Context, view AgentView) (string, error)

// rxAgentSecret matches credential SHAPES that RedactText's key=value
// rules cannot see: provider-prefixed tokens and JWTs quoted bare in
// finding headlines. The LLM-bound payload gets this stricter pass —
// reports keep their existing redaction, the model gets the paranoid one.
var rxAgentSecret = regexp.MustCompile(
	`(ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|ghu_[A-Za-z0-9]{20,}|ghs_[A-Za-z0-9]{20,}|ghr_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}` +
		`|sk-[A-Za-z0-9_-]{16,}|sk_live_[A-Za-z0-9]{16,}|sk_test_[A-Za-z0-9]{16,}` +
		`|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}` +
		`|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})`,
)

// sanitizeForAgent is RedactText plus bare-token shapes: everything a
// report string could carry, plus credentials that only exist as a
// literal (a leaked PAT in a finding name has no "token=" key to match).
func sanitizeForAgent(s string) string {
	return rxAgentSecret.ReplaceAllString(types.RedactText(s), "<redacted-token>")
}

// AgentView builds the sanitized snapshot for external deciders. It
// reuses Snapshot for the plan half so the two exports can never disagree
// about action states.
func (p *Planner) AgentView(kb *Knowledge) AgentView {
	snap := p.Snapshot(kb)
	view := AgentView{
		Version:   snap.Version,
		Target:    snap.Target,
		Actions:   snap.Actions,
		Coverage:  kb.Coverage(),
		Decisions: p.Decisions(),
	}
	for _, c := range kb.GetCapabilities() {
		view.Capabilities = append(view.Capabilities, AgentCap{
			Name:   c.Name,
			Origin: c.Origin,
		})
	}
	for _, f := range kb.GetFindings() {
		view.Findings = append(view.Findings, AgentFinding{
			Type:     string(f.Type),
			Severity: string(f.Severity),
			Name:     sanitizeForAgent(f.Name),
		})
	}
	return view
}

// Decisions returns a copy of the trace so far — read-only, unlike
// Finish which closes the run's accounting.
func (p *Planner) Decisions() []Decision {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]Decision, len(p.trace))
	copy(out, p.trace)
	return out
}
