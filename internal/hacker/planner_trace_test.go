package hacker

import (
	"context"
	"testing"

	"github.com/NICE-DEV226/nice-Scan/internal/transport"
)

// traceAction is a minimal Action whose metadata a test fully controls, so
// the planner trace can be exercised without any network.
type traceAction struct {
	meta ActionMetadata
}

func (a *traceAction) Metadata() ActionMetadata { return a.meta }

func (a *traceAction) Execute(context.Context, string, *Knowledge, *transport.Client) ActionResult {
	return ActionResult{}
}

func TestPlannerTraceRecordsRanWithEvidence(t *testing.T) {
	kb := NewKnowledge("https://target.test")
	kb.AddCapability(Capability{Name: "has_login", Origin: OriginObserved})

	p := NewPlanner(&traceAction{meta: ActionMetadata{
		Name:     "Probe",
		Priority: 1,
		Requires: []string{"has_login"},
	}})

	a := p.NextAction(kb)
	if a == nil {
		t.Fatal("action with satisfied requires must dispatch")
	}

	trace := p.Finish(kb)
	if len(trace) != 1 {
		t.Fatalf("trace len = %d, want 1", len(trace))
	}
	d := trace[0]
	if d.Verdict != DecisionRan {
		t.Fatalf("verdict = %q, want %q", d.Verdict, DecisionRan)
	}
	if d.Evidence["has_login"] != OriginObserved {
		t.Fatalf("evidence[has_login] = %q, want %q", d.Evidence["has_login"], OriginObserved)
	}
	if len(d.Missing) != 0 {
		t.Fatalf("ran decision must not list missing requires, got %v", d.Missing)
	}
}

func TestPlannerFinishMarksUnmetBlockedWithMissing(t *testing.T) {
	kb := NewKnowledge("https://target.test")
	// has_login exists only as a hint: enough for a normal action's map but
	// the action below is Sensitive, so verified is required.
	kb.AddCapability(Capability{Name: "has_login", Origin: OriginHint})

	p := NewPlanner(&traceAction{meta: ActionMetadata{
		Name:      "SensitiveProbe",
		Priority:  1,
		Requires:  []string{"has_login", "has_token"},
		Sensitive: true,
	}})

	if a := p.NextAction(kb); a != nil {
		t.Fatal("sensitive action must not dispatch on hint-grade evidence")
	}

	trace := p.Finish(kb)
	if len(trace) != 1 {
		t.Fatalf("trace len = %d, want 1", len(trace))
	}
	d := trace[0]
	if d.Verdict != DecisionBlocked {
		t.Fatalf("verdict = %q, want %q", d.Verdict, DecisionBlocked)
	}
	// has_login exists but only as a hint — it fails the sensitive rule,
	// so both requires are missing; the hint origin stays visible in
	// Evidence so the reader sees WHY it was close.
	wantMissing := map[string]bool{"has_login": true, "has_token": true}
	for _, m := range d.Missing {
		delete(wantMissing, m)
	}
	if len(wantMissing) != 0 {
		t.Fatalf("missing = %v, want has_login+has_token", d.Missing)
	}
	if d.Evidence["has_login"] != OriginHint {
		t.Fatalf("evidence[has_login] = %q, want the hint origin preserved", d.Evidence["has_login"])
	}
}

func TestPlannerFinishMarksDestructiveWithheld(t *testing.T) {
	kb := NewKnowledge("https://target.test")
	kb.AddCapability(Capability{Name: "has_login", Origin: OriginVerified})

	p := NewPlanner(&traceAction{meta: ActionMetadata{
		Name:        "WriteProbe",
		Priority:    1,
		Requires:    []string{"has_login"},
		Destructive: true,
	}})

	trace := p.Finish(kb)
	if len(trace) != 1 {
		t.Fatalf("trace len = %d, want 1", len(trace))
	}
	if trace[0].Verdict != DecisionWithheld {
		t.Fatalf("verdict = %q, want %q", trace[0].Verdict, DecisionWithheld)
	}
}

func TestPlannerFinishMarksRunnableUnfinished(t *testing.T) {
	kb := NewKnowledge("https://target.test")
	// No requires: runnable from the start, but the run ended before
	// dispatch — that is "unfinished", not "blocked".
	p := NewPlanner(&traceAction{meta: ActionMetadata{Name: "Recon", Priority: 1}})

	trace := p.Finish(kb)
	if len(trace) != 1 {
		t.Fatalf("trace len = %d, want 1", len(trace))
	}
	if trace[0].Verdict != DecisionUnfinished {
		t.Fatalf("verdict = %q, want %q", trace[0].Verdict, DecisionUnfinished)
	}
}

func TestPlannerFinishIsIdempotent(t *testing.T) {
	kb := NewKnowledge("https://target.test")
	p := NewPlanner(&traceAction{meta: ActionMetadata{Name: "Recon", Priority: 1}})

	first := p.Finish(kb)
	second := p.Finish(kb)
	if len(first) != len(second) {
		t.Fatalf("Finish must be idempotent: %d then %d decisions", len(first), len(second))
	}
	for i := range first {
		if first[i].Verdict != second[i].Verdict || first[i].Action != second[i].Action {
			t.Fatalf("decision %d changed between calls: %+v vs %+v", i, first[i], second[i])
		}
	}
}

func TestPlannerRecordDecisionAppendsExternalVerdicts(t *testing.T) {
	p := NewPlanner(&traceAction{meta: ActionMetadata{Name: "Recon", Priority: 1}})
	p.RecordDecision(Decision{Action: "Chain: X", Verdict: DecisionSpawned})

	trace := p.Finish(NewKnowledge("https://target.test"))
	var sawSpawned bool
	for _, d := range trace {
		if d.Action == "Chain: X" && d.Verdict == DecisionSpawned {
			sawSpawned = true
		}
	}
	if !sawSpawned {
		t.Fatal("recorded spawned decision missing from final trace")
	}
}
