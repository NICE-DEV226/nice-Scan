package hacker

import (
	"context"
	"testing"
	"time"

	"github.com/NICE-DEV226/nice-Scan/internal/transport"
)

// findingAction returns one finding so the test can watch it stream.
type findingAction struct {
	meta ActionMetadata
}

func (a *findingAction) Metadata() ActionMetadata { return a.meta }

func (a *findingAction) Execute(context.Context, string, *Knowledge, *transport.Client) ActionResult {
	return ActionResult{Findings: []Finding{{
		Type: "xss_confirmed", Name: "Reflected XSS", Severity: SevHigh, Confidence: 0.9,
	}}}
}

// A registered sink must see the run's lifecycle: dispatch decisions,
// action start/done pairs, findings and coverage.
func TestEventSinkSeesLifecycle(t *testing.T) {
	var events []Event
	b := NewBrain("https://target.test", nil, &findingAction{
		meta: ActionMetadata{Name: "Stub", Description: "test", Priority: 1},
	})
	b.SetEventSink(func(e Event) { events = append(events, e) })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if r := b.Run(ctx); r == nil {
		t.Fatal("run produced no report")
	}

	var sawStart, sawDone, sawDecision, sawFinding, sawCoverage bool
	for _, e := range events {
		switch e.Kind {
		case EventActionStart:
			sawStart = true
			if e.Action != "Stub" {
				t.Errorf("action_start carried %q", e.Action)
			}
		case EventActionDone:
			sawDone = true
		case EventDecision:
			sawDecision = true
			if e.Decision == nil || e.Decision.Verdict != DecisionRan || e.Decision.Action != "Stub" {
				t.Errorf("decision event wrong: %+v", e.Decision)
			}
		case EventFinding:
			sawFinding = true
			if e.Finding == nil || e.Finding.Name != "Reflected XSS" {
				t.Errorf("finding event wrong: %+v", e.Finding)
			}
		case EventCoverage:
			sawCoverage = true
		}
	}
	for name, ok := range map[string]bool{
		"action_start": sawStart, "action_done": sawDone,
		"decision": sawDecision, "finding": sawFinding, "coverage": sawCoverage,
	} {
		if !ok {
			t.Errorf("missing event kind %s; got %v", name, events)
		}
	}
}

// A nil sink must leave the run untouched — observability is opt-in.
func TestNilEventSinkIsFree(t *testing.T) {
	b := NewBrain("https://target.test", nil, &traceAction{
		meta: ActionMetadata{Name: "Stub", Priority: 1},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if r := b.Run(ctx); r == nil {
		t.Fatal("run produced no report")
	}
}
