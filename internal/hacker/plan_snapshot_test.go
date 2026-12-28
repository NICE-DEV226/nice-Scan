package hacker

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPlanSnapshotStates(t *testing.T) {
	kb := NewKnowledge("https://target.test")
	kb.AddCapability(Capability{Name: "has_pages", Origin: OriginVerified})

	done := &traceAction{meta: ActionMetadata{Name: "Done", Priority: 1}}
	pending := &traceAction{meta: ActionMetadata{
		Name: "Pending", Priority: 2, Requires: []string{"has_pages"},
	}}
	blocked := &traceAction{meta: ActionMetadata{
		Name: "Blocked", Priority: 3, Requires: []string{"has_jwt"},
	}}
	withheld := &traceAction{meta: ActionMetadata{
		Name: "Write", Priority: 4, Destructive: true,
	}}

	p := NewPlanner(done, pending, blocked, withheld)
	// One dispatch: "Done" runs; "Pending" stays runnable-but-undispatched.
	if p.NextAction(kb) == nil {
		t.Fatal("setup dispatch failed")
	}

	snap := p.Snapshot(kb)
	if snap.Version != "plan.v1" {
		t.Fatalf("version = %q, want plan.v1", snap.Version)
	}
	if snap.Target != "https://target.test" {
		t.Fatalf("target = %q", snap.Target)
	}

	states := map[string]PlanState{}
	for _, pa := range snap.Actions {
		states[pa.Name] = pa.State
	}
	want := map[string]PlanState{
		"Done":    PlanDone,
		"Pending": PlanPending,
		"Blocked": PlanBlocked,
		"Write":   PlanWithheld,
	}
	for name, w := range want {
		if states[name] != w {
			t.Errorf("%s state = %q, want %q", name, states[name], w)
		}
	}
}

func TestPlanSnapshotMarksRevisitPending(t *testing.T) {
	kb := NewKnowledge("https://target.test")
	kb.AddCapability(Capability{Name: "has_pages", Origin: OriginObserved})

	a := &traceAction{meta: ActionMetadata{
		Name: "PageProbe", Priority: 1,
		Requires:    []string{"has_pages"},
		Revisitable: true,
	}}
	p := NewPlanner(a)
	if p.NextAction(kb) == nil {
		t.Fatal("first dispatch must happen")
	}

	// Evidence upgrade makes the done action revisit-pending.
	kb.AddCapability(Capability{Name: "has_pages", Origin: OriginVerified})
	snap := p.Snapshot(kb)
	if len(snap.Actions) != 1 || snap.Actions[0].State != PlanRevisit {
		t.Fatalf("state = %+v, want revisit-pending", snap.Actions)
	}
}

func TestPlanSnapshotIsJSONSafeAndSecretFree(t *testing.T) {
	kb := NewKnowledge("https://target.test")
	kb.AddCapability(Capability{Name: "has_login", Origin: OriginVerified})
	kb.AddCredential(Credential{Username: "admin", Password: "hunter2"})
	kb.AddSecret("AKIAIOSFODNN7EXAMPLE")

	p := NewPlanner(&traceAction{meta: ActionMetadata{
		Name: "Probe", Priority: 1, Requires: []string{"has_login"},
	}})
	snap := p.Snapshot(kb)

	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, leak := range []string{"hunter2", "AKIAIOSFODNN7EXAMPLE", "admin"} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("snapshot leaks %q: %s", leak, raw)
		}
	}
}
