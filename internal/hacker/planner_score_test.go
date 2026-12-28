package hacker

import "testing"

func TestActionScoreWeakestLink(t *testing.T) {
	states := map[string]string{
		"has_a": OriginVerified,
		"has_b": OriginHint,
		"has_c": OriginObserved,
	}

	cases := []struct {
		name string
		reqs []string
		want float64
	}{
		{"no requires", nil, 1.0},
		{"all verified", []string{"has_a"}, 1.0},
		{"observed", []string{"has_c"}, 0.6},
		{"hint", []string{"has_b"}, 0.3},
		{"verified+hint caps at hint", []string{"has_a", "has_b"}, 0.3},
		{"verified+observed caps at observed", []string{"has_a", "has_c"}, 0.6},
	}
	for _, tc := range cases {
		got := actionScore(ActionMetadata{Requires: tc.reqs}, states)
		if got != tc.want {
			t.Errorf("%s: score = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestNextActionPrefersStrongerEvidence(t *testing.T) {
	kb := NewKnowledge("https://target.test")
	// has_api verified, has_login only observed: an action gated on the
	// verified capability must dispatch before the weaker one, whatever
	// the priority order says.
	kb.AddCapability(Capability{Name: "has_api", Origin: OriginVerified})
	kb.AddCapability(Capability{Name: "has_login", Origin: OriginObserved})

	weak := &traceAction{meta: ActionMetadata{
		Name: "WeakEvidence", Priority: 1, Requires: []string{"has_login"},
	}}
	strong := &traceAction{meta: ActionMetadata{
		Name: "StrongEvidence", Priority: 99, Requires: []string{"has_api"},
	}}

	p := NewPlanner(weak, strong)
	first := p.NextAction(kb)
	if first == nil || first.Metadata().Name != "StrongEvidence" {
		t.Fatalf("first dispatch = %v, want StrongEvidence (verified beats observed regardless of priority)", first)
	}

	second := p.NextAction(kb)
	if second == nil || second.Metadata().Name != "WeakEvidence" {
		t.Fatalf("second dispatch = %v, want WeakEvidence", second)
	}
}

func TestNextActionTieKeepsPriorityOrder(t *testing.T) {
	kb := NewKnowledge("https://target.test")
	kb.AddCapability(Capability{Name: "has_api", Origin: OriginVerified})
	kb.AddCapability(Capability{Name: "has_login", Origin: OriginVerified})

	early := &traceAction{meta: ActionMetadata{
		Name: "Early", Priority: 5, Requires: []string{"has_api"},
	}}
	late := &traceAction{meta: ActionMetadata{
		Name: "Late", Priority: 50, Requires: []string{"has_login"},
	}}

	p := NewPlanner(late, early)
	first := p.NextAction(kb)
	if first == nil || first.Metadata().Name != "Early" {
		t.Fatalf("tie must keep priority order: first = %v, want Early", first)
	}
}

func TestNextActionScoreRecordedInTrace(t *testing.T) {
	kb := NewKnowledge("https://target.test")
	kb.AddCapability(Capability{Name: "has_api", Origin: OriginObserved})

	p := NewPlanner(&traceAction{meta: ActionMetadata{
		Name: "ObservedProbe", Priority: 1, Requires: []string{"has_api"},
	}})
	if p.NextAction(kb) == nil {
		t.Fatal("action must dispatch")
	}
	trace := p.Finish(kb)
	if len(trace) != 1 || trace[0].Score != 0.6 {
		t.Fatalf("decision score = %+v, want 0.6 for observed evidence", trace)
	}
}
