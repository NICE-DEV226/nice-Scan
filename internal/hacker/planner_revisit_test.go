package hacker

import "testing"

func TestRevisitRequiresEvidenceUpgrade(t *testing.T) {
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
	// Nothing changed: the action must NOT re-dispatch.
	if got := p.NextAction(kb); got != nil {
		t.Fatalf("re-dispatch without evidence change: %v", got)
	}

	// Evidence upgrade: has_pages observed → verified.
	kb.AddCapability(Capability{Name: "has_pages", Origin: OriginVerified})
	second := p.NextAction(kb)
	if second == nil {
		t.Fatal("origin upgrade must re-open a Revisitable action")
	}

	// Bounded: even with further evidence movement, only ONE revisit.
	kb.AddCredential(Credential{Username: "u", Password: "p"})
	if got := p.NextAction(kb); got != nil {
		t.Fatalf("second revisit must be refused, got %v", got)
	}

	trace := p.Finish(kb)
	var revisits int
	for _, d := range trace {
		if d.Verdict == DecisionRan && d.Revisit {
			revisits++
		}
	}
	if revisits != 1 {
		t.Fatalf("trace must show exactly one revisit, got %d", revisits)
	}
}

func TestRevisitTriggersOnNewCredential(t *testing.T) {
	kb := NewKnowledge("https://target.test")

	a := &traceAction{meta: ActionMetadata{
		Name: "SessionProbe", Priority: 1, Revisitable: true,
	}}
	p := NewPlanner(a)

	if p.NextAction(kb) == nil {
		t.Fatal("first dispatch must happen")
	}
	if got := p.NextAction(kb); got != nil {
		t.Fatalf("no evidence change → no revisit, got %v", got)
	}

	kb.AddSession(SessionToken{Token: "tok", Valid: true})
	if got := p.NextAction(kb); got == nil {
		t.Fatal("a captured session must re-open a Revisitable action")
	}
}

func TestRevisitTriggersOnProvenSession(t *testing.T) {
	kb := NewKnowledge("https://target.test")

	a := &traceAction{meta: ActionMetadata{
		Name: "SessionProbe", Priority: 1, Revisitable: true,
	}}
	p := NewPlanner(a)

	if p.NextAction(kb) == nil {
		t.Fatal("first dispatch must happen")
	}
	if got := p.NextAction(kb); got != nil {
		t.Fatalf("anonymous run must not revisit, got %v", got)
	}

	// A validated JWT lands in the SessionManager — the armed signal.
	kb.Session.SetActiveJWT("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig")
	if got := p.NextAction(kb); got == nil {
		t.Fatal("proven session identity must re-open a Revisitable action")
	}
}

func TestHintAuthDoesNotArmRevisit(t *testing.T) {
	kb := NewKnowledge("https://target.test")
	kb.AddCapability(Capability{Name: "has_token", Origin: OriginHint})

	a := &traceAction{meta: ActionMetadata{
		Name: "SessionProbe", Priority: 1, Revisitable: true,
	}}
	p := NewPlanner(a)

	if p.NextAction(kb) == nil {
		t.Fatal("first dispatch must happen")
	}
	if got := p.NextAction(kb); got != nil {
		t.Fatalf("hint-grade auth must not trigger revisit, got %v", got)
	}
}

func TestNonRevisitableNeverReplays(t *testing.T) {
	kb := NewKnowledge("https://target.test")
	a := &traceAction{meta: ActionMetadata{Name: "Once", Priority: 1}}
	p := NewPlanner(a)

	if p.NextAction(kb) == nil {
		t.Fatal("first dispatch must happen")
	}
	kb.AddCapability(Capability{Name: "has_pages", Origin: OriginVerified})
	kb.AddCredential(Credential{Username: "u", Password: "p"})
	if got := p.NextAction(kb); got != nil {
		t.Fatalf("non-Revisitable action replayed: %v", got)
	}
}

func TestDestructiveNeverRevisits(t *testing.T) {
	kb := NewKnowledge("https://target.test")
	kb.AddCapability(Capability{Name: "has_login", Origin: OriginVerified})

	a := &traceAction{meta: ActionMetadata{
		Name: "WriteProbe", Priority: 1,
		Requires:    []string{"has_login"},
		Destructive: true,
		Revisitable: true, // even if mislabelled, consent covers one pass
	}}
	p := NewPlanner(a)
	p.AllowDestructive(true)

	if p.NextAction(kb) == nil {
		t.Fatal("first dispatch must happen")
	}
	kb.AddCredential(Credential{Username: "u", Password: "p"})
	if got := p.NextAction(kb); got != nil {
		t.Fatalf("destructive action must never revisit, got %v", got)
	}
}
