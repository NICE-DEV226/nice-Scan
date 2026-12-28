package hacker

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestAgentViewNeverCarriesSecrets(t *testing.T) {
	kb := NewKnowledge("https://target.test")
	kb.AddCapability(Capability{Name: "has_login", Origin: OriginVerified})
	kb.AddCredential(Credential{Username: "admin", Password: "Sup3rSecret!", Valid: true})
	kb.Session.SetActiveJWT("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U")
	kb.AddFinding(Finding{
		Type:     "exposure",
		Name:     "Leaked token ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456 in config",
		Severity: SevHigh,
	})

	p := NewPlanner(&traceAction{meta: ActionMetadata{Name: "Probe", Priority: 1}})
	view := p.AgentView(kb)

	raw, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{
		"Sup3rSecret!", "admin", // credential material
		"eyJhbGciOiJIUzI1NiJ9",                 // JWT
		"ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456", // finding-carried token
	} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("AgentView leaked %q:\n%s", secret, raw)
		}
	}
	// Structure must still be there: the decider needs the menu.
	if len(view.Actions) != 1 || view.Actions[0].Name != "Probe" {
		t.Fatalf("plan actions missing from view: %+v", view.Actions)
	}
	var sawLogin bool
	for _, c := range view.Capabilities {
		if c.Name == "has_login" && c.Origin == OriginVerified {
			sawLogin = true
		}
	}
	if !sawLogin {
		t.Fatalf("verified capability missing from view: %+v", view.Capabilities)
	}
}

func TestClaimDispatchesOnlyEligibleActions(t *testing.T) {
	kb := NewKnowledge("https://target.test")

	ok := &traceAction{meta: ActionMetadata{Name: "Runnable", Priority: 1}}
	blocked := &traceAction{meta: ActionMetadata{
		Name: "NeedsEvidence", Priority: 2, Requires: []string{"has_login"},
	}}
	destructive := &traceAction{meta: ActionMetadata{
		Name: "WriteOp", Priority: 3, Destructive: true,
	}}
	p := NewPlanner(ok, blocked, destructive)

	// Unknown name: refused.
	if got := p.Claim("NoSuchAction", kb); got != nil {
		t.Fatalf("unknown action must not dispatch, got %v", got)
	}
	// Blocked requirements: refused.
	if got := p.Claim("NeedsEvidence", kb); got != nil {
		t.Fatalf("blocked action must not dispatch, got %v", got)
	}
	// Destructive without consent: refused.
	if got := p.Claim("WriteOp", kb); got != nil {
		t.Fatalf("destructive action must not dispatch without consent, got %v", got)
	}
	// The runnable one: dispatched, traced as chooser backend.
	if got := p.Claim("Runnable", kb); got == nil {
		t.Fatal("eligible action must dispatch")
	}
	// Done and not revisitable: refused a second time.
	if got := p.Claim("Runnable", kb); got != nil {
		t.Fatalf("done action must not redispatch, got %v", got)
	}

	trace := p.Finish(kb)
	var ran *Decision
	for i := range trace {
		if trace[i].Verdict == DecisionRan {
			ran = &trace[i]
		}
	}
	if ran == nil || ran.Backend != "chooser" {
		t.Fatalf("chooser dispatch must be traced, got %+v", ran)
	}
}

func TestClaimRespectsDestructiveConsent(t *testing.T) {
	kb := NewKnowledge("https://target.test")
	destructive := &traceAction{meta: ActionMetadata{
		Name: "WriteOp", Priority: 1, Destructive: true,
	}}
	p := NewPlanner(destructive)
	p.AllowDestructive(true)

	if got := p.Claim("WriteOp", kb); got == nil {
		t.Fatal("consented destructive action must dispatch")
	}
}

func TestBrainChooserOverridesOrderWithFallback(t *testing.T) {
	first := &traceAction{meta: ActionMetadata{Name: "First", Priority: 1}}
	second := &traceAction{meta: ActionMetadata{Name: "Second", Priority: 2}}

	// Chooser names "Second": it must dispatch before "First".
	brain := NewBrain("https://target.test", nil, first, second)
	brain.SetChooser(func(context.Context, AgentView) (string, error) {
		return "Second", nil
	})
	if got := brain.nextAction(context.Background()); got.Metadata().Name != "Second" {
		t.Fatalf("chooser pick must win, got %s", got.Metadata().Name)
	}

	// Chooser names garbage: deterministic order resumes.
	brain2 := NewBrain("https://target.test", nil, first, second)
	brain2.SetChooser(func(context.Context, AgentView) (string, error) {
		return "NotAnAction", nil
	})
	if got := brain2.nextAction(context.Background()); got.Metadata().Name != "First" {
		t.Fatalf("invalid claim must fall back to planner order, got %s", got.Metadata().Name)
	}

	// Chooser errors: deterministic order resumes.
	brain3 := NewBrain("https://target.test", nil, first, second)
	brain3.SetChooser(func(context.Context, AgentView) (string, error) {
		return "", context.DeadlineExceeded
	})
	if got := brain3.nextAction(context.Background()); got.Metadata().Name != "First" {
		t.Fatalf("chooser error must fall back to planner order, got %s", got.Metadata().Name)
	}
}
