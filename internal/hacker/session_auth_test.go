package hacker

import "testing"

func TestAuthHeadersNilWhenAnonymous(t *testing.T) {
	kb := NewKnowledge("https://target.test")
	if h := kb.AuthHeaders(); h != nil {
		t.Fatalf("anonymous kb must not mint auth headers, got %v", h)
	}
	if h := kb.WithAuth(map[string]string{"X-Test": "1"}); h["Authorization"] != "" {
		t.Fatalf("anonymous kb must not inject Authorization, got %v", h)
	}
}

func TestWithAuthInjectsProvenJWT(t *testing.T) {
	kb := NewKnowledge("https://target.test")
	kb.Session.SetActiveJWT("tok123")

	h := kb.WithAuth(map[string]string{"X-Test": "1"})
	if h["Authorization"] != "Bearer tok123" {
		t.Fatalf("session headers must carry the proven JWT, got %v", h)
	}
	if h["X-Test"] != "1" {
		t.Fatalf("probe headers must be preserved, got %v", h)
	}

	// Session identity wins over a probe-supplied Authorization — a
	// revisit runs AS the captured identity, not as a forged one.
	h = kb.WithAuth(map[string]string{"Authorization": "Bearer forged"})
	if h["Authorization"] != "Bearer tok123" {
		t.Fatalf("proven identity must override probe headers, got %v", h)
	}
}
