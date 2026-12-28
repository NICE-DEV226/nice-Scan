package hacker

import (
	"strings"
	"testing"
)

func TestKnowledgeAddFindingDedupesByTypeAndName(t *testing.T) {
	kb := NewKnowledge("https://target.test")

	kb.AddFinding(Finding{Type: "xss", Name: "Reflected XSS", Evidence: "probe-a", Confidence: 0.5})
	kb.AddFinding(Finding{Type: "xss", Name: "Reflected XSS", Evidence: "probe-b", Confidence: 0.9})
	// Same headline, different class: must stay a separate record.
	kb.AddFinding(Finding{Type: "sqli", Name: "Reflected XSS", Evidence: "probe-c", Confidence: 0.4})

	got := kb.GetFindings()
	if len(got) != 2 {
		t.Fatalf("findings = %d, want 2 (duplicate type|name must merge)", len(got))
	}

	var xss *Finding
	for i := range got {
		if got[i].Type == "xss" {
			xss = &got[i]
		}
	}
	if xss == nil {
		t.Fatal("merged xss finding missing")
	}
	if xss.Confidence != 0.9 {
		t.Fatalf("confidence = %v, want max(0.5, 0.9)", xss.Confidence)
	}
	if !strings.Contains(xss.Evidence, "probe-a") || !strings.Contains(xss.Evidence, "probe-b") {
		t.Fatalf("evidence must accumulate both probes, got %q", xss.Evidence)
	}
}

func TestKnowledgeAddFindingDistinctNamesSurvive(t *testing.T) {
	kb := NewKnowledge("https://target.test")
	kb.AddFinding(Finding{Type: "endpoint", Name: "Endpoint: /admin (200)"})
	kb.AddFinding(Finding{Type: "endpoint", Name: "Endpoint: /api (200)"})
	if n := len(kb.GetFindings()); n != 2 {
		t.Fatalf("distinct findings collapsed: %d", n)
	}
}
