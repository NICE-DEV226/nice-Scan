package hacker

import "testing"

func TestKnowledgeCoverageCountsOnlyAnsweredProbes(t *testing.T) {
	kb := NewKnowledge("https://target.test")

	kb.MarkProbed("path", "https://target.test/admin")
	kb.MarkProbed("path", "https://target.test/admin") // dedup: same key
	kb.MarkProbed("param", "https://target.test/?id=1")
	kb.MarkProbed("param", "https://target.test/?q=1")
	kb.MarkChecked("https://target.test/seen")

	kb.AddPage(Page{URL: "https://target.test/", BodyLen: 100})
	kb.AddEndpoint(Endpoint{Path: "https://target.test/api", Status: 200})
	kb.AddJSScript("https://target.test/app.js")

	c := kb.Coverage()
	if c.Pages != 1 || c.Endpoints != 1 || c.JSFiles != 1 {
		t.Fatalf("surface counts wrong: %+v", c)
	}
	if c.Paths != 1 {
		t.Fatalf("Paths = %d, want 1 (duplicate mark must dedup)", c.Paths)
	}
	if c.Params != 2 {
		t.Fatalf("Params = %d, want 2", c.Params)
	}
	if c.Checked != 1 {
		t.Fatalf("Checked = %d, want 1", c.Checked)
	}
}

func TestKnowledgeCoverageEmpty(t *testing.T) {
	c := NewKnowledge("https://target.test").Coverage()
	if c != (Coverage{}) {
		t.Fatalf("empty knowledge must report zero coverage, got %+v", c)
	}
}
