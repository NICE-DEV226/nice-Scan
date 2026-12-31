package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/NICE-DEV226/nice-Scan/internal/hacker"
)

func testView() hacker.AgentView {
	return hacker.AgentView{
		Version: "plan.v1",
		Target:  "https://target.test",
		Actions: []hacker.PlanAction{
			{Name: "Recon", State: hacker.PlanPending, Score: 1.0},
			{Name: "ReCheck", State: hacker.PlanRevisit, Score: 0.8},
			{Name: "Blocked", State: hacker.PlanBlocked},
			{Name: "Done", State: hacker.PlanDone},
		},
	}
}

// openAICompat serves the chat/completions dialect with a canned reply.
func openAICompat(t *testing.T, reply string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/chat/completions" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		if got := r.Header.Get("authorization"); !strings.HasPrefix(got, "Bearer ") {
			t.Errorf("auth header = %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{"message": map[string]string{"content": reply}},
			},
		})
	}))
}

func TestChooseReturnsRunnableName(t *testing.T) {
	srv := openAICompat(t, `{"action":"ReCheck","reason":"new evidence landed"}`)
	defer srv.Close()

	p := NewPlanner(&Config{
		Provider: "groq", BaseURL: srv.URL, APIKey: "test-key", Model: "m",
	})
	name, err := p.Choose(context.Background(), testView())
	if err != nil {
		t.Fatal(err)
	}
	if name != "ReCheck" {
		t.Fatalf("choose = %q, want ReCheck", name)
	}
}

func TestChooseRejectsNonRunnableName(t *testing.T) {
	// The model names a blocked action — twice, so the single retry also
	// fails and Choose surfaces the error for the deterministic fallback.
	srv := openAICompat(t, `{"action":"Blocked","reason":"hallucinated"}`)
	defer srv.Close()

	p := NewPlanner(&Config{Provider: "openai", BaseURL: srv.URL, APIKey: "k", Model: "m"})
	if _, err := p.Choose(context.Background(), testView()); err == nil {
		t.Fatal("non-runnable action must be rejected")
	}
}

func TestChooseToleratesProseWrappedJSON(t *testing.T) {
	srv := openAICompat(t, "Sure! Here is my pick:\n```json\n{\"action\": \"Recon\", \"reason\": \"widen coverage\"}\n```")
	defer srv.Close()

	p := NewPlanner(&Config{Provider: "openai", BaseURL: srv.URL, APIKey: "k", Model: "m"})
	name, err := p.Choose(context.Background(), testView())
	if err != nil {
		t.Fatal(err)
	}
	if name != "Recon" {
		t.Fatalf("choose = %q, want Recon", name)
	}
}

func TestChooseAnthropicDialect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		if got := r.Header.Get("x-api-key"); got != "ant-key" {
			t.Errorf("x-api-key = %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"content": []map[string]string{{"type": "text", "text": `{"action":"Recon","reason":"r"}`}},
		})
	}))
	defer srv.Close()

	p := NewPlanner(&Config{Provider: "anthropic", BaseURL: srv.URL, APIKey: "ant-key", Model: "claude"})
	name, err := p.Choose(context.Background(), testView())
	if err != nil {
		t.Fatal(err)
	}
	if name != "Recon" {
		t.Fatalf("choose = %q, want Recon", name)
	}
}

func TestChooseEmptyWhenNothingRunnable(t *testing.T) {
	p := NewPlanner(&Config{Provider: "openai", BaseURL: "http://unused", Model: "m"})
	view := hacker.AgentView{Actions: []hacker.PlanAction{
		{Name: "Done", State: hacker.PlanDone},
	}}
	name, err := p.Choose(context.Background(), view)
	if err != nil || name != "" {
		t.Fatalf("empty runnable set must yield empty choice, got %q err=%v", name, err)
	}
}

func TestResolveEnvSelection(t *testing.T) {
	t.Setenv("NICE_SCAN_AGENT", "1")
	t.Setenv("NICE_SCAN_AGENT_PROVIDER", "groq")
	t.Setenv("GROQ_API_KEY", "gsk_test")
	cfg, err := Resolve(false)
	if err != nil {
		t.Fatal(err)
	}
	if cfg == nil || cfg.Provider != "groq" || cfg.APIKey != "gsk_test" {
		t.Fatalf("resolve = %+v", cfg)
	}
	if !strings.Contains(cfg.BaseURL, "groq") {
		t.Fatalf("groq base URL = %q", cfg.BaseURL)
	}
}

func TestResolveDisabledByDefault(t *testing.T) {
	t.Setenv("NICE_SCAN_AGENT", "")
	cfg, err := Resolve(false)
	if err != nil || cfg != nil {
		t.Fatalf("no opt-in must yield nil config, got %+v err=%v", cfg, err)
	}
}

func TestParseChoiceRejectsGarbage(t *testing.T) {
	if _, err := parseChoice("no json here", []string{"Recon"}); err == nil {
		t.Fatal("prose without JSON must fail")
	}
	if _, err := parseChoice(`{"action":"Recon"}`, []string{"Other"}); err == nil {
		t.Fatal("name outside runnable set must fail")
	}
}

func ExamplePlanner_Choose() {
	// A runnable-only contract: the mock answers with the contract JSON.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"choices":[{"message":{"content":"{\"action\":\"Recon\"}"}}]}`)
	}))
	defer srv.Close()
	p := NewPlanner(&Config{Provider: "openai", BaseURL: srv.URL, Model: "m"})
	name, _ := p.Choose(context.Background(), testView())
	fmt.Println(name)
	// Output: Recon
}
