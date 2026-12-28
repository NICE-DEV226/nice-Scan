// Package agent is the LLM planner backend: it turns the sanitized
// AgentView into one action NAME per dispatch. It holds no transport
// client for the target, produces no requests, and its answer is
// re-validated by the planner's Claim — a hallucinated or hostile reply
// degrades to deterministic order, never to an out-of-plan dispatch.
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/NICE-DEV226/nice-Scan/internal/hacker"
)

// callTimeout bounds one model round-trip. The run's own context still
// applies — this only stops a hung provider from eating the engagement.
const callTimeout = 25 * time.Second

// maxListed bounds how much of the view enters the prompt: findings and
// decisions are evidence for the model, not an archive dump.
const (
	maxFindings  = 20
	maxDecisions = 20
)

// provider describes one chat-completions dialect. OpenAI-compatible
// covers OpenAI, Groq, Ollama, OpenRouter and friends — one wire format,
// different base URL and key.
type provider struct {
	name    string
	baseURL string
	apiKey  string
	model   string
	// anthropic uses the /v1/messages shape instead of chat/completions.
	anthropic bool
}

// Config is one resolved backend: which provider, where, with which key.
type Config struct {
	Provider string
	BaseURL  string
	APIKey   string
	Model    string
}

// Resolve builds the backend config. enabled is the --agent flag;
// NICE_SCAN_AGENT=1 is the env equivalent for non-CLI callers. It
// returns (nil, nil) when nobody asked for an agent — the caller
// installs nothing and the run stays fully deterministic.
//
//	NICE_SCAN_AGENT=1            opt in (same as --agent)
//	NICE_SCAN_AGENT_PROVIDER=…   openai|groq|ollama|anthropic|auto
//	NICE_SCAN_AGENT_MODEL=…      override the provider default
//	NICE_SCAN_AGENT_BASE_URL=…   override (local proxies, mirrors)
//	OPENAI_API_KEY / GROQ_API_KEY / ANTHROPIC_API_KEY / OLLAMA_API_KEY
func Resolve(enabled bool) (*Config, error) {
	env := strings.TrimSpace(os.Getenv("NICE_SCAN_AGENT"))
	on := enabled || (env != "" && env != "0" && !strings.EqualFold(env, "false"))
	if !on {
		return nil, nil
	}
	return resolveProvider(os.Getenv("NICE_SCAN_AGENT_PROVIDER"))
}

func resolveProvider(want string) (*Config, error) {
	want = strings.ToLower(strings.TrimSpace(want))
	if want == "" {
		want = "auto"
	}

	candidates := []provider{
		{name: "openai", baseURL: "https://api.openai.com/v1", model: "gpt-4o-mini", apiKey: os.Getenv("OPENAI_API_KEY")},
		{name: "groq", baseURL: "https://api.groq.com/openai/v1", model: "openai/gpt-oss-120b", apiKey: os.Getenv("GROQ_API_KEY")},
		{name: "ollama", baseURL: envOr("OLLAMA_BASE_URL", "http://localhost:11434/v1"), model: "llama3.1", apiKey: os.Getenv("OLLAMA_API_KEY")},
		{name: "anthropic", baseURL: "https://api.anthropic.com", model: "claude-3-5-haiku-20241022", apiKey: os.Getenv("ANTHROPIC_API_KEY"), anthropic: true},
	}

	pick := func(p provider) *Config {
		cfg := &Config{
			Provider: p.name,
			BaseURL:  strings.TrimRight(envOr("NICE_SCAN_AGENT_BASE_URL", p.baseURL), "/"),
			APIKey:   p.apiKey,
			Model:    envOr("NICE_SCAN_AGENT_MODEL", p.model),
		}
		return cfg
	}

	if want != "auto" {
		for _, p := range candidates {
			if p.name == want {
				return pick(p), nil
			}
		}
		return nil, fmt.Errorf("agent: unknown provider %q (openai|groq|ollama|anthropic|auto)", want)
	}
	// auto: first provider with credentials wins; ollama needs none and is
	// the local default when nothing else is configured.
	for _, p := range candidates {
		if p.apiKey != "" {
			return pick(p), nil
		}
	}
	for _, p := range candidates {
		if p.name == "ollama" {
			return pick(p), nil
		}
	}
	return nil, fmt.Errorf("agent: no provider configured (set an API key or run ollama)")
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

// Planner is a Chooser backed by a chat model.
type Planner struct {
	cfg    Config
	client *http.Client
}

// NewPlanner builds a Chooser from resolved config. A nil config means
// "no backend" — callers should not construct one in that case.
func NewPlanner(cfg *Config) *Planner {
	return &Planner{
		cfg:    *cfg,
		client: &http.Client{Timeout: callTimeout},
	}
}

// Choose asks the model for the next action name. The answer is
// validated twice: JSON shape first, then membership in the runnable
// set — anything else is an error and the planner falls back.
func (p *Planner) Choose(ctx context.Context, view hacker.AgentView) (string, error) {
	runnable := runnableNames(view)
	if len(runnable) == 0 {
		return "", nil
	}

	prompt, err := buildPrompt(view, runnable)
	if err != nil {
		return "", err
	}

	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		text, err := p.complete(ctx, prompt)
		if err != nil {
			lastErr = err
			continue
		}
		name, err := parseChoice(text, runnable)
		if err != nil {
			lastErr = err
			continue
		}
		return name, nil
	}
	return "", lastErr
}

// runnableNames lists the actions the planner would accept right now:
// pending first runs and revisit-pending second passes. Blocked,
// withheld and done names are not offered to the model at all.
func runnableNames(view hacker.AgentView) []string {
	var out []string
	for _, a := range view.Actions {
		if a.State == hacker.PlanPending || a.State == hacker.PlanRevisit {
			out = append(out, a.Name)
		}
	}
	return out
}

const systemPrompt = `You are the planning backend of nice-Scan, an authorized security scanner.
Pick the SINGLE next action from the runnable list. Reply with ONLY a JSON object:
{"action": "<exact action name>", "reason": "<one sentence>"}

Rules:
- Choose only names from the runnable list, character for character.
- Prefer actions whose requirements rest on the strongest evidence (verified > observed > hint).
- A revisit-pending action deserves its second pass when new evidence landed since it ran.
- Destructive actions appear in the list only when the operator consented.
- When evidence is thin everywhere, prefer reconnaissance that widens coverage.
- Never invent action names, parameters, URLs or techniques.`

func buildPrompt(view hacker.AgentView, runnable []string) (string, error) {
	// Bound the payload: the model needs the decision surface, not the
	// whole engagement archive.
	v := view
	if len(v.Findings) > maxFindings {
		v.Findings = v.Findings[:maxFindings]
	}
	if len(v.Decisions) > maxDecisions {
		v.Decisions = v.Decisions[len(v.Decisions)-maxDecisions:]
	}
	v.Actions = nil
	for _, a := range view.Actions {
		if a.State == hacker.PlanPending || a.State == hacker.PlanRevisit {
			v.Actions = append(v.Actions, a)
		}
	}

	state, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("agent: cannot serialize view: %w", err)
	}
	menu, _ := json.Marshal(runnable)
	return fmt.Sprintf(
		"Runnable actions: %s\n\nScanner state (JSON):\n%s\n\nWhich action runs next?",
		menu, state), nil
}

// parseChoice extracts {"action": name} from the model's reply. Models
// routinely wrap JSON in prose or code fences, so the first balanced
// object wins; the name must be an exact runnable match.
func parseChoice(text string, runnable []string) (string, error) {
	trimmed := strings.TrimSpace(text)
	// Tolerate ```json fences.
	if i := strings.Index(trimmed, "```"); i >= 0 {
		if j := strings.Index(trimmed[i+3:], "```"); j >= 0 {
			trimmed = strings.TrimSpace(trimmed[i+3 : i+3+j])
			trimmed = strings.TrimPrefix(trimmed, "json")
			trimmed = strings.TrimSpace(trimmed)
		}
	}

	var reply struct {
		Action string `json:"action"`
	}
	start := strings.Index(trimmed, "{")
	end := strings.LastIndex(trimmed, "}")
	if start < 0 || end <= start {
		return "", fmt.Errorf("agent: reply carries no JSON object: %.120q", text)
	}
	if err := json.Unmarshal([]byte(trimmed[start:end+1]), &reply); err != nil {
		return "", fmt.Errorf("agent: reply is not the contract JSON: %w", err)
	}
	name := strings.TrimSpace(reply.Action)
	for _, r := range runnable {
		if name == r {
			return name, nil
		}
	}
	return "", fmt.Errorf("agent: %q is not a runnable action", name)
}

// complete performs one chat round-trip in the provider's dialect.
func (p *Planner) complete(ctx context.Context, prompt string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()

	var body []byte
	var endpoint string
	var headers map[string]string

	if p.cfg.Provider == "anthropic" {
		endpoint = p.cfg.BaseURL + "/v1/messages"
		headers = map[string]string{
			"x-api-key":         p.cfg.APIKey,
			"anthropic-version": "2023-06-01",
			"content-type":      "application/json",
		}
		payload := map[string]any{
			"model":      p.cfg.Model,
			"max_tokens": 300,
			"system":     systemPrompt,
			"messages":   []map[string]string{{"role": "user", "content": prompt}},
		}
		body, _ = json.Marshal(payload)
	} else {
		endpoint = p.cfg.BaseURL + "/chat/completions"
		headers = map[string]string{
			"content-type":  "application/json",
			"authorization": "Bearer " + p.cfg.APIKey,
		}
		payload := map[string]any{
			"model":       p.cfg.Model,
			"temperature": 0,
			"messages": []map[string]string{
				{"role": "system", "content": systemPrompt},
				{"role": "user", "content": prompt},
			},
		}
		body, _ = json.Marshal(payload)
	}

	req, err := http.NewRequestWithContext(cctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("agent: %s request failed: %w", p.cfg.Provider, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("agent: %s returned %d: %.200s", p.cfg.Provider, resp.StatusCode, raw)
	}

	if p.cfg.Provider == "anthropic" {
		var out struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		}
		if err := json.Unmarshal(raw, &out); err != nil || len(out.Content) == 0 {
			return "", fmt.Errorf("agent: anthropic reply not understood")
		}
		return out.Content[0].Text, nil
	}

	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Choices) == 0 {
		return "", fmt.Errorf("agent: chat reply not understood")
	}
	return out.Choices[0].Message.Content, nil
}
