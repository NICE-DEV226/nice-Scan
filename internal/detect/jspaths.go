package detect

import (
	"regexp"
	"slices"
	"strings"
)

// JS path-literal extraction, shared by the hacker pipeline and the
// engine scanner: SPAs declare their API surface in JavaScript bundles,
// not in HTML. One extractor keeps the two callers from drifting — a
// literal the hacker feeds to probes must be the same literal the engine
// would have fed.
//
// Conservative by construction: only quoted literals that look like
// same-origin paths (leading '/', sane charset, bounded length). Build
// artifacts and template literals are filtered — they are not concrete
// URLs a probe could request.

const JSPathMax = 100

var (
	// Quoted string literal: "…" or '…' — JS bundles overwhelmingly use
	// these for route and API paths. Template literals are skipped on
	// purpose: a `…${x}…` path cannot be probed as a concrete URL anyway.
	rxJSString = regexp.MustCompile(`["']([^"']{2,200})["']`)
	// A plausible path: starts with /, no whitespace, URL-safe charset.
	// Query strings stay in the literal — "/api/pair?number=" is a real
	// endpoint declaration, and dropping the whole literal because of '?'
	// used to hide exactly the parameterized routes SPAs declare.
	rxJSPath = regexp.MustCompile(`^/[A-Za-z0-9/_.~\-{}%?&=+]+$`)
	// Build artifacts that are never API endpoints.
	rxJSAsset = regexp.MustCompile(`(?i)\.(js|css|map|png|jpe?g|svg|woff2?|ttf|ico|webp|json|xml|txt|pdf)(\?|$)`)
)

// ExtractScriptSources returns the src values of every <script src=…> tag
// in an HTML body, in order. One grammar for every caller: the engine's
// bundle fetcher and the exploit token harvester must see the same assets.
func ExtractScriptSources(html string) []string {
	var out []string
	for _, m := range rxScriptSrc.FindAllStringSubmatch(html, -1) {
		if src := strings.TrimSpace(m[1]); src != "" {
			out = append(out, src)
		}
	}
	return out
}

var rxScriptSrc = regexp.MustCompile(`(?i)<script[^>]+src=["']([^"']+)["']`)

// ExtractJSPaths returns deduplicated root-relative path literals found
// in a JavaScript body, in order of appearance, capped at JSPathMax.
// Callers resolve them against their own target/origin — this function
// knows nothing about hosts, which keeps it pure and testable.
func ExtractJSPaths(body string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, m := range rxJSString.FindAllStringSubmatch(body, -1) {
		lit := m[1]
		if !strings.HasPrefix(lit, "/") || !rxJSPath.MatchString(lit) {
			continue
		}
		if rxJSAsset.MatchString(lit) {
			continue
		}
		if seen[lit] {
			continue
		}
		seen[lit] = true
		out = append(out, lit)
		if len(out) >= JSPathMax {
			break
		}
	}
	return out
}

// ── RPC/concat API usage ──────────────────────────────────────────────
//
// Minified SPAs hide their real API surface behind helper functions:
//   fetch("/api/dash/" + action)          → path-segment concat
//   fetch("/api/admin", {action: action}) → RPC method names
// Neither yields a concrete "/api/dash/get-settings" literal, so
// ExtractJSPaths sees only the dead "/api/dash/" prefix. ExtractJSAPIUsage
// resolves the helper's call sites and reconstructs both surfaces.

const (
	jsHelperMax  = 30
	jsActionMax  = 100
	jsHelperSpan = 12000 // bytes scanned per helper body — helpers are small
)

var (
	// function NAME( / async function NAME( declarations.
	rxJSFunc = regexp.MustCompile(`(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(`)
	// A quoted path literal used as a fetch base, optionally concatenated.
	rxJSBaseLit = regexp.MustCompile("[\"'`](/[^\"'`]{1,160})[\"'`]\\s*\\+?")
	// {action: X} / action:X inside a request body marks RPC style.
	rxJSActionKey = regexp.MustCompile(`\baction\s*:`)
	// First string argument at a call site: NAME("literal"
	rxJSCallArg = func(name string) *regexp.Regexp {
		return regexp.MustCompile("\\b" + regexp.QuoteMeta(name) + "\\(\\s*[\"'`]([^\"'`]{1,80})[\"'`]")
	}
	// A plausible action/segment word — no spaces, no path separators.
	rxJSActionWord = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.\-]{0,60}$`)
)

// JSAPIUsage is the API surface reconstructed from helper call sites.
type JSAPIUsage struct {
	// Endpoints are concrete paths recovered from concat-style helpers
	// ("/api/dash/" + "get-settings" → "/api/dash/get-settings").
	Endpoints []string
	// RPC maps a base path to the action names its helper is called with
	// ({action: e} bodies) — method names, not URL paths.
	RPC map[string][]string
}

// ExtractJSAPIUsage finds fetch-helper functions whose bodies reference
// an /api/-style literal, then resolves their first-string-argument call
// sites. Pure and bounded: helpers and actions are capped, and a helper
// body is only scanned within jsHelperSpan bytes of its declaration.
func ExtractJSAPIUsage(body string) JSAPIUsage {
	var usage JSAPIUsage
	usage.RPC = map[string][]string{}

	helpers := 0
	for _, m := range rxJSFunc.FindAllStringSubmatchIndex(body, -1) {
		if helpers >= jsHelperMax {
			break
		}
		name := body[m[2]:m[3]]
		// Skip the parameter list (paren-matched — destructured defaults
		// carry braces), then take the '{' that opens the function body.
		start := m[1]
		paren := 1
		i := start
		for ; i < len(body) && paren > 0; i++ {
			switch body[i] {
			case '(':
				paren++
			case ')':
				paren--
			}
		}
		brace := strings.IndexByte(body[i:min(i+jsHelperSpan, len(body))], '{')
		if brace < 0 {
			continue
		}
		bodyStart := i + brace
		end := matchBrace(body, bodyStart)
		if end <= bodyStart {
			continue
		}
		fnBody := body[bodyStart:end]
		if !strings.Contains(fnBody, "fetch(") {
			continue
		}
		// First quoted path literal inside the helper is the API base.
		base := ""
		concat := false
		if bm := rxJSBaseLit.FindStringSubmatch(fnBody); bm != nil {
			base = bm[1]
			for _, q := range []string{`"` + base + `"`, `'` + base + `'`, "`" + base + "`"} {
				if i := strings.Index(fnBody, q); i >= 0 {
					after := i + len(q)
					for after < len(fnBody) && (fnBody[after] == ' ' || fnBody[after] == '\t' || fnBody[after] == '\n') {
						after++
					}
					if (after < len(fnBody) && fnBody[after] == '+') ||
						(i > 0 && fnBody[i-1] == '+') {
						concat = true
					}
					break
				}
			}
		}
		if base == "" || !strings.HasPrefix(base, "/") {
			continue
		}
		helpers++

		// Call sites: NAME("literal"
		for _, cm := range rxJSCallArg(name).FindAllStringSubmatch(body, -1) {
			word := cm[1]
			if !rxJSActionWord.MatchString(word) || strings.HasPrefix(word, "/") {
				continue
			}
			if concat {
				ep := strings.TrimSuffix(base, "/") + "/" + word
				if len(usage.Endpoints) < JSPathMax && !slices.Contains(usage.Endpoints, ep) {
					usage.Endpoints = append(usage.Endpoints, ep)
				}
			} else if rxJSActionKey.MatchString(fnBody) {
				acts := usage.RPC[base]
				if len(acts) < jsActionMax && !slices.Contains(acts, word) {
					usage.RPC[base] = append(acts, word)
				}
			}
		}
	}
	return usage
}

// matchBrace returns the index just past the '}' balancing the '{' at
// body[start]. Quoted strings are skipped so braces inside literals do
// not skew the count. Unbalanced input returns -1.
func matchBrace(body string, start int) int {
	depth := 0
	for i := start; i < len(body); i++ {
		switch body[i] {
		case '"', '\'':
			q := body[i]
			i++
			for i < len(body) && body[i] != q {
				if body[i] == '\\' {
					i++
				}
				i++
			}
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return -1
}
