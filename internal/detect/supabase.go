package detect

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"
)

// Supabase surface extraction.
//
// A Supabase-backed app ships its project URL and anon key inside the
// client bundle by design — the anon role is meant to be public, and the
// security boundary is supposed to be Row Level Security. That makes the
// bundle the perfect recon source: it names the backend host, the API
// gateway paths (/rest/v1, /auth/v1, /functions/v1), the tables the app
// touches (.from("...")), the RPCs it calls (.rpc("...")) and the edge
// functions it invokes. Everything ExtractSupabaseRefs returns is literal
// evidence read off the target's own code — never a guess.
//
// What is NOT extracted on purpose: service_role JWTs. A service key in a
// bundle is a different, louder finding that the generic secret analyzers
// already own; folding it into a "backend ref" would bury it.

// SupabaseRef is one discovered backend: the project base URL plus every
// API surface literal the same text declared for it.
type SupabaseRef struct {
	// ProjectURL is the https://<ref>.supabase.co origin, no trailing slash.
	ProjectURL string
	// AnonKey is the publishable credential the client sends as `apikey`:
	// either a legacy anon JWT or an sb_publishable_ key. Empty when the
	// bundle referenced the project without shipping a key.
	AnonKey string
	// KeyRole is the JWT role claim when AnonKey decoded ("anon",
	// "authenticated"); empty for publishable keys and undecodable JWTs.
	KeyRole string
	// Functions are edge-function names seen at /functions/v1/<name>.
	Functions []string
	// Tables are table names seen at .from("<name>") or /rest/v1/<name>.
	Tables []string
	// RPCs are function names seen at .rpc("<name>") or /rest/v1/rpc/<name>.
	RPCs []string
}

var (
	rxSupabaseURL  = regexp.MustCompile(`https://[a-z0-9][a-z0-9-]{1,62}\.supabase\.co`)
	rxJWT          = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)
	rxPublishable  = regexp.MustCompile(`sb_publishable_[A-Za-z0-9_-]{8,}`)
	rxFunctionPath = regexp.MustCompile(`functions/v1/([A-Za-z0-9_-]{2,64})`)
	rxRPCPath      = regexp.MustCompile(`rest/v1/rpc/([A-Za-z0-9_]{2,64})`)
	rxFromCall     = regexp.MustCompile(`\.from\(\s*["'\x60]([A-Za-z0-9_]{2,64})["'\x60]`)
	rxRPCCall      = regexp.MustCompile(`\.rpc\(\s*["'\x60]([A-Za-z0-9_]{2,64})["'\x60]`)
	rxTablePath    = regexp.MustCompile(`rest/v1/([A-Za-z0-9_]{2,64})`)
)

// jwtRole decodes a JWT payload segment and returns its "role" claim.
// Malformed input returns "" — a key that does not decode is still a key,
// just an unclassified one.
func jwtRole(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Role string `json:"role"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return ""
	}
	return claims.Role
}

// pushUniq appends v to dst when not already present (case-sensitive —
// Postgres identifiers are).
func pushUniq(dst []string, v string) []string {
	for _, x := range dst {
		if x == v {
			return dst
		}
	}
	return append(dst, v)
}

// ExtractSupabaseRefs mines one blob of client-side text (HTML, JS bundle,
// APK strings dump) for Supabase backend references. Returns one ref per
// distinct project URL found; surface literals attach to every ref in the
// blob, which is correct for the overwhelmingly common one-project app and
// harmlessly over-broad for the rare multi-project bundle.
func ExtractSupabaseRefs(text string) []SupabaseRef {
	urls := rxSupabaseURL.FindAllString(text, -1)
	if len(urls) == 0 {
		return nil
	}

	var anonKey, keyRole string
	for _, m := range rxPublishable.FindAllString(text, -1) {
		anonKey = m
		keyRole = "publishable"
		break
	}
	for _, m := range rxJWT.FindAllString(text, -1) {
		role := jwtRole(m)
		// service_role keys are deliberately skipped: they are credential
		// leaks owned by the secret analyzers, not "backend references".
		if role == "service_role" {
			continue
		}
		if anonKey == "" || (role == "anon" && keyRole != "anon") {
			anonKey, keyRole = m, role
		}
	}

	var functions, tables, rpcs []string
	for _, m := range rxFunctionPath.FindAllStringSubmatch(text, -1) {
		functions = pushUniq(functions, m[1])
	}
	for _, m := range rxFromCall.FindAllStringSubmatch(text, -1) {
		tables = pushUniq(tables, m[1])
	}
	for _, m := range rxRPCCall.FindAllStringSubmatch(text, -1) {
		rpcs = pushUniq(rpcs, m[1])
	}
	for _, m := range rxRPCPath.FindAllStringSubmatch(text, -1) {
		rpcs = pushUniq(rpcs, m[1])
	}
	for _, m := range rxTablePath.FindAllStringSubmatch(text, -1) {
		name := m[1]
		if name == "rpc" {
			continue
		}
		tables = pushUniq(tables, name)
	}

	seen := map[string]bool{}
	var out []SupabaseRef
	for _, u := range urls {
		u = strings.TrimRight(u, "/")
		if seen[u] {
			continue
		}
		seen[u] = true
		out = append(out, SupabaseRef{
			ProjectURL: u,
			AnonKey:    anonKey,
			KeyRole:    keyRole,
			Functions:  functions,
			Tables:     tables,
			RPCs:       rpcs,
		})
	}
	return out
}
