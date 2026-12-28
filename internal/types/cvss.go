package types

import (
	"math"
	"strings"
)

// CVSS 3.1 base scoring for findings.
//
// A pentest report without a CVSS vector is a list of opinions; with one
// it is a prioritization a client can act on. The mapping is deliberately
// conservative: vectors describe the vulnerability CLASS, derived from
// the finding type — never inflated by confidence, and findings whose
// class has no honest vector (missing headers, info notes) get none
// rather than a fabricated score.

// CVSSScore is one finding's base metric assessment.
type CVSSScore struct {
	Vector string  `json:"vector"`
	Score  float64 `json:"score"`
}

// cvssMetrics are the base metric weights of the CVSS 3.1 spec.
type cvssMetrics struct {
	av, ac, pr, ui float64
	scopeChanged   bool
	c, i, a        float64 // CIA impacts: 0.22 low, 0.56 high, 0 none
}

func (m cvssMetrics) exploitability() float64 {
	return 8.22 * m.av * m.ac * m.pr * m.ui
}

func (m cvssMetrics) impact() float64 {
	iss := 1 - (1-m.c)*(1-m.i)*(1-m.a)
	if m.scopeChanged {
		return 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	return 6.42 * iss
}

// roundup is the spec's ceiling-to-one-decimal rule.
func cvssRoundup(x float64) float64 {
	return math.Ceil(x*10) / 10
}

func (m cvssMetrics) score() float64 {
	impact := m.impact()
	if impact <= 0 {
		return 0
	}
	expl := m.exploitability()
	if m.scopeChanged {
		return cvssRoundup(math.Min(1.08*(impact+expl), 10))
	}
	return cvssRoundup(math.Min(impact+expl, 10))
}

// Metric weight tables (CVSS 3.1 spec section 7).
const (
	avNetwork  = 0.85
	avAdjacent = 0.62
	avLocal    = 0.55
	avPhysical = 0.2
	acLow      = 0.77
	acHigh     = 0.44
	prNone     = 0.85
	prLowU     = 0.62 // PR:L, scope unchanged
	prHighU    = 0.27 // PR:H, scope unchanged
	prLowC     = 0.68 // PR:L, scope changed
	prHighC    = 0.5  // PR:H, scope changed
	uiNone     = 0.85
	uiRequired = 0.62
	impactNone = 0
	impactLow  = 0.22
	impactHigh = 0.56
)

// cvssVector parses the canonical "AV:x/AC:x/PR:x/UI:x/S:x/C:x/I:x/A:x"
// form into metrics. Unknown or malformed vectors score nothing — a
// typo must never mint a severity.
func cvssVector(v string) (cvssMetrics, bool) {
	var m cvssMetrics
	m.c, m.i, m.a = impactNone, impactNone, impactNone
	seen := map[string]bool{}
	for _, kv := range splitSlash(v) {
		// Metrics are "KEY:V" where KEY is one or two letters — the
		// colon must sit exactly two bytes from the end.
		idx := strings.IndexByte(kv, ':')
		if idx < 1 || idx != len(kv)-2 {
			return m, false
		}
		k, val := kv[:idx], string(kv[idx+1])
		if seen[k] {
			return m, false
		}
		seen[k] = true
		switch k {
		case "AV":
			switch val {
			case "N":
				m.av = avNetwork
			case "A":
				m.av = avAdjacent
			case "L":
				m.av = avLocal
			case "P":
				m.av = avPhysical
			default:
				return m, false
			}
		case "AC":
			switch val {
			case "L":
				m.ac = acLow
			case "H":
				m.ac = acHigh
			default:
				return m, false
			}
		case "PR":
			switch val {
			case "N":
				m.pr = prNone
			case "L":
				m.pr = prLowU
			case "H":
				m.pr = prHighU
			default:
				return m, false
			}
		case "UI":
			switch val {
			case "N":
				m.ui = uiNone
			case "R":
				m.ui = uiRequired
			default:
				return m, false
			}
		case "S":
			switch val {
			case "U":
				m.scopeChanged = false
			case "C":
				m.scopeChanged = true
				// Scope change re-weights PR (spec: PR:L→0.68, PR:H→0.50).
				if m.pr == prLowU {
					m.pr = prLowC
				} else if m.pr == prHighU {
					m.pr = prHighC
				}
			default:
				return m, false
			}
		case "C", "I", "A":
			switch val {
			case "N":
				// already zero
			case "L":
				setImpact(&m, k, impactLow)
			case "H":
				setImpact(&m, k, impactHigh)
			default:
				return m, false
			}
		default:
			return m, false
		}
	}
	// A base vector is only complete with all eight metrics — a partial
	// vector is malformed input, not a low score.
	for _, req := range []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"} {
		if !seen[req] {
			return m, false
		}
	}
	return m, true
}

func setImpact(m *cvssMetrics, k string, v float64) {
	switch k {
	case "C":
		m.c = v
	case "I":
		m.i = v
	case "A":
		m.a = v
	}
}

func splitSlash(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '/' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

// findingVectors maps a finding's class to its canonical CVSS 3.1 base
// vector. The classes mirror what the detectors actually prove:
// unauthenticated remote injection gets the full network vector, anything
// needing a session or user interaction gets PR/UI accordingly, and
// classes without a vulnerability shape (headers, recon notes) are absent.
var findingVectors = map[string]string{
	// Injection classes — network-reachable, no privileges needed.
	"sqli":                            "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	"sqli_boolean":                    "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
	"sqli_error_surfaces":             "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
	"sqli_time":                       "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
	"xss_confirmed":                   "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
	"xss_poc":                         "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
	"lfi_confirmed":                   "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
	"lfi_file_read":                   "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
	"cmd_injection":                   "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	"cmd_injection_suspect":           "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
	"rce_confirmed":                   "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	"webshell_deployed":               "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	"upload_confirmed":                "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	"jwt_forged_none":                 "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	"jwt_secret_verified":             "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
	"host_header_reflection":          "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
	"open_redirect":                   "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
	"form_credentials_foreign_origin": "AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N",
	"form_password_in_get":            "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",

	// Access-control classes — a session is typically required.
	"auth_dashboard":         "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
	"login_valid":            "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
	"login_discovered_valid": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
	"login_no_rate_limit":    "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",

	// Exposure classes.
	"exposure":           "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
	"source_map_exposed": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
	"directory_listing":  "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
	"s3_public":          "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
	"s3_listing":         "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
	"subdomain":          "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	"secret_hint":        "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",

	// Transport classes.
	"tls_legacy_version":      "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	"tls_weak_signature":      "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	"tls_certificate_expired": "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
	"cors":                    "AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N",
}

// typePrefixes covers finding types that share a class verdict but carry
// suffix variants (sqli_error_surfaces vs sqli_boolean…). Exact map keys
// win; prefixes are the fallback so a new sqli_* detector inherits the
// injection vector instead of scoring nothing.
var typePrefixes = []struct {
	prefix string
	vector string
}{
	{"sqli_", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"},
	{"xss_", "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"},
	{"lfi_", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
	{"cmd_", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
	{"tls_", "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"},
	{"jwt_", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"},
	{"graphql_", "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"},
}

// genericVectors covers the engine's bucket types: every engine finding
// shares one of eight FindingType constants, so the subtype lives in the
// name. These entries are consulted only when no exact type key matched.
var genericNameVectors = []struct {
	typ    FindingType
	needle string
	vector string
}{
	{FindingMisconfig, "BOLA", "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"},
	{FindingMisconfig, "Business parameter", "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N"},
	{FindingSubdomain, "takeover", "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N"},
	{FindingTLS, "1.0", "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"},
	{FindingTLS, "1.1", "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"},
	{FindingSecret, "", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
}

// CVSSFor returns the finding's base score, or nil when its class has no
// honest vector. Consumers must treat nil as "not scored", never as 0.0.
func CVSSFor(f Finding) *CVSSScore {
	vector, ok := findingVectors[string(f.Type)]
	if !ok {
		for _, p := range typePrefixes {
			if len(string(f.Type)) > len(p.prefix) && string(f.Type)[:len(p.prefix)] == p.prefix {
				vector, ok = p.vector, true
				break
			}
		}
	}
	if !ok {
		name := f.Name
		for _, g := range genericNameVectors {
			if f.Type == g.typ && (g.needle == "" || strings.Contains(strings.ToLower(name), strings.ToLower(g.needle))) {
				vector, ok = g.vector, true
				break
			}
		}
	}
	if !ok {
		return nil
	}
	m, valid := cvssVector(vector)
	if !valid {
		return nil
	}
	s := m.score()
	if s <= 0 {
		return nil
	}
	return &CVSSScore{Vector: vector, Score: s}
}

// StampCVSS scores every finding in place and returns the slice. Report
// builders call it once at the boundary so consumers never recompute —
// and a finding added later simply arrives unscored rather than wrong.
func StampCVSS(fs []Finding) []Finding {
	for i := range fs {
		fs[i].CVSS = CVSSFor(fs[i])
	}
	return fs
}
