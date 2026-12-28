package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/NICE-DEV226/nice-Scan/internal/types"
)

// Business-parameter boundary probes (post-scan, GET-only).
//
// Real price/quantity tampering needs an authenticated POST session the
// engine does not have — what IS provable read-only is whether a
// discovered business endpoint PARSES hostile boundary values into its
// object model. Two wire-level verdicts, both differential:
//
//   - the tampered value comes back inside the JSON response under a
//     business-shaped key: the server accepted -1/0 into qty/price/total
//     instead of rejecting it — missing server-side validation, proven
//     by exact echo rather than keyword matching;
//   - the tampered value produces a 5xx where the observed baseline was
//     clean: the input reached an unhandled code path.
//
// Everything else (200 with the value absent, 4xx refusals, non-JSON
// bodies) is silence — an unparseable guess is not evidence.

const (
	bizMaxURLs    = 15
	bizMaxParams  = 3
	bizTamperNeg  = "-1"
	bizTamperZero = "0"
)

var (
	// The path must look like commerce/logic surface; /about never earns
	// a tamper probe no matter what its query string holds.
	bizPathRE = regexp.MustCompile(`(?i)(cart|checkout|order|payment|pay|basket|purchase|booking|invoice|wallet|balance|transfer|subscription|coupon|discount|qty|quantity|price|amount)`)
	// Only money/quantity-shaped parameters are tampered. Generic keys
	// (id, page, q) belong to the sqli/xss passes — doubling them here
	// would spend budget on verdicts those checks already own.
	bizParamRE = regexp.MustCompile(`(?i)^(qty|quantity|count|num|price|amount|cost|total|fee|discount|value|sum|items?)$`)
	// JSON keys that make an echoed boundary value business-relevant.
	bizJSONKeyRE = regexp.MustCompile(`(?i)(qty|quantity|count|price|amount|cost|total|fee|discount|value|sum|items?)`)
)

// bizCandidates collects GET URLs the scan already saw answer 200 with
// real content on business-shaped paths. The path being observed is what
// makes the tamper a probe OF the target rather than a guess AT it.
func bizCandidates(results []*types.Result) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range results {
		if len(out) >= bizMaxURLs {
			break
		}
		if r == nil || r.Request == nil || r.Response == nil {
			continue
		}
		if r.Request.Method != "" && r.Request.Method != "GET" {
			continue
		}
		if r.Response.StatusCode != 200 || r.Response.Soft404 {
			continue
		}
		u := r.Request.URL
		parsed, err := url.Parse(u)
		if err != nil || !bizPathRE.MatchString(parsed.Path) {
			continue
		}
		if parsed.RawQuery == "" {
			continue
		}
		if seen[u] {
			continue
		}
		seen[u] = true
		out = append(out, u)
	}
	return out
}

// bizParams returns up to bizMaxParams query parameters whose names are
// business-shaped AND whose current value is numeric — tampering a
// non-numeric value would test string handling, which is the injection
// passes' job, not this one's.
func bizParams(rawQuery string) []string {
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return nil
	}
	// Map iteration is random — sort so the probe order (and therefore
	// which parameter earns the single verdict slot first) is stable
	// across runs of the same target.
	names := make([]string, 0, len(q))
	for name := range q {
		names = append(names, name)
	}
	sort.Strings(names)
	var out []string
	for _, name := range names {
		if len(out) >= bizMaxParams {
			break
		}
		vals := q[name]
		if !bizParamRE.MatchString(name) || len(vals) == 0 {
			continue
		}
		if _, err := strconv.ParseFloat(vals[0], 64); err != nil {
			continue
		}
		out = append(out, name)
	}
	return out
}

// tamperURL clones u with param set to value, preserving every other
// parameter — dropping state params is what made earlier oracle probes
// flip endpoints offline.
func tamperURL(u, param, value string) string {
	parsed, err := url.Parse(u)
	if err != nil {
		return ""
	}
	q := parsed.Query()
	q.Set(param, value)
	parsed.RawQuery = q.Encode()
	return parsed.String()
}

// jsonBoundaryEcho reports whether body carries the tampered value under
// a business-shaped key. For -1 any business key counts (negative money
// is never legitimate context); for 0 only the param's own name counts —
// zero is too common a value to attribute to a sibling field.
func jsonBoundaryEcho(body []byte, param, value string) (string, bool) {
	trimmed := strings.TrimSpace(string(body))
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
		return "", false
	}
	var doc any
	if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
		return "", false
	}
	want, err := strconv.ParseFloat(value, 64)
	if err != nil {
		return "", false
	}
	var found string
	var walk func(v any, path string)
	walk = func(v any, path string) {
		if found != "" {
			return
		}
		switch node := v.(type) {
		case map[string]any:
			for k, child := range node {
				if f, ok := child.(float64); ok && f == want {
					lk := strings.ToLower(k)
					if bizJSONKeyRE.MatchString(k) &&
						(value != bizTamperZero || lk == strings.ToLower(param)) {
						found = path + "." + k
						return
					}
				}
				walk(child, path+"."+k)
			}
		case []any:
			for i, child := range node {
				walk(child, fmt.Sprintf("%s[%d]", path, i))
			}
		}
	}
	walk(doc, "$")
	return found, found != ""
}

// runBusinessLogicProbes replays boundary values against the business
// parameters of endpoints the scan already proved live. Read-only by
// construction: GET with a mutated query value cannot move money — it can
// only prove the server parses what it should reject.
func (s *Scanner) runBusinessLogicProbes(ctx context.Context, result *ScanResult) {
	if s.opts == nil {
		return
	}
	verdicts := map[string]bool{} // "url|param" — one verdict per parameter

	for _, u := range bizCandidates(result.Results) {
		if ctx.Err() != nil {
			return
		}
		parsed, err := url.Parse(u)
		if err != nil {
			continue
		}
		for _, param := range bizParams(parsed.RawQuery) {
			key := u + "|" + param
			if verdicts[key] {
				continue
			}
			for _, tv := range []string{bizTamperNeg, bizTamperZero} {
				tu := tamperURL(u, param, tv)
				if tu == "" {
					continue
				}
				resp, err := s.client.Do(ctx, &types.Request{
					Method: "GET", URL: tu, Timeout: s.opts.Timeout,
					Origin: types.PathObserved,
				})
				if err != nil || resp == nil {
					continue
				}

				// 5xx where the observed baseline was clean: the boundary
				// value reached code that never guarded it.
				if resp.StatusCode >= 500 {
					verdicts[key] = true
					result.Findings = append(result.Findings, types.Finding{
						Type:     types.FindingMisconfig,
						Name:     "Business parameter triggers server error",
						Severity: types.SeverityLow,
						Description: fmt.Sprintf(
							"Param %q on %s answered HTTP %d to boundary value %q where the observed request returned 200 — input reached an unhandled path",
							param, parsed.Path, resp.StatusCode, tv),
						Evidence: fmt.Sprintf("GET %s → %d (baseline 200)", tu, resp.StatusCode),
						Prov: &types.Provenance{
							RequestURL:    tu,
							RequestMethod: "GET",
							PathOrigin:    types.PathObserved,
							Methods:       []types.EvidenceMethod{types.MethodBaselineDifferential},
							Grade:         types.GradeIndicated,
						},
					})
					result.Stats.Findings++
					break
				}

				if resp.StatusCode != 200 {
					continue // 4xx refusals are the control working
				}
				if keyPath, ok := jsonBoundaryEcho(resp.Body, param, tv); ok {
					verdicts[key] = true
					result.Findings = append(result.Findings, types.Finding{
						Type:     types.FindingMisconfig,
						Name:     "Business parameter accepts boundary value",
						Severity: types.SeverityMedium,
						Description: fmt.Sprintf(
							"Param %q on %s parsed boundary value %q into its response model at %s — the server stores what it should reject",
							param, parsed.Path, tv, keyPath),
						Evidence: fmt.Sprintf("GET %s → 200, JSON %s = %s", tu, keyPath, tv),
						Prov: &types.Provenance{
							RequestURL:    tu,
							RequestMethod: "GET",
							PathOrigin:    types.PathObserved,
							Methods:       []types.EvidenceMethod{types.MethodExactEcho, types.MethodBaselineDifferential},
							Grade:         types.GradeProven,
						},
					})
					result.Stats.Findings++
					break
				}
			}
		}
	}
}
