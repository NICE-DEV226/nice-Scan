package hacker

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/NICE-DEV226/nice-Scan/internal/transport"
	"github.com/NICE-DEV226/nice-Scan/internal/types"
)

// OpenRedirectAction probes the classic redirect parameters on crawled
// pages: next, url, redirect, return, continue, dest, target, r, u.
// A 3xx whose Location carries our canary host is a verified open
// redirect — the primitive behind OAuth token theft and phishing chains.
//
// Read-only GETs with WithFollowRedirects semantics left to the client:
// we inspect the FIRST response's Location, never follow it, so the
// canary URL is never actually requested.
type OpenRedirectAction struct{}

func (a *OpenRedirectAction) Metadata() ActionMetadata {
	return ActionMetadata{
		Name:        "Open Redirect",
		Description: "Redirect-parameter probes (?next=, ?url=, ?return=…) on crawled pages — Location-header canary",
		Priority:    56,
		Requires:    []string{"has_pages"},
		Provides:    []string{"has_open_redirect"},
		Revisitable: true,
	}
}

// redirectParams are the parameter names frameworks and hand-rolled auth
// flows use for post-login navigation — the ones worth one probe each.
var redirectParams = []string{
	"next", "url", "redirect", "redirect_uri", "redirect_url",
	"return", "returnUrl", "return_url", "continue", "dest",
	"destination", "target", "goto", "to", "r", "u", "view", "out",
}

// locationTargetsCanary reports whether a Location header value resolves
// to the canary host — absolute (https://canary/…), protocol-relative
// (//canary/…), or host-relative. A relative path that merely contains
// the canary string inside its query resolves to the page's own host and
// is correctly rejected.
func locationTargetsCanary(pageURL, loc, canaryHost string) bool {
	if loc == "" {
		return false
	}
	base, err := url.Parse(pageURL)
	if err != nil {
		return false
	}
	target, err := base.Parse(loc)
	if err != nil {
		return false
	}
	return target.Host == canaryHost || strings.HasSuffix(target.Host, "."+canaryHost)
}

// openRedirectCap bounds total probes per run: 3 pages × 18 params is
// already 54 requests — enough signal without a crawl-scale burst.
const openRedirectCap = 54

func (a *OpenRedirectAction) Execute(ctx context.Context, target string, kb *Knowledge, client *transport.Client) ActionResult {
	pages := kb.GetPages()
	if len(pages) == 0 {
		return ActionResult{}
	}

	const canaryHost = "nicescan-openredirect.canary.invalid"
	canaryURL := "https://" + canaryHost + "/"

	var findings []Finding
	seen := map[string]bool{}
	probes := 0

	for _, page := range pages {
		if page.URL == "" || page.Status == 0 {
			continue
		}
		base, err := url.Parse(page.URL)
		if err != nil {
			continue
		}

		for _, param := range redirectParams {
			if probes >= openRedirectCap {
				break
			}
			probes++

			q := base.Query()
			q.Set(param, canaryURL)
			probe := *base
			probe.RawQuery = q.Encode()

			cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
			resp, err := client.Do(cctx, &types.Request{
				Method:     "GET",
				URL:        probe.String(),
				Headers:    kb.WithAuth(nil),
				NoRedirect: true, // the 3xx Location IS the evidence
			})
			cancel()
			if err != nil || resp == nil {
				continue
			}

			// Only a redirect status counts: a 200 that merely echoes the
			// param in a link is not an open redirect.
			if resp.StatusCode < 300 || resp.StatusCode >= 400 {
				continue
			}
			loc := resp.Headers.Get("Location")
			// The redirect target must actually BE the canary host. A
			// same-origin 3xx (trailing-slash normalization, locale
			// prefixes) can echo the canary URL-encoded inside its own
			// query — Contains() on the raw header counts that as a
			// hit. Resolve the Location against the page URL and
			// compare hosts instead.
			if !locationTargetsCanary(page.URL, loc, canaryHost) {
				continue
			}
			key := param + "|" + page.URL
			if seen[key] {
				continue
			}
			seen[key] = true
			findings = append(findings, Finding{
				Type:        "open_redirect",
				Name:        fmt.Sprintf("Open redirect via ?%s=: %s", param, page.URL),
				Severity:    SevMedium,
				Description: fmt.Sprintf("Parameter %q reflects into the Location header of a %d — unvalidated redirect usable for phishing and OAuth token theft", param, resp.StatusCode),
				Evidence:    types.Sanitize(fmt.Sprintf("%s?%s=%s → %d Location: %s", page.URL, param, canaryURL, resp.StatusCode, loc)),
			})
		}
	}

	if probes > 0 {
		kb.AddCapability(Capability{
			Name:   "has_redirect_probe",
			Origin: OriginVerified,
			Target: target,
			Details: map[string]string{
				"evidence":  fmt.Sprintf("%d redirect-parameter probes on crawled pages", probes),
				"derivedBy": "read-only GET, Location inspected, canary never followed",
			},
		})
	}
	return ActionResult{Findings: findings}
}
