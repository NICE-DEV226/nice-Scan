package hacker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/NICE-DEV226/nice-Scan/internal/transport"
	"github.com/NICE-DEV226/nice-Scan/internal/types"
)

// HostHeaderAction probes whether the target reflects attacker-controlled
// host headers — the primitive behind password-reset poisoning and
// cache-deception chains. It re-requests a few crawled pages with a unique
// canary in X-Forwarded-Host, X-Host and Forwarded, then looks for the
// canary echoed in the body or bounced into a Location header.
//
// Read-only GETs only: safe mode. A reflection is reported as a candidate —
// the exploit path (a reset email built from the poisoned host) needs a
// mailbox the scanner does not have, so the finding stays honest about
// what was proven: the header value reached the response.
type HostHeaderAction struct{}

func (a *HostHeaderAction) Metadata() ActionMetadata {
	return ActionMetadata{
		Name:        "Host Header Injection",
		Description: "X-Forwarded-Host / X-Host / Forwarded reflection probes on crawled pages",
		Priority:    55,
		Requires:    []string{"has_pages"},
		Provides:    []string{"has_host_header_reflection"},
		Revisitable: true,
	}
}

// hostHeaderVectors are the headers frameworks and proxies trust when
// rebuilding absolute URLs — the ones a reset-link generator reads.
var hostHeaderVectors = []string{"X-Forwarded-Host", "X-Host", "Forwarded"}

func (a *HostHeaderAction) Execute(ctx context.Context, target string, kb *Knowledge, client *transport.Client) ActionResult {
	pages := kb.GetPages()
	if len(pages) == 0 {
		return ActionResult{}
	}

	// One canary per run: a random label under a domain we own nothing of —
	// its mere presence in a response is the reflection signal.
	var rb [8]byte
	if _, err := rand.Read(rb[:]); err != nil {
		return ActionResult{}
	}
	canary := "nicescan-" + hex.EncodeToString(rb[:]) + ".canary.invalid"

	var findings []Finding
	seen := map[string]bool{}
	probed := 0

	for _, page := range pages {
		if page.URL == "" || page.Status == 0 {
			continue
		}
		if probed >= 3 {
			break
		}
		probed++

		for _, hdr := range hostHeaderVectors {
			var value string
			switch hdr {
			case "Forwarded":
				value = "host=" + canary
			default:
				value = canary
			}
			cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			resp, err := client.Do(cctx, &types.Request{
				Method:  "GET",
				URL:     page.URL,
				Headers: kb.WithAuth(map[string]string{hdr: value}),
			})
			cancel()
			if err != nil || resp == nil {
				continue
			}

			inBody := strings.Contains(string(resp.Body), canary)
			inLoc := strings.Contains(resp.Headers.Get("Location"), canary)
			if !inBody && !inLoc {
				continue
			}
			where := "response body"
			if inLoc && !inBody {
				where = "Location header"
			}
			key := hdr + "|" + page.URL
			if seen[key] {
				continue
			}
			seen[key] = true
			findings = append(findings, Finding{
				Type:        "host_header_reflection",
				Name:        fmt.Sprintf("Host header reflected via %s: %s", hdr, page.URL),
				Severity:    SevMedium,
				Description: fmt.Sprintf("The target echoed the attacker-controlled %s value into the %s — the primitive behind password-reset link poisoning and web-cache deception", hdr, where),
				Evidence:    types.Sanitize(fmt.Sprintf("%s: %s → reflected in %s", hdr, canary, where)),
			})
		}
	}

	if probed > 0 {
		kb.AddCapability(Capability{
			Name:   "has_host_header_probe",
			Origin: OriginVerified,
			Target: target,
			Details: map[string]string{
				"evidence":  fmt.Sprintf("%d page(s) probed with host-header canaries", probed),
				"derivedBy": "read-only GET with marker headers (no state change)",
			},
		})
	}
	return ActionResult{Findings: findings}
}
