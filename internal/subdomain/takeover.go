package subdomain

import (
	"context"
	"strings"
	"sync"
)

// CNAMEResolver is the optional Resolver extension takeover checks need:
// LookupCNAME returns the canonical name a host aliases to. The production
// DNSResolver gets it from net.Resolver for free; test fakes that lack it
// simply skip the check (type assertion, not an interface break).
type CNAMEResolver interface {
	LookupCNAME(ctx context.Context, host string) (string, error)
}

// takeoverSuffixes are canonical-name suffixes whose dangling alias is a
// known, claimable service — the classic subdomain-takeover primitives.
// A match only counts when the target itself NXDOMAINs: an alias to a
// live github.io page is somebody else's site, not an unclaimed one.
var takeoverSuffixes = []string{
	"github.io", "githubusercontent.com",
	"herokuapp.com", "herokudns.com",
	"s3.amazonaws.com", "cloudfront.net",
	"azurewebsites.net", "cloudapp.net", "azureedge.net",
	"fastly.net", "fastlylb.net",
	"surge.sh", "bitbucket.io", "netlify.app", "netlify.com",
	"vercel.app", "now.sh",
	"wordpress.com", "wpengine.com", "flywheelsites.com",
	"shopify.com", "myshopify.com",
	"ghost.io", "helpjuice.com", "readme.io",
	"zendesk.com", "freshdesk.com", "statuspage.io",
	"unbouncepages.com", "landingi.com", "instapage.net",
	"tumblr.com", "wordpress.org",
	"elasticbeanstalk.com", "cloudapp.azure.com",
	"trafficmanager.net", "blob.core.windows.net",
	"web.app", "firebaseapp.com",
	"render.com", "onrender.com",
	"deno.dev", "workers.dev",
}

// Takeover is one dangling-CNAME candidate: the subdomain aliases to a
// claimable service that no longer resolves — whoever registers that
// name on the service owns the subdomain's traffic.
type Takeover struct {
	Host  string `json:"host"`
	CNAME string `json:"cname"`
}

// takeoverCap bounds CNAME probes: only evidence-backed unresolved names
// are worth a lookup, and even those can number in the hundreds.
const takeoverCap = 60

type takeoverHit struct {
	t  Takeover
	ok bool
}

// findTakeovers probes unresolved, evidence-backed candidates for a CNAME
// whose target NXDOMAINs on a known claimable service. It runs after the
// main resolution pass because a dangling alias is exactly a name that
// failed to resolve — confirmed records can never be dangling.
func findTakeovers(ctx context.Context, r Resolver, hosts []string, resolver CNAMEResolver, concurrency int) []Takeover {
	if resolver == nil || len(hosts) == 0 {
		return nil
	}
	if concurrency <= 0 {
		concurrency = 16
	}
	if len(hosts) > takeoverCap {
		hosts = hosts[:takeoverCap]
	}

	results := make([]takeoverHit, len(hosts))
	var wg sync.WaitGroup
	sem := make(chan struct{}, concurrency)
	for i, h := range hosts {
		select {
		case <-ctx.Done():
			wg.Wait()
			return collectTakeovers(results)
		default:
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, h string) {
			defer func() { <-sem; wg.Done() }()
			cname, err := resolver.LookupCNAME(ctx, h)
			if err != nil || cname == "" {
				return
			}
			cname = strings.TrimSuffix(strings.ToLower(cname), ".")
			if !isClaimableSuffix(cname) {
				return
			}
			// The alias only dangles when the service-side name is gone.
			// Resolve it through the same resolver the run already trusts.
			if addrs, err := r.Resolve(ctx, cname); err == nil && len(addrs) > 0 {
				return
			}
			results[i] = takeoverHit{t: Takeover{Host: h, CNAME: cname}, ok: true}
		}(i, h)
	}
	wg.Wait()
	return collectTakeovers(results)
}

func collectTakeovers(hits []takeoverHit) []Takeover {
	var out []Takeover
	for _, h := range hits {
		if h.ok {
			out = append(out, h.t)
		}
	}
	return out
}

func isClaimableSuffix(cname string) bool {
	for _, s := range takeoverSuffixes {
		if cname == s || strings.HasSuffix(cname, "."+s) {
			return true
		}
	}
	return false
}
