package subdomain

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// AXFRSource attempts a DNS zone transfer (AXFR) against the domain's
// authoritative name servers — the same probe dnsx runs behind its -axfr
// flag. A misconfigured NS that answers AXFR hands over the ENTIRE zone:
// every host that ever existed, including decommissioned ones no CT log
// or passive index will ever show again.
//
// Like the HTTP passive sources this is a candidate GENERATOR: names from
// the zone still have to clear CT + live DNS to be confirmed. AXFR is
// tried once per run because it is the highest-recall single query
// available — when it works it makes every other source redundant.
type AXFRSource struct {
	// Resolver finds the zone's NS records. Nil uses the system resolver.
	Resolver *net.Resolver
	// MaxNS caps how many name servers are tried before giving up.
	// Defaults to 4 — zones rarely delegate to more, and each failed
	// attempt costs a TCP timeout.
	MaxNS int
}

// Hosts implements CTSource.
func (s *AXFRSource) Hosts(ctx context.Context, domain string) ([]string, error) {
	r := s.Resolver
	if r == nil {
		r = net.DefaultResolver
	}
	nss, err := r.LookupNS(ctx, domain)
	if err != nil {
		return nil, fmt.Errorf("axfr: NS lookup: %w", err)
	}
	maxNS := s.MaxNS
	if maxNS <= 0 {
		maxNS = 4
	}
	if len(nss) > maxNS {
		nss = nss[:maxNS]
	}
	if len(nss) == 0 {
		return nil, fmt.Errorf("axfr: no name servers for %s", domain)
	}

	var errs []string
	for _, ns := range nss {
		hosts, err := axfrZone(ctx, strings.TrimSuffix(ns.Host, ".")+":53", domain)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", ns.Host, err))
			continue
		}
		if len(hosts) > 0 {
			return hosts, nil
		}
	}
	if len(errs) == 0 {
		errs = append(errs, "all name servers refused or returned an empty zone")
	}
	return nil, fmt.Errorf("axfr: %s", strings.Join(errs, "; "))
}

// axfrZone runs one AXFR exchange against server and returns the owner
// names found in the transferred zone.
func axfrZone(ctx context.Context, server, domain string) ([]string, error) {
	m := new(dns.Msg)
	m.SetAxfr(dns.Fqdn(domain))
	t := &dns.Transfer{
		DialTimeout:  5 * time.Second,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 5 * time.Second,
	}
	env, err := t.In(m, server)
	if err != nil {
		return nil, err
	}

	seen := map[string]bool{}
	var out []string
	for e := range env {
		if e.Error != nil {
			return nil, e.Error
		}
		for _, rr := range e.RR {
			name := normalizeHost(rr.Header().Name)
			if name == "" || strings.Contains(name, "*") {
				continue
			}
			if (name == domain || strings.HasSuffix(name, "."+domain)) && !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	// The transfer context may be cancelled mid-stream; a partial zone is
	// still useful, so only report the context error when nothing arrived.
	if len(out) == 0 {
		if cerr := ctx.Err(); cerr != nil {
			return nil, cerr
		}
		return nil, fmt.Errorf("empty zone")
	}
	return out, nil
}
