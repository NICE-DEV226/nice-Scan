package subdomain

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/NICE-DEV226/nice-Scan/internal/transport"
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
		nsHost := strings.TrimSuffix(ns.Host, ".")
		hosts, err := axfrZone(ctx, r, nsHost, domain)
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

// axfrZone runs one AXFR exchange against a name server and returns the
// owner names found in the transferred zone.
//
// The NS hostname is resolved and every answer is vetted with the same
// IPBlocked predicate the HTTP transport's dial guard uses BEFORE any
// packet is sent: miekg/dns would otherwise resolve-and-dial the name
// itself, and a zone whose NS record points at loopback, RFC1918 or
// link-local space (169.254.169.254 included) would turn the probe into
// an SSRF the operator never aimed. Only a vetted literal is dialled.
func axfrZone(ctx context.Context, r *net.Resolver, nsHost, domain string) ([]string, error) {
	ips, err := r.LookupIPAddr(ctx, nsHost)
	if err != nil {
		return nil, fmt.Errorf("resolve NS: %w", err)
	}
	var dialAddr string
	var blocked []string
	for _, ia := range ips {
		if transport.IPBlocked(ia.IP) {
			blocked = append(blocked, ia.IP.String())
			continue
		}
		dialAddr = net.JoinHostPort(ia.IP.String(), "53")
		break
	}
	if dialAddr == "" {
		return nil, fmt.Errorf("NS resolves only to blocked addresses: %s", strings.Join(blocked, ", "))
	}

	conn, err := dns.DialTimeout("tcp", dialAddr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	m := new(dns.Msg)
	m.SetAxfr(dns.Fqdn(domain))
	t := &dns.Transfer{
		Conn:         conn,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 5 * time.Second,
	}
	env, err := t.In(m, nsHost+":53")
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
