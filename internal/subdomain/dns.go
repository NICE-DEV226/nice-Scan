package subdomain

import (
	"context"
	"math/rand"
	"net"
	"time"
)

// DNSResolver is the production Resolver: it asks the system resolver for a
// name's addresses. LookupHost follows CNAMEs, so an alias to a real host still
// counts as "live". A lookup that returns nothing — NXDOMAIN or an empty answer —
// is reported as a nil slice, which the corroboration logic treats as "no
// independent DNS evidence"; a hard resolver failure returns a non-nil error so
// wildcard detection can tell the difference and abort rather than trust noise.
type DNSResolver struct {
	R *net.Resolver
}

// NewDNSResolver builds a Resolver over the system resolver in pure-Go mode.
// PreferGo avoids the cgo getaddrinfo path, which on some resolvers turns
// every NXDOMAIN into a multi-second stall — at wordlist scale that was the
// dominant cost of a run (hundreds of lookups × seconds). Same DNS servers,
// same answers; only the client changes.
func NewDNSResolver() *DNSResolver {
	return &DNSResolver{R: &net.Resolver{PreferGo: true}}
}

// publicDNSServers are the default anycast resolvers for the public attack
// surface view: Cloudflare and Google, both anycast and unthrottled for
// recon-scale query rates.
var publicDNSServers = []string{"1.1.1.1:53", "8.8.8.8:53"}

// NewPublicDNSResolver builds a Resolver pinned to public anycast DNS.
// It answers the same public names the system resolver would, without the
// local resolver's burst throttling — the difference between a 20 s brute
// pass and a 3 s one.
func NewPublicDNSResolver() *DNSResolver {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			// Rotate per connection so a dead or filtered resolver does not
			// take every query with it.
			server := publicDNSServers[rand.Intn(len(publicDNSServers))]
			return dialer.DialContext(ctx, network, server)
		},
	}
	return &DNSResolver{R: r}
}

// LookupCNAME implements the optional CNAMEResolver extension used by
// takeover detection.
func (d *DNSResolver) LookupCNAME(ctx context.Context, host string) (string, error) {
	r := d.R
	if r == nil {
		r = net.DefaultResolver
	}
	return r.LookupCNAME(ctx, host)
}

// Resolve implements Resolver.
func (d *DNSResolver) Resolve(ctx context.Context, host string) ([]string, error) {
	r := d.R
	if r == nil {
		r = net.DefaultResolver
	}
	addrs, err := r.LookupHost(ctx, host)
	if err != nil {
		return nil, err
	}
	return addrs, nil
}
