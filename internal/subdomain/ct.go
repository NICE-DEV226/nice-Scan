package subdomain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// CTLogSource is the production CTSource: it reads hostnames from a public
// Certificate-Transparency log API (crt.sh by default). A name in a CT log is
// evidence that someone once issued a real certificate for it — an independent
// corroboration of the DNS side.
type CTLogSource struct {
	Client  *http.Client
	BaseURL string // default https://crt.sh/
}

// NewCTLogSource builds a CT source over the supplied HTTP client (the caller
// owns timeouts/proxy). client may be nil, in which case a bounded default is used.
func NewCTLogSource(client *http.Client) *CTLogSource {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	return &CTLogSource{Client: client, BaseURL: "https://crt.sh/"}
}

// CertSpotterSource is a second CT family API (api.certspotter.com). crt.sh
// is a single volunteer-run instance that rate-limits and 502s under load;
// certspotter is a separate operator, so a failure on one does not silence
// the family. It returns the same class of evidence — names that once had a
// real certificate issued.
type CertSpotterSource struct {
	Client *http.Client
}

// NewCertSpotterSource builds a certspotter source over client (nil → default).
func NewCertSpotterSource(client *http.Client) *CertSpotterSource {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	return &CertSpotterSource{Client: client}
}

const certSpotterURL = "https://api.certspotter.com/v1/issuances" +
	"?domain=%s&include_subdomains=true&match_wildcards=true&expand=dns_names"

// certSpotterEntry mirrors the dns_names field of a certspotter issuance.
type certSpotterEntry struct {
	DNSNames []string `json:"dns_names"`
}

// Hosts implements CTSource against the certspotter v1 API.
func (c *CertSpotterSource) Hosts(ctx context.Context, domain string) ([]string, error) {
	q := fmt.Sprintf(certSpotterURL, domain)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, q, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "nice-Scan subdomain-recon")
	client := c.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("certspotter returned status %d", resp.StatusCode)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, ctMaxBody))
	var arr []certSpotterEntry
	if err := json.Unmarshal(body, &arr); err != nil {
		return nil, fmt.Errorf("certspotter returned non-JSON body")
	}
	seen := map[string]bool{}
	var out []string
	for _, e := range arr {
		for _, name := range e.DNSNames {
			h := normalizeHost(name)
			if h == "" || seen[h] {
				continue
			}
			seen[h] = true
			out = append(out, h)
		}
	}
	return out, nil
}

// MultiCTSource fans a CT query out to several independent log APIs and
// merges their answers. One provider being down must not zero the family —
// that is exactly how "0 confirmed" used to be printed while crt.sh was
// 502ing. Per-source failures are recorded and exposed via SourceErrors so
// Discover can warn the operator instead of silently degrading.
type MultiCTSource struct {
	Sources []CTSource
	errs    map[string]error
}

// NewMultiCTSource builds the production CT channel: crt.sh plus certspotter,
// each over a bounded default client.
func NewMultiCTSource() *MultiCTSource {
	return &MultiCTSource{Sources: []CTSource{
		NewCTLogSource(nil),
		NewCertSpotterSource(nil),
	}}
}

// Hosts queries every source concurrently and returns the union of their
// hostnames. Sources run in parallel because a hung provider (crt.sh's 30 s
// timeout is routine) must not serialize in front of a healthy one. The
// error is non-nil only when EVERY source failed — a partial outage is a
// degraded answer, not an absent one.
func (m *MultiCTSource) Hosts(ctx context.Context, domain string) ([]string, error) {
	type outcome struct {
		idx   int
		hosts []string
		err   error
	}
	ch := make(chan outcome, len(m.Sources))
	for i, src := range m.Sources {
		go func(i int, src CTSource) {
			hosts, err := src.Hosts(ctx, domain)
			ch <- outcome{i, hosts, err}
		}(i, src)
	}

	m.errs = map[string]error{}
	seen := map[string]bool{}
	var out []string
	ok := 0
	for range m.Sources {
		o := <-ch
		if o.err != nil {
			m.errs[fmt.Sprintf("ct-source-%d", o.idx)] = o.err
			continue
		}
		ok++
		for _, h := range o.hosts {
			if !seen[h] {
				seen[h] = true
				out = append(out, h)
			}
		}
	}
	if ok == 0 {
		// Deterministic pick: the lowest-indexed source's error.
		for i := range m.Sources {
			if e, hit := m.errs[fmt.Sprintf("ct-source-%d", i)]; hit {
				return nil, e
			}
		}
		return nil, errors.New("ct: all sources failed")
	}
	return out, nil
}

// SourceErrors reports per-source failures for the Discover run that just
// happened, so a degraded family is visible to the operator.
func (m *MultiCTSource) SourceErrors() map[string]string {
	out := map[string]string{}
	for k, err := range m.errs {
		out[k] = err.Error()
	}
	return out
}

// ctMaxBody bounds how much of a (potentially large) CT JSON answer we read.
const ctMaxBody = 12 << 20 // 12 MiB

// Hosts implements CTSource. It queries every logged name for `sub.<domain>`-style
// hosts and returns the hostnames the log attests to.
func (c *CTLogSource) Hosts(ctx context.Context, domain string) ([]string, error) {
	base := c.BaseURL
	if base == "" {
		base = "https://crt.sh/"
	}
	// "%25" is an encoded '%': the wildcard selects every name ending in
	// ".domain", i.e. all subdomains (and the log's own wildcard entries).
	q := base + "?q=%25." + domain + "&output=json"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, q, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "nice-Scan subdomain-recon")
	client := c.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("subdomain: CT log returned status %d", resp.StatusCode)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, ctMaxBody))
	return parseCTHostnames(body), nil
}

// ctEntry mirrors only the field we need from a crt.sh JSON object. name_value
// can carry several hostnames (one per line) for a multi-SAN certificate.
type ctEntry struct {
	NameValue string `json:"name_value"`
}

// parseCTHostnames is pure: turn a CT log JSON body into a deduped, lowercased
// list of hostnames. Tests feed it a captured body so nothing touches network.
func parseCTHostnames(body []byte) []string {
	// crt.sh returns an array; a single object is also tolerated.
	var arr []ctEntry
	if err := json.Unmarshal(body, &arr); err != nil {
		var one ctEntry
		if err2 := json.Unmarshal(body, &one); err2 != nil {
			return nil
		}
		arr = []ctEntry{one}
	}
	seen := map[string]bool{}
	var out []string
	for _, e := range arr {
		for _, line := range strings.Split(e.NameValue, "\n") {
			h := normalizeHost(line)
			if h == "" || seen[h] {
				continue
			}
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}
