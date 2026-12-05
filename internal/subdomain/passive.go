package subdomain

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Passive sources are CANDIDATE GENERATORS, not evidence. A name returned by
// hackertarget or OTX still has to clear the same bar as a wordlist guess:
// a CT-log attestation AND a live non-wildcard DNS resolution. That keeps
// the "two independent families" guarantee — these sources only widen the
// set of names that get evaluated, they never corroborate one.
//
// They exist because crt.sh+certspotter only see names that once had a
// certificate; passive DNS indexes see names that resolved historically —
// decommissioned staging hosts, old CDN aliases, internal names leaked via
// DNS. Different recall, same verdict rule.

// passiveGet performs the bounded GET every passive source shares.
func passiveGet(ctx context.Context, client *http.Client, url string) ([]byte, int, error) {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "nice-Scan subdomain-recon")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, fmt.Errorf("passive source returned status %d", resp.StatusCode)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, ctMaxBody))
	return body, resp.StatusCode, nil
}

// namesFromJSONStrings extracts hostnames from a flat JSON string array.
func namesFromJSONStrings(body []byte) []string {
	var arr []string
	if err := json.Unmarshal(body, &arr); err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, n := range arr {
		if h := normalizeHost(n); h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}

// HackertargetSource queries api.hackertarget.com hostsearch (free, ~100/day).
// The endpoint answers CSV: one "host,ip" pair per line.
type HackertargetSource struct{ Client *http.Client }

func (s *HackertargetSource) Hosts(ctx context.Context, domain string) ([]string, error) {
	body, _, err := passiveGet(ctx, s.Client,
		"https://api.hackertarget.com/hostsearch/?q="+domain)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(string(body), "\n") {
		host, _, _ := strings.Cut(strings.TrimSpace(line), ",")
		if h := normalizeHost(host); h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out, nil
}

// AlienVaultSource queries the OTX passive_dns endpoint (free, no key).
type AlienVaultSource struct{ Client *http.Client }

func (s *AlienVaultSource) Hosts(ctx context.Context, domain string) ([]string, error) {
	body, _, err := passiveGet(ctx, s.Client,
		"https://otx.alienvault.com/api/v1/indicators/domain/"+domain+"/passive_dns")
	if err != nil {
		return nil, err
	}
	var resp struct {
		PassiveDNS []struct {
			Hostname string `json:"hostname"`
		} `json:"passive_dns"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("otx returned non-JSON body")
	}
	seen := map[string]bool{}
	var out []string
	for _, e := range resp.PassiveDNS {
		if h := normalizeHost(e.Hostname); h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out, nil
}

// URLScanSource queries urlscan.io's search API for observed domains.
type URLScanSource struct{ Client *http.Client }

func (s *URLScanSource) Hosts(ctx context.Context, domain string) ([]string, error) {
	body, _, err := passiveGet(ctx, s.Client,
		"https://urlscan.io/api/v1/search/?q=domain:"+domain+"&size=1000")
	if err != nil {
		return nil, err
	}
	var resp struct {
		Results []struct {
			Task struct {
				Domain string `json:"domain"`
			} `json:"task"`
			Page struct {
				Domain string `json:"domain"`
			} `json:"page"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("urlscan returned non-JSON body")
	}
	seen := map[string]bool{}
	var out []string
	for _, r := range resp.Results {
		for _, n := range []string{r.Task.Domain, r.Page.Domain} {
			if h := normalizeHost(n); h != "" && !seen[h] {
				seen[h] = true
				out = append(out, h)
			}
		}
	}
	return out, nil
}

// AnubisSource queries the public Anubis subdomain index.
type AnubisSource struct{ Client *http.Client }

func (s *AnubisSource) Hosts(ctx context.Context, domain string) ([]string, error) {
	body, _, err := passiveGet(ctx, s.Client,
		"https://jonlu.ca/anubis/subdomains/"+domain)
	if err != nil {
		return nil, err
	}
	return namesFromJSONStrings(body), nil
}

// DefaultPassiveSources is the production passive channel: the free,
// keyless indexes that historically see names CT logs never had certs for.
func DefaultPassiveSources() []CTSource {
	return []CTSource{
		&HackertargetSource{},
		&AlienVaultSource{},
		&URLScanSource{},
		&AnubisSource{},
		// Zone transfer first: when an NS misconfiguration answers AXFR it
		// returns the whole zone — strictly more recall than any index.
		&AXFRSource{},
	}
}
