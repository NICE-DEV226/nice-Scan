package hacker

import (
	"strings"
	"sync"

	"github.com/NICE-DEV226/nice-Scan/internal/types"
)

type Knowledge struct {
	mu           sync.RWMutex
	target       string
	capabilities []Capability
	findings     []Finding
	// findingIndex maps the dedupe key (type|name) to the findings slice
	// position, so a repeat report merges in place instead of appending a
	// duplicate. Revisit passes and spawned actions make repeats routine.
	findingIndex map[string]int
	credentials  []Credential
	// discoveredCreds are login PAIRS (user+pass together in one body) the
	// crawl / JS scan harvested from the target itself. They are candidates,
	// never a spray, and are attempted by LoginBruteAction BEFORE the common
	// wordlist; kept separate from `credentials` (which holds spray/dump
	// results) so an unverified lead never reads as a captured credential.
	discoveredCreds []Credential
	sessions        []SessionToken
	endpoints       []Endpoint
	pages           []Page
	jsFiles         []string
	secrets         []string
	scannerState    []string
	jwts            []JWTToken
	chainSteps      []ChainStep
	parentURLs      map[string]string
	checkedPaths    map[string]bool
	// probed is the coverage ledger: "kind|key" entries for probe classes
	// the checkedPaths dedup does not model (parameter probes). Written
	// only after a request actually received a response — an attempted
	// probe that errored is not coverage.
	probed map[string]bool
	// sourceMapRefs maps a crawler-discovered script reference to the map
	// URL that script declares via `//# sourceMappingURL=`. Populated by
	// the JS secret scan (which already has the body in memory) and read
	// by Source Map Discovery, so the map action fetches the map the build
	// actually shipped instead of guessing a filename.
	sourceMapRefs map[string]string
	Session       *SessionManager
	ReportDir     *ReportDir
}

func NewKnowledge(target string) *Knowledge {
	return &Knowledge{
		target:        target,
		parentURLs:    make(map[string]string),
		checkedPaths:  make(map[string]bool),
		probed:        make(map[string]bool),
		findingIndex:  make(map[string]int),
		sourceMapRefs: make(map[string]string),
		Session:       NewSessionManager(),
		ReportDir:     NewReportDir(target),
	}
}

func (kb *Knowledge) AddFinding(f Finding) {
	kb.mu.Lock()
	defer kb.mu.Unlock()
	key := string(f.Type) + "|" + f.Name
	if idx, ok := kb.findingIndex[key]; ok {
		// Same type+name reported again (a revisit pass, a spawned probe,
		// two actions agreeing): fold it into the held record — evidence
		// concatenates, confidence/provenance keep the stronger claim.
		kb.findings[idx] = types.MergeFinding(kb.findings[idx], f)
		kb.deriveCapabilities(kb.findings[idx])
		return
	}
	kb.findingIndex[key] = len(kb.findings)
	kb.findings = append(kb.findings, f)
	kb.deriveCapabilities(f)
}

// UpdateFinding replaces the stored record sharing f's type|name key —
// the revalidation pass uses it to fold a replay verdict back in. A key
// that is not held is ignored rather than appended: the caller only ever
// amends findings GetFindings just returned.
func (kb *Knowledge) UpdateFinding(f Finding) {
	kb.mu.Lock()
	defer kb.mu.Unlock()
	key := string(f.Type) + "|" + f.Name
	if idx, ok := kb.findingIndex[key]; ok {
		kb.findings[idx] = f
	}
}

// deriveCapabilities flips has_* capabilities by keyword matching over the
// finding text. Finding Name/Type/Description/Evidence routinely carry
// remote-controlled content (introspection bodies, crawled URLs, page text,
// third-party lists), so everything derived here is by construction a "hint":
// it records that remote text mentioned a keyword, never that the scanner
// verified the corresponding weakness. Hint capabilities can guide passive or
// same-target probing, but never credentialed or state-changing actions, and
// never contribute to risk chains or scores.
func (kb *Knowledge) deriveCapabilities(f Finding) {
	capMap := map[string]string{
		"graphql":   "has_graphql",
		"jwt":       "has_jwt",
		"login":     "has_login",
		"register":  "has_register",
		"reset":     "has_reset",
		"upload":    "has_upload",
		"admin":     "has_admin",
		"api":       "has_api",
		"s3":        "has_s3",
		"cors":      "has_cors",
		"xss":       "has_xss",
		"sqli":      "has_sqli",
		"idor":      "has_idor",
		"token":     "has_token",
		"secret":    "has_secret",
		"subdomain": "has_subdomain",
	}
	for key, capName := range capMap {
		if containsFold(f.Name, key) || containsFold(string(f.Type), key) ||
			containsFold(f.Description, key) || containsFold(f.Evidence, key) {
			if !kb.hasCapability(capName) {
				kb.capabilities = append(kb.capabilities, Capability{
					Name:   capName,
					Origin: OriginHint,
					Target: kb.target,
					Details: map[string]string{
						"evidence":  truncateEvidence(f.Evidence),
						"derivedBy": "text-match (remote-controlled input; unverified)",
					},
				})
			}
		}
	}
}

func truncateEvidence(s string) string {
	// Report sink: remote evidence may carry terminal/HTML control data
	// and multibyte runes. Sanitize + cut on rune boundaries (byte
	// slicing left corrupted partial runes in reports).
	s = types.Sanitize(s)
	runes := []rune(s)
	if len(runes) <= 200 {
		return s
	}
	return string(runes[:197]) + "…"
}

func (kb *Knowledge) capability(name string) *Capability {
	for i := range kb.capabilities {
		if kb.capabilities[i].Name == name {
			return &kb.capabilities[i]
		}
	}
	return nil
}

func (kb *Knowledge) hasCapability(name string) bool {
	for _, c := range kb.capabilities {
		if c.Name == name {
			return true
		}
	}
	return false
}

func (kb *Knowledge) AddCredential(c Credential) {
	kb.mu.Lock()
	defer kb.mu.Unlock()
	kb.credentials = append(kb.credentials, c)
}

// AddDiscoveredCredential records a login pair harvested from a fetched body as
// an unverified CANDIDATE (Valid=false). Deduped by user+pass and capped, so a
// pair re-shipped across chunks/pages is one lead, not many.
func (kb *Knowledge) AddDiscoveredCredential(c Credential) {
	if c.Username == "" || c.Password == "" {
		return
	}
	kb.mu.Lock()
	defer kb.mu.Unlock()
	if len(kb.discoveredCreds) >= 8 {
		return
	}
	for _, existing := range kb.discoveredCreds {
		if existing.Username == c.Username && existing.Password == c.Password {
			return
		}
	}
	c.Valid = false
	kb.discoveredCreds = append(kb.discoveredCreds, c)
}

func (kb *Knowledge) GetDiscoveredCredentials() []Credential {
	kb.mu.RLock()
	defer kb.mu.RUnlock()
	out := make([]Credential, len(kb.discoveredCreds))
	copy(out, kb.discoveredCreds)
	return out
}

func (kb *Knowledge) AddEndpoint(e Endpoint) {
	kb.mu.Lock()
	defer kb.mu.Unlock()
	kb.endpoints = append(kb.endpoints, e)
}

func (kb *Knowledge) AddPage(p Page) {
	kb.mu.Lock()
	defer kb.mu.Unlock()
	kb.pages = append(kb.pages, p)
	for _, js := range p.JSFiles {
		if !containsStr(kb.jsFiles, js) {
			kb.jsFiles = append(kb.jsFiles, js)
		}
	}
}

func (kb *Knowledge) AddJSScript(url string) {
	kb.mu.Lock()
	defer kb.mu.Unlock()
	if !containsStr(kb.jsFiles, url) {
		kb.jsFiles = append(kb.jsFiles, url)
	}
}

func (kb *Knowledge) AddSession(s SessionToken) {
	kb.mu.Lock()
	defer kb.mu.Unlock()
	kb.sessions = append(kb.sessions, s)
	if !kb.hasCapability("has_token") {
		kb.capabilities = append(kb.capabilities, Capability{
			Name:   "has_token",
			Origin: OriginVerified,
			Target: kb.target,
		})
	}
}

// AddCapability records a capability observed by a scanner action.
//
// Provenance is explicit by design: executed evidence sets OriginVerified;
// a pattern observed inside a directly fetched page sets OriginObserved;
// anything relayed from remote-controlled text (finding descriptions,
// third-party feeds) must set OriginHint. An empty Origin is recorded as
// OriginObserved — the honest ceiling a direct fetch can support — so a
// forgotten field can silently NEVER upgrade an unproven capability to
// verified evidence (the trap that let keyword noise open destructive
// chains).
func (kb *Knowledge) AddCapability(c Capability) {
	kb.mu.Lock()
	defer kb.mu.Unlock()
	if c.Origin == "" {
		c.Origin = OriginObserved
	}
	for i, existing := range kb.capabilities {
		if existing.Name != c.Name {
			continue
		}
		// Evidence grades are one-way: harder evidence may UPGRADE an
		// origin (hint → observed → verified), never downgrade it. The old
		// first-writer-wins rule let an early hint freeze the entry and
		// block the verified upgrade forever — permanently hiding modules
		// that real execution had legitimately unlocked.
		if originRank(c.Origin) > originRank(existing.Origin) {
			kb.capabilities[i].Origin = c.Origin
		}
		return
	}
	kb.capabilities = append(kb.capabilities, c)
}

func originRank(origin string) int {
	switch origin {
	case OriginVerified:
		return 2
	case OriginObserved:
		return 1
	default:
		return 0
	}
}

// HasVerifiedCapability reports whether a capability claimed by an action's
// Requires list is backed by executed evidence. Remote-text hints do not
// count: sensitive actions must never unlock from content an attacker could
// plant on the target.
func (kb *Knowledge) HasVerifiedCapability(name string) bool {
	kb.mu.RLock()
	defer kb.mu.RUnlock()
	return kb.hasVerifiedCapability(name)
}

func (kb *Knowledge) hasVerifiedCapability(name string) bool {
	for _, c := range kb.capabilities {
		if c.Name == name && c.Origin == OriginVerified {
			return true
		}
	}
	return false
}

func (kb *Knowledge) AddJWT(j JWTToken) {
	kb.mu.Lock()
	defer kb.mu.Unlock()
	kb.jwts = append(kb.jwts, j)
	if !kb.hasCapability("has_jwt") {
		// A token observed in transit or captured from the target's own
		// content proves the token exists, not that the scanner's forged
		// variants are accepted: below verified until an executed
		// acceptance test exists.
		kb.capabilities = append(kb.capabilities, Capability{
			Name:   "has_jwt",
			Origin: OriginObserved,
			Target: kb.target,
		})
	}
	// Only a token the target itself accepted may ride as the run's
	// attached identity. A harvested-but-unvalidated or forged token must
	// never become the Authorization on every later request — it skews
	// every subsequent differential against a fake identity.
	if j.Valid {
		kb.Session.AddToken(j.Raw)
	}
}

func (kb *Knowledge) GetJWTs() []JWTToken {
	kb.mu.RLock()
	defer kb.mu.RUnlock()
	out := make([]JWTToken, len(kb.jwts))
	copy(out, kb.jwts)
	return out
}

func (kb *Knowledge) AddChainStep(s ChainStep) {
	kb.mu.Lock()
	defer kb.mu.Unlock()
	kb.chainSteps = append(kb.chainSteps, s)
}

// AddSecret records a secret the scanner actually captured (leaked key,
// dumped password file content, extracted credential blob). This is executed
// evidence: it flips has_secret and drives the highest risk tier in reports.
func (kb *Knowledge) AddSecret(s string) {
	kb.mu.Lock()
	defer kb.mu.Unlock()
	if !containsStr(kb.secrets, s) {
		kb.secrets = append(kb.secrets, s)
		if !kb.hasCapability("has_secret") {
			kb.capabilities = append(kb.capabilities, Capability{
				Name: "has_secret",
				// Only executed reads (LFI dump with actual content bytes)
				// call this — executed-read provenance keeps has_secret
				// verified.
				Origin: OriginVerified,
				Target: kb.target,
			})
		}
	}
}

// AddScannerState records scanner bookkeeping strings (OOB callback URLs,
// generated PoC markers, tool session identifiers). These are not secrets
// observed on the target: they must never flip has_secret or feed risk
// scoring. It exists to keep the previous misuse of AddSecret for such
// strings from fabricating "critical data breach" results.
func (kb *Knowledge) AddScannerState(s string) {
	kb.mu.Lock()
	defer kb.mu.Unlock()
	if !containsStr(kb.scannerState, s) {
		kb.scannerState = append(kb.scannerState, s)
	}
}

func (kb *Knowledge) GetScannerState() []string {
	kb.mu.RLock()
	defer kb.mu.RUnlock()
	out := make([]string, len(kb.scannerState))
	copy(out, kb.scannerState)
	return out
}

func (kb *Knowledge) MarkChecked(path string) {
	kb.mu.Lock()
	defer kb.mu.Unlock()
	kb.checkedPaths[path] = true
}

func (kb *Knowledge) IsChecked(path string) bool {
	kb.mu.RLock()
	defer kb.mu.RUnlock()
	return kb.checkedPaths[path]
}

// MarkProbed records that a probe of the given kind ("path", "param", …)
// received a response. Coverage counts only what the wire confirmed.
func (kb *Knowledge) MarkProbed(kind, key string) {
	kb.mu.Lock()
	defer kb.mu.Unlock()
	kb.probed[kind+"|"+key] = true
}

func (kb *Knowledge) probedCount(kind string) int {
	kb.mu.RLock()
	defer kb.mu.RUnlock()
	prefix := kind + "|"
	n := 0
	for k := range kb.probed {
		if strings.HasPrefix(k, prefix) {
			n++
		}
	}
	return n
}

// Coverage snapshots the probed surface for the report. Derived from
// executed state only — nothing here is a plan or an intention.
func (kb *Knowledge) Coverage() Coverage {
	kb.mu.RLock()
	checked := len(kb.checkedPaths)
	kb.mu.RUnlock()
	return Coverage{
		Pages:     len(kb.GetPages()),
		Endpoints: len(kb.GetEndpoints()),
		JSFiles:   len(kb.GetJSScripts()),
		Paths:     kb.probedCount("path"),
		Params:    kb.probedCount("param"),
		Checked:   checked,
	}
}

func (kb *Knowledge) SetParentURL(child, parent string) {
	kb.mu.Lock()
	defer kb.mu.Unlock()
	if _, ok := kb.parentURLs[child]; !ok {
		kb.parentURLs[child] = parent
	}
}

func (kb *Knowledge) GetFindings() []Finding {
	kb.mu.RLock()
	defer kb.mu.RUnlock()
	out := make([]Finding, len(kb.findings))
	copy(out, kb.findings)
	return out
}

func (kb *Knowledge) GetCapabilities() []Capability {
	kb.mu.RLock()
	defer kb.mu.RUnlock()
	out := make([]Capability, len(kb.capabilities))
	copy(out, kb.capabilities)
	return out
}

func (kb *Knowledge) GetCredentials() []Credential {
	kb.mu.RLock()
	defer kb.mu.RUnlock()
	out := make([]Credential, len(kb.credentials))
	copy(out, kb.credentials)
	return out
}

func (kb *Knowledge) GetEndpoints() []Endpoint {
	kb.mu.RLock()
	defer kb.mu.RUnlock()
	out := make([]Endpoint, len(kb.endpoints))
	copy(out, kb.endpoints)
	return out
}

func (kb *Knowledge) GetPages() []Page {
	kb.mu.RLock()
	defer kb.mu.RUnlock()
	out := make([]Page, len(kb.pages))
	copy(out, kb.pages)
	return out
}

// SetSourceMapRef records the sourceMappingURL a script declared. The
// reference is remote-controlled text: readers must resolve it against the
// script URL and re-check scope before fetching (SourceMapAction does).
func (kb *Knowledge) SetSourceMapRef(script, mapRef string) {
	if script == "" || mapRef == "" {
		return
	}
	kb.mu.Lock()
	defer kb.mu.Unlock()
	if kb.sourceMapRefs == nil {
		kb.sourceMapRefs = make(map[string]string)
	}
	kb.sourceMapRefs[script] = mapRef
}

func (kb *Knowledge) GetSourceMapRef(script string) string {
	kb.mu.RLock()
	defer kb.mu.RUnlock()
	return kb.sourceMapRefs[script]
}

func (kb *Knowledge) GetJSScripts() []string {
	kb.mu.RLock()
	defer kb.mu.RUnlock()
	out := make([]string, len(kb.jsFiles))
	copy(out, kb.jsFiles)
	return out
}

func (kb *Knowledge) GetSecrets() []string {
	kb.mu.RLock()
	defer kb.mu.RUnlock()
	out := make([]string, len(kb.secrets))
	copy(out, kb.secrets)
	return out
}

func (kb *Knowledge) GetSessions() []SessionToken {
	kb.mu.RLock()
	defer kb.mu.RUnlock()
	out := make([]SessionToken, len(kb.sessions))
	copy(out, kb.sessions)
	return out
}

func (kb *Knowledge) GetChainSteps() []ChainStep {
	kb.mu.RLock()
	defer kb.mu.RUnlock()
	out := make([]ChainStep, len(kb.chainSteps))
	copy(out, kb.chainSteps)
	return out
}

// AuthHeaders returns the request headers carrying this run's proven
// session identity — currently the active validated JWT as Bearer.
// Cookie sessions ride the transport jar (SetSessionCookies) and need
// nothing here. Returns nil when no identity was proven: an anonymous
// probe must stay anonymous rather than send a stale or forged token.
func (kb *Knowledge) AuthHeaders() map[string]string {
	tok := kb.Session.GetActiveJWT()
	if tok == "" {
		return nil
	}
	return map[string]string{"Authorization": "Bearer " + tok}
}

// WithAuth merges a request's own headers with the proven session
// identity. Session headers win over probe-supplied ones — a revisit is
// precisely the pass meant to run AS the captured identity.
func (kb *Knowledge) WithAuth(h map[string]string) map[string]string {
	auth := kb.AuthHeaders()
	if auth == nil {
		return h
	}
	if h == nil {
		return auth
	}
	out := make(map[string]string, len(h)+len(auth))
	for k, v := range h {
		out[k] = v
	}
	for k, v := range auth {
		out[k] = v
	}
	return out
}

func (kb *Knowledge) Target() string {
	return kb.target
}

func containsStr(slice []string, s string) bool {
	for _, v := range slice {
		if v == s {
			return true
		}
	}
	return false
}

func containsFold(s, substr string) bool {
	// stdlib fold: the hand-rolled ASCII loop dropped non-ASCII case
	// evidence (accented hosts, UTF-8 paths) to invisible mismatches.
	return strings.Contains(strings.ToLower(s), strings.ToLower(substr))
}
