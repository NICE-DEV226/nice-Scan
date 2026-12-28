package hacker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/NICE-DEV226/nice-Scan/internal/detect"
	"github.com/NICE-DEV226/nice-Scan/internal/transport"
	"github.com/NICE-DEV226/nice-Scan/internal/types"
)

type LoginBruteAction struct{}

func (a *LoginBruteAction) Metadata() ActionMetadata {
	return ActionMetadata{
		Name:        "Login Bruteforce",
		Description: "Discover login forms and spray common credentials",
		Priority:    40,
		Requires:    []string{"has_login"},
		Provides:    []string{"has_credentials"},
		// Credentialed spraying: only when a login form was actually
		// observed on a fetched page (verified), never from text hints.
		// Also consent-gated — a password spray can lock real accounts.
		Sensitive:   true,
		Destructive: true,
	}
}

var commonCreds = [][2]string{
	{"admin", "admin"}, {"admin", "password"}, {"admin", "123456"},
	{"admin", "admin123"}, {"admin", "welcome"}, {"admin", "password123"},
	{"admin", "root"}, {"admin", "test"}, {"admin", "letmein"},
	{"user", "user"}, {"user", "password"}, {"user", "123456"},
	{"root", "root"}, {"root", "toor"}, {"root", "admin"},
	{"test", "test"}, {"test", "password"}, {"test", "123456"},
	{"guest", "guest"}, {"admin", "Passw0rd!"},
	{"administrator", "administrator"}, {"administrator", "admin"},
	{"support", "support"}, {"info", "info"},
	{"admin", "admin12345"}, {"admin", "changeme"},
	{"admin", "nimda"}, {"admin", "P@ssw0rd"},
	{"admin", "secret"}, {"tomcat", "tomcat"},
	{"admin", "s3cr3t"}, {"admin", "p@ssw0rd"},
	{"oracle", "oracle"}, {"postgres", "postgres"},
	{"sa", "sa"}, {"sa", "password"},
	{"user", "pass"}, {"admin", "default"},
	{"manager", "manager"}, {"demo", "demo"},
}

func (a *LoginBruteAction) Execute(ctx context.Context, target string, kb *Knowledge, client *transport.Client) ActionResult {
	pages := kb.GetPages()
	var findings []Finding
	var spawned []Action
	totalSprayed := 0

	for _, page := range pages {
		if page.Forms == 0 {
			continue
		}

		resp, err := client.Do(ctx, &types.Request{
			Method: "GET",
			URL:    page.URL,
		})
		if err != nil {
			continue
		}

		body := string(resp.Body)
		formAction, formFields := extractLoginForm(body)
		if len(formFields) < 1 {
			continue
		}

		// Login forms self-reference constantly (action="" or the page's
		// own path). The crawl-grade resolveURL treats that as "nothing
		// new" and returns "", which silently skipped the most common
		// real-world login shape. Resolve for POSTing: a missing or
		// self-resolving action posts to the page itself; the same-host
		// gate still applies to everything.
		var actionURL string
		switch formAction {
		case "", "/":
			actionURL = page.URL
		default:
			actionURL = resolveURL(formAction, page.URL)
			if actionURL == "" {
				actionURL = page.URL
			}
		}
		// A cross-host form action would POST generated credential
		// material to another origin (open redirect / injected form).
		// Only same-host actions participate in the brute force.
		if actionURL == "" || !sameHostStrict(actionURL, target) {
			continue
		}

		// Baseline-differential verification: two junk-credential POSTs
		// shape what a FAILURE looks like on this exact endpoint. Anything
		// the spray cannot distinguish from that baseline is not evidence
		// of a valid credential (fail-closed).
		base, baseLatency, cookiesTrusted := establishLoginBaseline(ctx, client, actionURL, formFields)
		if base == nil {
			findings = append(findings, Finding{
				Type:     "login_baseline_unavailable",
				Severity: SevInfo,
				Name:     "Login spray skipped — baseline failed",
				Description: fmt.Sprintf(
					"Two junk-credential POSTs to %s failed; verdicts would be untrustworthy so the spray was not attempted",
					actionURL,
				),
			})
			continue
		}

		sprayed := 0
		verifiedThisForm := false
		throttle := &throttleStats{baseLatency: baseLatency}

		// Discovered-credential chain FIRST: a pair the TARGET leaked (from
		// the crawl / JS scan, or from this very page's markup) is a higher-
		// value lead than a guessed wordlist — it is the owner's real
		// credential, so verifying it proves access without locking accounts
		// across a spray. Same baseline-differential verdict as the spray.
		var discovered []Credential
		discovered = append(discovered, kb.GetDiscoveredCredentials()...)
		for _, p := range detect.ExtractCredentialPairs(body) {
			discovered = append(discovered, Credential{Username: p.User, Password: p.Pass, Source: page.URL})
		}
		for _, cred := range discovered {
			select {
			case <-ctx.Done():
				return ActionResult{Findings: findings, Actions: spawned}
			default:
			}
			if cred.Username == "" || cred.Password == "" {
				continue
			}
			loginResp, err := postLoginForm(ctx, client, actionURL, formFields, cred.Username, cred.Password)
			if err != nil {
				continue
			}
			sprayed++
			throttle.observe(loginResp)
			if loginVerdict(loginResp, *base, cookiesTrusted) {
				verifiedThisForm = true
				kb.AddCredential(Credential{
					Username: cred.Username,
					Password: cred.Password,
					Source:   cred.Source,
					Valid:    true,
				})
				findings = append(findings, Finding{
					Type:        "login_discovered_valid",
					Name:        fmt.Sprintf("Discovered credential VERIFIED: %s (%s)", types.Sanitize(cred.Username), types.MaskSecret(cred.Password)),
					Severity:    SevCritical,
					Description: fmt.Sprintf("A credential pair the target leaked (%s) is accepted at %s — differential verdict vs junk baseline. This is the owner's live credential, not a guessed one.", cred.Source, actionURL),
					Evidence:    fmt.Sprintf("%s:%s → %d richer than baseline", types.Sanitize(cred.Username), types.MaskSecret(cred.Password), loginResp.StatusCode),
					Metadata:    map[string]string{"verification": "baseline-differential", "source": cred.Source, "origin": "discovered"},
				})
				spawned = append(spawned, &PostLoginCrawlAction{
					username:   cred.Username,
					password:   cred.Password,
					loginURL:   actionURL,
					formFields: formFields,
				})
				break
			}
		}

		// Fall back to the common wordlist only if no leaked pair verified:
		// spraying when we already hold a working credential is pointless
		// account-lock risk.
		if !verifiedThisForm {
			for _, cred := range commonCreds {
				select {
				case <-ctx.Done():
					return ActionResult{Findings: findings, Actions: spawned}
				default:
				}

				loginResp, err := postLoginForm(ctx, client, actionURL, formFields, cred[0], cred[1])
				if err != nil {
					continue
				}
				sprayed++
				throttle.observe(loginResp)

				if loginVerdict(loginResp, *base, cookiesTrusted) {
					kb.AddCredential(Credential{
						Username: cred[0],
						Password: cred[1],
						Source:   page.URL,
						Valid:    true,
					})

					findings = append(findings, Finding{
						Type:        "login_valid",
						Name:        fmt.Sprintf("Valid credentials: %s:%s", types.Sanitize(cred[0]), types.MaskSecret(cred[1])),
						Severity:    SevCritical,
						Description: fmt.Sprintf("Login successful at %s (differential verdict vs junk-credential baseline)", actionURL),
						Evidence:    fmt.Sprintf("%s:%s → %d richer than baseline", types.Sanitize(cred[0]), types.MaskSecret(cred[1]), loginResp.StatusCode),
						Metadata:    map[string]string{"verification": "baseline-differential"},
					})

					spawned = append(spawned, &PostLoginCrawlAction{
						username:   cred[0],
						password:   cred[1],
						loginURL:   actionURL,
						formFields: formFields,
					})
					break
				}
			}
		}
		// Rate-limit verdict: enough answered attempts with zero throttling
		// signal is the A07 evidence — the endpoint processed a credential
		// spray without 429, lockout, or progressive delay. When the
		// endpoint DID defend itself the info finding documents the
		// compensating control instead of staying silent.
		if throttle.attempts >= 6 {
			if throttle.throttlingObserved() {
				findings = append(findings, Finding{
					Type:     "login_throttled",
					Severity: SevInfo,
					Name:     fmt.Sprintf("Login endpoint throttles attempts at %s", actionURL),
					Description: fmt.Sprintf(
						"%d auth attempts drew %d×429, %d lockout responses and %d progressive delays — brute force is bounded here",
						throttle.attempts, throttle.throttled, throttle.challenged, throttle.slowed),
					Evidence: actionURL,
				})
			} else {
				findings = append(findings, Finding{
					Type:     "login_no_rate_limit",
					Severity: SevMedium,
					Name:     fmt.Sprintf("No auth throttling: %d login attempts unchallenged", throttle.attempts),
					Description: fmt.Sprintf(
						"%s answered %d consecutive credential attempts with app-level verdicts — no 429, no lockout, no added delay. Credential stuffing is unbounded.",
						actionURL, throttle.attempts),
					Evidence: fmt.Sprintf("%s — %d POSTs, 0 throttled", actionURL, throttle.attempts),
					Metadata: map[string]string{"verification": "throttle-differential"},
				})
			}
		}
		totalSprayed += sprayed
	}

	// The completion summary reports the run's accounting — it must not
	// be suppressed just because the throttle verdict added a finding.
	// Only a verified credential replaces it.
	if len(spawned) == 0 {
		pagesWithForms := 0
		for _, p := range pages {
			if p.Forms > 0 {
				pagesWithForms++
			}
		}
		findings = append(findings, Finding{
			Type:        "login_brute_complete",
			Name:        fmt.Sprintf("Login bruteforce complete — %d forms tested, no valid creds", pagesWithForms),
			Severity:    SevInfo,
			Description: "Tested " + fmt.Sprintf("%d credentials against %d forms (differential validation)", totalSprayed, pagesWithForms),
		})
	}

	return ActionResult{Findings: findings, Actions: spawned}
}

// ── Form extraction: names AND pre-rendered values ──────────────────────
// The previous extractor kept field names only and posted "=test" for any
// field it did not recognise — including hidden CSRF/anti-forgery tokens,
// which modern frameworks validate. The very common "invalid CSRF token"
// failure shape then made login spray conclusions untrustworthy (or
// silently skipped whole endpoints). Hidden inputs now carry their real
// value into the POST body; token-like names are treated as verbatim
// values even when their type attribute is missing.

// formField is one <input> of a form: name, pre-rendered value (hidden
// fields typically carry the anti-CSRF token), and the declared type.
type formField struct {
	name  string
	value string
	ftype string
}

// tokenNameHints are name substrings that identify anti-forgery inputs
// even without a type="hidden" attribute (framework-side naming: Django,
// Rails, PHP, Struts, SAP, Spring Security...).
var tokenNameHints = []string{
	"csrf", "csrftoken", "_token", "xsrf", "xsrf-token", "nonce",
	"authenticity", "antiforgery", "_wpnonce", "__requestverificationtoken",
	"_csrf_token", "anticsrf", "requesttoken",
}

func isTokenLikeField(name string) bool {
	low := strings.ToLower(name)
	for _, h := range tokenNameHints {
		if strings.Contains(low, h) {
			return true
		}
	}
	return false
}

func fieldIsHidden(inputLow string) bool {
	return strings.Contains(inputLow, `type="hidden"`) ||
		strings.Contains(inputLow, "type=hidden") ||
		strings.Contains(inputLow, `type='hidden'`)
}

func extractLoginForm(body string) (action string, fields []formField) {
	lowBody := strings.ToLower(body)
	for i := 0; i < len(lowBody); {
		idx := strings.Index(lowBody[i:], "<form")
		if idx == -1 {
			break
		}
		formStart := i + idx
		closeTag := strings.IndexByte(body[formStart:], '>')
		if closeTag == -1 {
			break
		}

		formTag := body[formStart : formStart+closeTag+1]
		formLow := strings.ToLower(formTag)

		if strings.Contains(formLow, "password") || strings.Contains(formLow, "login") || strings.Contains(formLow, "signin") {
			action = extractAttribute(formTag, "action")
			fields = extractFormFields(body[formStart+closeTag+1:])
			return action, fields
		}

		formContent := body[formStart+closeTag+1:]
		endForm := strings.Index(strings.ToLower(formContent), "</form>")
		if endForm == -1 {
			break
		}

		if strings.Contains(strings.ToLower(formContent[:endForm]), "password") {
			action = extractAttribute(formTag, "action")
			fields = extractFormFields(formContent[:endForm])
			return action, fields
		}

		i = formStart + len(formTag) + endForm + 7
	}
	return "", nil
}

func extractFormFields(content string) []formField {
	var fields []formField
	lowContent := strings.ToLower(content)
	for i := 0; i < len(lowContent); {
		idx := strings.Index(lowContent[i:], "<input")
		if idx == -1 {
			break
		}
		inputStart := i + idx
		closeTag := strings.IndexByte(content[inputStart:], '>')
		if closeTag == -1 {
			break
		}
		inputTag := content[inputStart : inputStart+closeTag+1]
		inputLow := strings.ToLower(inputTag)

		isSubmit := strings.Contains(inputLow, `type="submit"`) || strings.Contains(inputLow, "type=submit")
		if !isSubmit {
			name := extractAttribute(inputTag, "name")
			if name != "" {
				f := formField{
					name:  name,
					value: extractAttribute(inputTag, "value"),
					ftype: "text",
				}
				switch {
				case fieldIsHidden(inputLow):
					f.ftype = "hidden"
				case strings.Contains(inputLow, `type="password"`), strings.Contains(inputLow, "type=password"):
					f.ftype = "password"
				case isTokenLikeField(name):
					f.ftype = "token"
				}
				fields = append(fields, f)
			}
		}
		i = inputStart + closeTag + 1
	}
	return fields
}

func extractAttribute(tag, attr string) string {
	attrLow := strings.ToLower(attr)
	tagLow := strings.ToLower(tag)
	attrIdx := strings.Index(tagLow, attrLow+"=")
	if attrIdx == -1 {
		return ""
	}
	valStart := attrIdx + len(attrLow) + 1
	if valStart >= len(tag) {
		return ""
	}
	quote := tag[valStart]
	if quote == '"' || quote == '\'' {
		end := strings.IndexByte(tag[valStart+1:], quote)
		if end == -1 {
			return ""
		}
		return tag[valStart+1 : valStart+1+end]
	}
	end := strings.IndexAny(tag[valStart:], " >")
	if end == -1 {
		return tag[valStart:]
	}
	return tag[valStart : valStart+end]
}

// buildFormData assembles the POST body from the form's own fields:
//   - user/password fields get the credential under test;
//   - hidden/token fields keep their pre-rendered value (anti-CSRF tokens,
//     "next" targets, state markers) — sending "=test" for them is what
//     made whole classes of modern login pages untestable;
//   - anything else falls back to the historical filler.
func formValueFor(f formField, username, password string) string {
	flow := strings.ToLower(f.name)
	switch {
	case strings.Contains(flow, "user") || strings.Contains(flow, "email") ||
		strings.Contains(flow, "login") || strings.Contains(flow, "name"):
		return username
	case strings.Contains(flow, "pass") || strings.Contains(flow, "pwd"):
		return password
	case f.ftype == "password":
		return password
	case f.ftype == "hidden" || f.ftype == "token" || isTokenLikeField(f.name):
		return f.value
	}
	return "test"
}

func buildFormData(fields []formField, username, password string) string {
	var parts []string
	for _, f := range fields {
		v := formValueFor(f, username, password)
		// Percent-encode name AND value: hidden/CSRF token values frequently
		// contain & = + / % — left raw they either split the body into forged
		// fields or truncate the token, which is why many real login forms
		// never authenticated under the old hand-built concatenation.
		parts = append(parts, url.QueryEscape(f.name)+"="+url.QueryEscape(v))
	}
	return strings.Join(parts, "&")
}

// ── Baseline-differential login verification ─────────────────────────────
// The previous isLoginSuccess() decided from a single response (30x =
// success, magic words on 200). That produced provable false positives on
// two very common real-world shapes:
//   - PRG failure flows (POST → 302 → error page) — a 302 meant "success";
//   - pages carrying static "Welcome/Logout" strings on the error page.
// The verdict is now differential: BEFORE spraying, two junk-credential
// POSTs establish what a failure looks like on this exact endpoint. A
// valid credential may only be claimed on a session/navigation-level delta
// that junk credentials could not reproduce (cookie delta on stable-churn
// endpoints, or a final destination different from the failure one). When
// the baseline is unstable (per-request cookie churn, transport errors),
// signals are downgraded or the spray is skipped — fail-closed.

// The login verdict grammar moved to internal/detect so the --all exploit
// engine consumes the exact same formula (the review found a legacy keyword
// verdict surviving in exploit/login.go — two formulas in one binary would
// drift). These two wrappers keep the hacker call sites unchanged.
type loginFingerprint = detect.LoginShape

func fingerprintLogin(r *types.Response) loginFingerprint {
	return detect.FingerprintLogin(r)
}

func loginVerdict(resp *types.Response, base loginFingerprint, cookiesTrusted bool) bool {
	return detect.LoginVerdict(resp, base, cookiesTrusted)
}

func postLoginForm(ctx context.Context, client *transport.Client, actionURL string, formFields []formField, username, password string) (*types.Response, error) {
	return client.Do(ctx, &types.Request{
		Method: "POST",
		URL:    actionURL,
		Headers: map[string]string{
			"Content-Type": "application/x-www-form-urlencoded",
		},
		Body: []byte(buildFormData(formFields, username, password)),
	})
}

func randLoginJunk() (string, string) {
	u := make([]byte, 8)
	p := make([]byte, 12)
	if _, err := rand.Read(u); err != nil {
		return "junkuser", "junkpassword"
	}
	if _, err := rand.Read(p); err != nil {
		return "junkuser", "junkpassword"
	}
	return "ns_" + hex.EncodeToString(u), hex.EncodeToString(p)
}

// establishLoginBaseline performs two junk-credential POSTs and returns the
// failure fingerprint, the slower baseline latency (the floor a "progressive
// delay" signal must clear), and whether the endpoint's cookie churn is
// stable enough for cookie blobs to act as a success signal.
func establishLoginBaseline(ctx context.Context, client *transport.Client, actionURL string, formFields []formField) (*loginFingerprint, time.Duration, bool) {
	u1, p1 := randLoginJunk()
	r1, err := postLoginForm(ctx, client, actionURL, formFields, u1, p1)
	if err != nil || r1 == nil {
		return nil, 0, false
	}
	u2, p2 := randLoginJunk()
	r2, err := postLoginForm(ctx, client, actionURL, formFields, u2, p2)
	if err != nil || r2 == nil {
		return nil, 0, false
	}
	f1, f2 := fingerprintLogin(r1), fingerprintLogin(r2)
	// Per-request cookie value churn (rotating CSRF/session ids on every
	// response, including failures) makes value deltas meaningless; only
	// name-set changes remain a signal in that case.
	cookiesTrusted := detect.CookiesStable(f1, f2)
	base := f1
	lat := r1.Duration
	if r2.Duration > lat {
		lat = r2.Duration
	}
	return &base, lat, cookiesTrusted
}

// throttleStats accumulates what a credential spray reveals about the
// endpoint's defenses. Throttling is only claimed absent after enough
// answered attempts — a handful of 200s proves nothing.
type throttleStats struct {
	attempts    int
	throttled   int // HTTP 429 or an explicit Retry-After
	challenged  int // 423 Locked
	slowed      int // >3x baseline latency and >1.5s — progressive delay
	baseLatency time.Duration
}

func (t *throttleStats) observe(r *types.Response) {
	if r == nil {
		return
	}
	t.attempts++
	if r.StatusCode == 429 || r.Headers.Get("Retry-After") != "" {
		t.throttled++
	}
	if r.StatusCode == 423 {
		t.challenged++
	}
	if t.baseLatency > 0 && r.Duration > 3*t.baseLatency && r.Duration > 1500*time.Millisecond {
		t.slowed++
	}
}

// throttlingObserved reports whether the endpoint defended itself at any
// point during the spray. A majority of slowed responses counts: an
// endpoint that answers each attempt 4x slower IS rate limiting, just
// politely.
func (t *throttleStats) throttlingObserved() bool {
	return t.throttled > 0 || t.challenged > 0 || t.slowed > t.attempts/2
}
