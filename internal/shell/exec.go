package shell

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/NICE-DEV226/nice-Scan/internal/engine"
	"github.com/NICE-DEV226/nice-Scan/internal/exploit"
	"github.com/NICE-DEV226/nice-Scan/internal/fingerprint"
	"github.com/NICE-DEV226/nice-Scan/internal/output"
	"github.com/NICE-DEV226/nice-Scan/internal/transport"
	"github.com/NICE-DEV226/nice-Scan/internal/types"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// Command execution: runs scan/audit/tech/tls/exploit against the
// session target through the shared transport, plus clipboard support.

func (m *Model) exec(cmd string, target string, o runOpts) tea.Cmd {
	return func() tea.Msg {
		// Interactive targets are user-typed. Bind operator credentials to
		// that host for this command: the shared shell client must not send
		// them to other origins the scan may touch (redirects, crawl).
		target, scope := shellTargetScope(target)
		// The interactive scan commands share one client across targets, so
		// the destination boundary is re-armed per command exactly like the
		// credential scope. Without this the shell silently ran with no
		// target allow-list: redirects could carry probes to any host even
		// though the CLI defaults EnforceScope on.
		if m.cfg.EnforceScope {
			if scope == "" {
				return cmdResultMsg{
					output.WarnStyle.Render("  refused: target has no usable host for the scope boundary — not scanned"),
				}
			}
			m.client.SetTargetScope(scope)
		}
		if scope != "" {
			m.client.SetCredScope(scope)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()

		var lines []string
		var findings []types.Finding
		var stats engine.ScanStats

		switch cmd {
		case "scan":
			scanner := engine.NewScanner(m.cfg, m.client)
			scanner.RegisterAnalyzers(
				fingerprint.New(),
				engine.NewHeaderAnalyzer(),
				engine.NewTLSAnalyzer(),
				engine.NewExposureAnalyzer(),
				engine.NewSQLiAnalyzer(),
				engine.NewXSSAnalyzer(scanner.XSSCanary()),
				engine.NewCORSAnalyzer(),
				engine.NewHTTPMethodsAnalyzer(),
				engine.NewTokenExtractor(),
				engine.NewAuthAnalyzer(),
				engine.NewPrivilegeEscalationAnalyzer(),
				engine.NewDataExtractionAnalyzer(),
			)
			m.seedStack(scanner, target)
			result := scanner.Scan(ctx, []string{target})
			m.cacheStacks(scanner)
			findings = result.Findings
			stats = result.Stats
			lines = append(m.renderStacks(result.Stacks), m.renderFindings(result.Findings, result.Stats)...)

		case "tech":
			scanner := engine.NewScanner(m.cfg, m.client)
			scanner.RegisterAnalyzer(fingerprint.New())
			m.seedStack(scanner, target)
			result := scanner.Scan(ctx, []string{target})
			m.cacheStacks(scanner)
			findings = result.Findings
			stats = result.Stats
			lines = append(m.renderStacks(result.Stacks), m.renderFindings(result.Findings, result.Stats)...)

		case "tls":
			scanner := engine.NewScanner(m.cfg, m.client)
			scanner.RegisterAnalyzer(engine.NewTLSAnalyzer())
			result := scanner.Scan(ctx, []string{target})
			findings = result.Findings
			stats = result.Stats
			lines = m.renderFindings(result.Findings, result.Stats)

		case "audit":
			m.cfg.Verbose = true
			scanner := engine.NewScanner(m.cfg, m.client)
			scanner.RegisterAnalyzers(
				fingerprint.New(),
				engine.NewHeaderAnalyzer(),
				engine.NewTLSAnalyzer(),
				engine.NewExposureAnalyzer(),
				engine.NewSQLiAnalyzer(),
				engine.NewXSSAnalyzer(scanner.XSSCanary()),
				engine.NewCORSAnalyzer(),
				engine.NewHTTPMethodsAnalyzer(),
				engine.NewTokenExtractor(),
				engine.NewAuthAnalyzer(),
				engine.NewPrivilegeEscalationAnalyzer(),
				engine.NewDataExtractionAnalyzer(),
			)
			m.seedStack(scanner, target)
			result := scanner.Scan(ctx, []string{target})
			m.cacheStacks(scanner)
			findings = result.Findings
			stats = result.Stats
			lines = append(m.renderStacks(result.Stacks), m.renderFindings(result.Findings, result.Stats)...)

		case "exploit":
			// The exploit service owns the boundary: scope and consent from
			// the operator's config, a client of its own. A target the shell
			// could not turn into a scope is refused before any module runs.
			//
			// Supabase discovery runs first: the project hosts the target's
			// own JS names are its real backend and must join the scope
			// before the scoped client exists. Discovery only GETs the
			// target and same-origin bundles — read-only, no consent.
			supaRefs := exploit.DiscoverSupabaseBackends(ctx, m.client, target)
			scopeList := []string{scope}
			for _, r := range supaRefs {
				if h := transport.HostDomain(r.ProjectURL); h != "" {
					scopeList = append(scopeList, h)
				}
			}
			exp, err := exploit.NewService(exploit.ServiceOptions{
				Config: m.cfg,
				Scope:  scopeList,
				Target: target,
			})
			if err != nil {
				lines = append(lines, output.WarnStyle.Render("  exploit refused: "+err.Error()))
				break
			}
			defer func() { _ = exp.Close() }()
			if o.cookie != "" {
				exp.SetAuthCookie(o.cookie, "shell --cookie")
			}

			var expLines []string
			expLines = append(expLines, "")
			reqs := 0

			// Supabase backend audit: read-only PostgREST/GoTrue probes
			// under the discovered anon key; the signup privesc replay
			// creates accounts so it stays behind consent like the rest.
			expLines = append(expLines, output.Section("Supabase Backend"))
			if len(supaRefs) == 0 {
				expLines = append(expLines, output.MutedStyle.Render(
					"  — no Supabase project referenced by the target's pages or JS bundles",
				))
			}
			for _, ref := range supaRefs {
				keyState := "no key in bundle"
				if ref.AnonKey != "" {
					keyState = "anon key (" + ref.KeyRole + ")"
				}
				expLines = append(expLines, output.MutedStyle.Render(
					fmt.Sprintf("  project %s — %s; surface: %d table(s), %d rpc(s), %d function(s)",
						types.Sanitize(ref.ProjectURL), keyState, len(ref.Tables), len(ref.RPCs), len(ref.Functions)),
				))
				rep := exp.AuditSupabase(ctx, ref)
				reqs += rep.Requests
				if rep.SchemaExposed {
					expLines = append(expLines, lipgloss.NewStyle().Foreground(clCoral).Padding(0, 6).Render(
						fmt.Sprintf("  ✓ PostgREST schema document exposed — %d table(s) named by the API itself", len(rep.SchemaTables)),
					))
				}
				exposed := 0
				for _, hit := range rep.Tables {
					switch {
					case hit.Exposed:
						exposed++
						totalText := ""
						if hit.Total != "" {
							totalText = " (table reports ~" + hit.Total + " rows)"
						}
						expLines = append(expLines, lipgloss.NewStyle().Foreground(clCoral).Padding(0, 6).Render(
							fmt.Sprintf("  ✓ %s → 200, %d row(s) visible to anonymous%s", types.Sanitize(hit.Table), hit.Rows, totalText),
						))
					case hit.Status == 200:
						expLines = append(expLines, output.MutedStyle.Render(
							fmt.Sprintf("  ○ %s → reachable, no rows returned", types.Sanitize(hit.Table)),
						))
					case hit.Status == 401 || hit.Status == 403:
						// protected — the honest majority, keep quiet
					default:
						expLines = append(expLines, output.MutedStyle.Render(
							fmt.Sprintf("  ○ %s → %s", types.Sanitize(hit.Table), types.Sanitize(hit.Note)),
						))
					}
				}
				if exposed == 0 && !rep.SchemaExposed {
					expLines = append(expLines, output.MutedStyle.Render(
						"  — anonymous reads refused or empty across probed tables: RLS held",
					))
				}
				if m.cfg.Destructive {
					results, serr := exp.SupabaseSignupProbe(ctx, ref)
					if serr != nil {
						expLines = append(expLines, output.WarnStyle.Render(
							"  signup probe refused: "+serr.Error(),
						))
					}
					for _, r := range results {
						cl := clMuted
						status := "○"
						if r.Privileged {
							cl = clCoral
							status = "✓"
						} else if r.Session {
							status = "!"
						}
						clean := ""
						if r.Session && !r.Cleaned {
							clean = " (probe account NOT self-deleted — residue)"
						}
						expLines = append(expLines, lipgloss.NewStyle().Foreground(cl).Padding(0, 6).Render(
							fmt.Sprintf("  %s signup role=%s → %d (%s)%s", status, types.Sanitize(r.Role), r.Status, truncate(r.Evidence, 70), clean),
						))
					}
				} else {
					expLines = append(expLines, output.MutedStyle.Render(
						"  signup privilege probe withheld — creates accounts; type \"consent on\" to grant it",
					))
				}
			}
			expLines = append(expLines, "")

			// Login: --creds is one explicit operator-owned attempt; otherwise
			// the 40-pair spray. Both POST to the target, so they need
			// in-session consent ("consent on" or start with --destructive).
			if m.cfg.Destructive {
				expLines = append(expLines, output.Section("Login Bruteforce"))
				switch {
				case o.creds != "":
					user, pass, ok := strings.Cut(o.creds, ":")
					if !ok || user == "" || pass == "" {
						expLines = append(expLines, output.MutedStyle.Render("  --creds wants user:pass — login skipped"))
					} else {
						a := exp.TryLogin(ctx, target, exploit.Credential{User: user, Pass: pass, Desc: "operator-supplied"})
						if a != nil {
							reqs++
							expLines = append(expLines, loginRow(*a))
							if a.Success && a.SetCookie != "" && exp.AttachHarvestedSession(a.SetCookie, "login "+a.Username) {
								expLines = append(expLines, output.MutedStyle.Render("  ✓ valid credential — session captured, --access will use it"))
							}
						}
					}
				default:
					loginResults, loginErr := exp.BruteforceLogin(ctx, target, exploit.CommonCredentials)
					if loginErr != nil {
						expLines = append(expLines, output.WarnStyle.Render("  login refused: "+loginErr.Error()))
					} else {
						reqs += len(loginResults)
						valid := 0
						for _, r := range loginResults {
							if r.Success {
								valid++
								expLines = append(expLines, loginRow(r))
								if r.SetCookie != "" && exp.AttachHarvestedSession(r.SetCookie, "login "+r.Username) {
									expLines = append(expLines, output.MutedStyle.Render("  ✓ valid credential — session captured (cookie "+exploit.ShortCookie(r.SetCookie)+"), --access will use it"))
								}
							}
						}
						expLines = append(expLines, output.MutedStyle.Render(fmt.Sprintf("  %d credential pair(s) tested — %d valid", len(loginResults), valid)))
					}
				}
				expLines = append(expLines, "")
			} else {
				expLines = append(expLines, output.MutedStyle.Render(
					`  login withheld — state-modifying. Type "consent on" to grant it (then retry, or pass --creds u:p).`,
				))
				expLines = append(expLines, "")
			}

			// Discovered Credential Access: a pair the target itself leaked
			// (JSON / form / base64 Basic on its login + admin pages), aimed at
			// its own form through the same differential verdict. Consent-gated.
			if m.cfg.Destructive {
				disc := exp.DiscoverCredentialPairs(ctx, target)
				if len(disc) > 0 {
					expLines = append(expLines, output.Section("Discovered Credential Access"))
					proven := 0
					for _, c := range disc {
						a := exp.TryLogin(ctx, target, c)
						shown := types.Sanitize(c.User) + " " + types.MaskSecret(c.Pass)
						if a != nil && a.Success {
							proven++
							expLines = append(expLines, output.MutedStyle.Render(fmt.Sprintf("  ✓ leaked pair VERIFIED (%s → %d): session captured — --access shows what it reaches", shown, a.StatusCode)))
						} else {
							expLines = append(expLines, output.MutedStyle.Render(fmt.Sprintf("  ! leaked pair (%s) exposed but not accepted on login — still a reportable leak", shown)))
						}
					}
					if proven == 0 {
						expLines = append(expLines, output.MutedStyle.Render(fmt.Sprintf("  %d pair(s) discovered; none verified as login-capable", len(disc))))
					}
					expLines = append(expLines, "")
				}
			}

			// Role / Privilege Escalation (differential, consent-gated).
			if m.cfg.Destructive {
				expLines = append(expLines, output.Section("Role / Privilege Escalation"))
				roleResults, roleErr := exp.RoleTampering(ctx, target)
				if roleErr != nil {
					expLines = append(expLines, output.WarnStyle.Render("  role module refused: "+roleErr.Error()))
				} else {
					reqs += len(roleResults)
					found := false
					for _, r := range roleResults {
						if !r.Success {
							continue
						}
						found = true
						expLines = append(expLines, lipgloss.NewStyle().Foreground(clCoral).Padding(0, 4).Render(
							fmt.Sprintf("  ✓ %s=%s %s → %d", types.Sanitize(r.Parameter), types.Sanitize(r.Value), r.Method, r.StatusCode),
						))
						if len(expLines) > 20 {
							break
						}
					}
					if !found {
						expLines = append(expLines, output.MutedStyle.Render("  — no role parameter affected privilege over the control round"))
					}
				}
				expLines = append(expLines, "")
			}

			// IDOR Enumeration (read-only): per-endpoint modal baseline, same
			// as the exploit command — an absolute size heuristic painted
			// ordinary pages as hits; a referent matters only vs its OWN endpoint.
			idorStart, idorEnd := 1, 5
			if o.all && o.idor == "" {
				idorEnd = 20
			}
			if o.idor != "" {
				if _, err := fmt.Sscanf(o.idor, "%d-%d", &idorStart, &idorEnd); err != nil {
					idorStart, idorEnd = 1, 5
				}
			}
			if idorStart <= 0 || idorEnd < idorStart {
				idorStart, idorEnd = 1, 5
			}
			if idorEnd-idorStart+1 > exploit.MaxIDORSpan {
				idorEnd = idorStart + exploit.MaxIDORSpan - 1
			}
			expLines = append(expLines, output.Section(fmt.Sprintf("IDOR Enumeration (%d-%d)", idorStart, idorEnd)))
			idorResults := exp.IDOREnumeration(ctx, target, "", idorStart, idorEnd)
			reqs += len(idorResults)
			surfaceMode := map[string]int{}
			{
				hists := map[string]map[int]int{}
				for _, r := range idorResults {
					if hists[r.Surface] == nil {
						hists[r.Surface] = map[int]int{}
					}
					hists[r.Surface][r.BodySize]++
				}
				for surf, counts := range hists {
					best, mode := -1, 0
					for size, c := range counts {
						if c > best {
							mode, best = size, c
						}
					}
					surfaceMode[surf] = mode
				}
			}
			notable := 0
			for _, r := range idorResults[:min(len(idorResults), 10)] {
				cl := clMuted
				if base, ok := surfaceMode[r.Surface]; ok && absInt(r.BodySize-base) > 100 {
					cl = clCoral
					notable++
				}
				expLines = append(expLines, lipgloss.NewStyle().Foreground(cl).Padding(0, 4).Render(
					fmt.Sprintf("  %s=%d → %d (%d bytes)", r.ParamType, r.ID, r.StatusCode, r.BodySize),
				))
			}
			if notable == 0 {
				expLines = append(expLines, output.MutedStyle.Render(
					"  — every id within each endpoint returned the same size: identifier ignored or consistently authorized",
				))
			}
			expLines = append(expLines, "")

			// Token / Session Reuse (read-only): harvest real JWTs and session
			// cookies, replay them on protected endpoints. An empty harvest is
			// an honest skip — no placeholder is ever probed.
			expLines = append(expLines, output.Section("Token / Session Reuse"))
			tokens, discoveredCookies, jsPaths := exp.DiscoverTokens(ctx, target)
			if o.cookie != "" {
				discoveredCookies = append(discoveredCookies, o.cookie)
			}
			// Same as the CLI: a session harvested by login/register in
			// this run is the best reuse candidate and must be replayed.
			if harvested, _ := exp.AuthCookie(); harvested != "" && !slices.Contains(discoveredCookies, harvested) {
				discoveredCookies = append(discoveredCookies, harvested)
			}
			reuseShown := 0
			reuseHits := 0
			for _, r := range exp.TryTokenReuse(ctx, tokens, target, jsPaths...) {
				if reuseShown >= 4 {
					break
				}
				if r.Success {
					reuseHits++
				}
				reuseShown++
				expLines = append(expLines, renderReuseRow(r))
			}
			for _, r := range exp.TrySessionReuse(ctx, discoveredCookies, target, jsPaths...) {
				if reuseShown >= 4 {
					break
				}
				if r.Success {
					reuseHits++
				}
				reuseShown++
				expLines = append(expLines, renderReuseRow(r))
			}
			if reuseShown == 0 {
				expLines = append(expLines, output.MutedStyle.Render("  — no reusable token or session discovered: nothing to test"))
			} else {
				expLines = append(expLines, output.MutedStyle.Render(fmt.Sprintf("  %d token/session replay(s) tested — %d granted access", reuseShown, reuseHits)))
			}
			expLines = append(expLines, "")

			// Admin Access Verification (differential): the module that actually
			// answers "what does this session reach" — replays admin paths anon
			// vs with the harvested session and reports only REAL gains.
			expLines = append(expLines, output.Section("Admin Access Verification (differential)"))
			accessResults := exp.VerifiedAdminAccess(ctx, target)
			verified := 0
			sawNoSession := false
			for _, r := range accessResults {
				if r.Path == "(no session)" {
					sawNoSession = true
					expLines = append(expLines, output.MutedStyle.Render("  ○ "+truncate(r.Evidence, 92)))
					continue
				}
				cl := clMuted
				status := "○"
				if r.Success {
					cl = clCoral
					status = "✓"
					verified++
				}
				expLines = append(expLines, lipgloss.NewStyle().Foreground(cl).Padding(0, 4).Render(
					fmt.Sprintf("  %s %s → anon %d / session %d (%s)", status, r.Path, r.Anonymous, r.WithSess, truncate(r.Evidence, 64)),
				))
			}
			if cookie, source := exp.AuthCookie(); cookie != "" {
				expLines = append(expLines, output.MutedStyle.Render(
					fmt.Sprintf("  session in use: %s (source: %s)", exploit.ShortCookie(cookie), types.Sanitize(source)),
				))
			}
			if verified == 0 && !sawNoSession {
				expLines = append(expLines, output.MutedStyle.Render("  — no admin path answered differently with the session: no verified access gain"))
			}

			expLines = append(expLines, "")
			expLines = append(expLines, lipgloss.NewStyle().Foreground(clMuted).Padding(0, 2).Render(
				fmt.Sprintf("  Exploit completed — %d request(s)", reqs),
			))

			lines = expLines
		}

		m.session.add(target, findings, stats.Completed, stats.Duration)

		return cmdResultMsg(lines)
	}
}

// seedStack hands the session-cached fingerprint to a fresh scanner (known
// stacks skip phase-1 entirely), and cacheStacks stores what the scan just
// classified — one stack read per target for the whole shell session.
func (m *Model) seedStack(s *engine.Scanner, target string) {
	if st, ok := m.stacks[target]; ok {
		s.SeedStack(target, st)
	}
}

func (m *Model) cacheStacks(s *engine.Scanner) {
	for t, st := range s.Stacks() {
		if st.Known() {
			m.stacks[t] = st
		}
	}
}

// ── Clipboard (OSC 52) ────────────────────────────────────────────────────

var rxANSI = regexp.MustCompile("\x1b\\[[0-9;]*[a-zA-Z]|\x1b\\][^\x07]*\x07")

func stripANSI(s string) string { return rxANSI.ReplaceAllString(s, "") }

// writeClipboard emits an OSC 52 copy sequence. The payload is base64 of the
// text, so no ESC/BEL from the content can break out of the sequence — this is
// an operator-initiated copy, not remote-influenced text smuggled to the
// terminal (the attack types Sanitize defends against).
func writeClipboard(s string) {
	enc := base64.StdEncoding.EncodeToString([]byte(s))
	_, _ = os.Stdout.WriteString("\x1b]52;c;" + enc + "\x07")
}

// copyOutput strips styling from the given block and copies the plain text,
// reporting how much landed (a terminal without OSC 52 support simply no-ops,
// so the line count is the honest signal).
func (m *Model) copyOutput(lines []string, scope string) tea.Cmd {
	plain := make([]string, 0, len(lines))
	for _, l := range lines {
		plain = append(plain, stripANSI(l))
	}
	text := strings.TrimRight(strings.Join(plain, "\n"), "\n ")
	return func() tea.Msg {
		if strings.TrimSpace(text) == "" {
			return cmdNoticeMsg([]string{output.MutedStyle.Render("  Nothing to copy yet.")})
		}
		writeClipboard(text)
		return cmdNoticeMsg([]string{output.MutedStyle.Render(
			fmt.Sprintf("  Copied %s to clipboard (%d line(s), %d bytes).", scope, len(plain), len(text)),
		)})
	}
}

// ── Inline flags + exploit row renderers ──────────────────────────────────

// runOpts carries per-command options parsed from a typed command line so the
// shell matches the CLI instead of silently dropping everything after the URL.
type runOpts struct {
	creds  string
	cookie string
	idor   string
	all    bool
}

func parseRunArgs(args []string) (string, runOpts) {
	var target string
	var o runOpts
	for i := 0; i < len(args); i++ {
		a := args[i]
		next := func() (string, bool) {
			if i+1 < len(args) {
				v := args[i+1]
				i++
				return v, true
			}
			return "", false
		}
		switch {
		case a == "--creds":
			if v, ok := next(); ok {
				o.creds = v
			}
		case strings.HasPrefix(a, "--creds="):
			o.creds = strings.TrimPrefix(a, "--creds=")
		case a == "--cookie":
			if v, ok := next(); ok {
				o.cookie = v
			}
		case strings.HasPrefix(a, "--cookie="):
			o.cookie = strings.TrimPrefix(a, "--cookie=")
		case a == "--idor":
			if v, ok := next(); ok {
				o.idor = v
			}
		case strings.HasPrefix(a, "--idor="):
			o.idor = strings.TrimPrefix(a, "--idor=")
		case a == "--all":
			o.all = true
		case strings.HasPrefix(a, "-"):
			// Unknown flag: ignore it rather than mistake it for the target.
		default:
			if target == "" {
				target = a
			}
		}
	}
	return target, o
}

func loginRow(r exploit.LoginAttempt) string {
	cl, sym := clMuted, "✗"
	if r.Success {
		cl, sym = clCoral, "✓"
	}
	shown := types.Sanitize(r.Username)
	if r.Success {
		shown += ":" + types.MaskSecret(r.Password)
	}
	return lipgloss.NewStyle().Foreground(cl).Padding(0, 4).Render(
		fmt.Sprintf("  %s %s → %d", sym, shown, r.StatusCode),
	)
}

func renderReuseRow(r exploit.TokenReuseAttempt) string {
	cl := clMuted
	if r.Success {
		cl = clCoral
	}
	return lipgloss.NewStyle().Foreground(cl).Padding(0, 4).Render(
		fmt.Sprintf("  %s %s → %d", types.Sanitize(truncate(r.Token, 40)), types.Sanitize(r.Endpoint), r.StatusCode),
	)
}
