package shell

import (
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/NICE-DEV226/nice-Scan/internal/fingerprint"
	"github.com/NICE-DEV226/nice-Scan/internal/output"
	"github.com/NICE-DEV226/nice-Scan/internal/transport"
	"github.com/NICE-DEV226/nice-Scan/internal/types"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

var (
	// Surfaces — sourced from the shared design system.
	clBorder = output.Line
	clPrompt = output.Accent
	clName   = output.Ink
	clMuted  = output.Muted
	clDim    = output.Faint
	clCoral  = output.Fail

	// Styles
	promptStyle = lipgloss.NewStyle().Foreground(clPrompt).Bold(true)

	panelSep = lipgloss.NewStyle().Foreground(clBorder).Render(strings.Repeat("─", 72))

	severityLabel = map[types.Severity]string{
		types.SeverityCritical: "CRITICAL",
		types.SeverityHigh:     "HIGH",
		types.SeverityMedium:   "MEDIUM",
		types.SeverityLow:      "LOW",
		types.SeverityInfo:     "INFO",
	}

	severitySym = map[types.Severity]string{
		types.SeverityCritical: "■",
		types.SeverityHigh:     "■",
		types.SeverityMedium:   "◆",
		types.SeverityLow:      "◇",
		types.SeverityInfo:     "○",
	}

	commands = []struct {
		name string
		desc string
		args string
	}{
		{"scan", "Full security scan (passive + active)", "<url>"},
		{"audit", "Deep audit with ALL checks + verbose", "<url>"},
		{"exploit", "Active exploitation chain (login, privesc, IDOR, token, discovered creds, access)", "<url> [--creds u:p] [--all]"},
		{"tech", "Technology detection (165 signatures)", "<url>"},
		{"tls", "TLS/SSL configuration analysis", "<url>"},
		{"consent", "Grant/revoke state-modifying consent", "[on|off]"},
		{"copy", "Copy last command output to clipboard (OSC 52)", "[all]"},
		{"history", "Show entered commands", ""},
		{"clear", "Clear output", ""},
		{"list", "Show session targets and findings", ""},
		{"help", "Show available commands", ""},
		{"exit", "Exit the shell", ""},
	}
)

type session struct {
	targets  []string
	findings []types.Finding
	requests int
	duration time.Duration
	mu       sync.Mutex
}

func absInt(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

func (s *session) add(target string, findings []types.Finding, reqs int, dur time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.targets = append(s.targets, target)
	s.findings = append(s.findings, findings...)
	s.requests += reqs
	s.duration += dur
}

type Model struct {
	input textinput.Model

	output  []string
	session session
	cfg     *types.Config
	client  *transport.Client
	// stacks caches the classified server-side profile per target for the
	// whole shell session: the fingerprint is read once, then every later
	// scan/fuzz command conditions on it without re-fetching the homepage.
	stacks       map[string]fingerprint.Stack
	history      []string
	histIdx      int
	lastOutput   []string
	ready        bool
	quitting     bool
	width        int
	height       int
	scrollOffset int
}

func NewModel(cfg *types.Config) (*Model, error) {
	ti := textinput.New()
	ti.Placeholder = "Type a command (help for list)"
	ti.PromptStyle = promptStyle
	ti.Cursor.Style = lipgloss.NewStyle().Foreground(clPrompt)
	ti.CharLimit = 256
	ti.Width = 60
	ti.Focus()

	shellClientOpts := []transport.ClientOption{
		transport.WithTimeout(cfg.Timeout),
		transport.WithRetries(cfg.Retries),
		transport.WithFollowRedirects(cfg.FollowRedirects),
		transport.WithMaxRedirects(cfg.MaxRedirects),
		// Parity with the CLI paths: the shell previously dropped the
		// operator's proxy, cookie and header credentials, so scans run
		// from the interactive session on an authenticated app looked
		// like an unauthenticated client (missed findings / different
		// server behavior).
		transport.WithProxy(cfg.Proxy),
		// --block-internal is baked into the dialer at construction: the
		// shell previously dropped it, so the guard the flag promises was
		// silently disarmed for every interactive scan.
		transport.WithPrivateNetworkAllowed(!cfg.BlockInternal),
	}
	if cfg.Cookie != "" {
		shellClientOpts = append(shellClientOpts, transport.WithCookie(cfg.Cookie))
	}
	if len(cfg.Headers) > 0 {
		shellClientOpts = append(shellClientOpts, transport.WithHeaders(cfg.Headers))
	}
	if cfg.RateLimit > 0 {
		shellClientOpts = append(shellClientOpts, transport.WithRateLimit(cfg.RateLimit))
	}
	client := transport.NewClient(shellClientOpts...)

	welcome := []string{
		"",
		output.Section("nice-scan shell"),
		"",
		lipgloss.NewStyle().Foreground(clMuted).Padding(0, 2).Render("  scan <url>   Full security scan (all modules)"),
		lipgloss.NewStyle().Foreground(clMuted).Padding(0, 2).Render("  audit <url>  Deep audit, verbose, HTML report"),
		lipgloss.NewStyle().Foreground(clMuted).Padding(0, 2).Render("  exploit <url>  Login · privesc · IDOR · token · discovered creds · access"),
		lipgloss.NewStyle().Foreground(clMuted).Padding(0, 2).Render("  tech <url>   Technology fingerprinting"),
		lipgloss.NewStyle().Foreground(clMuted).Padding(0, 2).Render("  tls <url>    TLS/SSL configuration analysis"),
		lipgloss.NewStyle().Foreground(clMuted).Padding(0, 2).Render("  help         Full command list  ·  exit  Quit"),
		"",
		lipgloss.NewStyle().Foreground(clDim).Padding(0, 2).Render("  ↑/↓: command history  ·  Tab: autocomplete  ·  PgUp/PgDn: scroll  ·  Ctrl+Y / copy: clipboard  ·  Ctrl+C: quit"),
		"",
	}
	m := &Model{
		input:        ti,
		cfg:          cfg,
		client:       client,
		stacks:       map[string]fingerprint.Stack{},
		output:       welcome,
		histIdx:      0,
		scrollOffset: 0,
	}

	return m, nil
}

func (m *Model) Init() tea.Cmd {
	return tea.Batch(
		textinput.Blink,
		tea.SetWindowTitle("NICE_SCAN — Interactive Shell"),
	)
}

type cmdResultMsg []string

// cmdNoticeMsg appends lines to the scrollback WITHOUT replacing the copy
// buffer: a `copy` confirmation must not become the thing the next Ctrl+Y
// copies over the command output the operator actually wanted.
type cmdNoticeMsg []string

func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		m.ready = true
		return m, nil

	case tea.MouseMsg:
		if msg.Action == tea.MouseActionPress {
			switch msg.Button {
			case tea.MouseButtonWheelUp:
				m.scrollOffset += 2
				m.clampScroll()
				return m, nil
			case tea.MouseButtonWheelDown:
				m.scrollOffset -= 2
				m.clampScroll()
				return m, nil
			}
		}
		var cmd tea.Cmd
		m.input, cmd = m.input.Update(msg)
		return m, cmd

	case tea.KeyMsg:
		switch msg.String() {
		case "ctrl+c":
			m.quitting = true
			return m, tea.Quit

		case "tab":
			m.autocomplete()
			return m, nil

		case "up":
			m.recallHistory(-1)
			return m, nil

		case "down":
			m.recallHistory(1)
			return m, nil

		case "ctrl+y":
			return m, m.copyOutput(m.lastOutput, "last output")

		case "shift+up", "pgup":
			m.scrollOffset += 3
			m.clampScroll()
			return m, nil

		case "shift+down", "pgdown":
			m.scrollOffset -= 3
			m.clampScroll()
			return m, nil

		case "home":
			m.scrollOffset = m.maxScrollOffset()
			m.clampScroll()
			return m, nil

		case "end":
			m.scrollOffset = 0
			return m, nil

		case "enter":
			line := strings.TrimSpace(m.input.Value())
			if line == "" {
				return m, nil
			}

			m.pushHistory(line)
			m.input.Reset()
			m.scrollOffset = 0

			m.output = append(m.output, promptStyle.Render("❯ "+line))

			cmd, args := parseLine(line)
			switch cmd {
			case "exit", "quit", "q":
				m.quitting = true
				return m, tea.Quit
			case "clear", "cls":
				m.output = nil
				return m, nil
			case "help", "?":
				lines := m.helpText()
				m.output = append(m.output, lines...)
				m.lastOutput = lines
				return m, nil
			case "list", "ls":
				lines := m.listSession()
				m.output = append(m.output, lines...)
				m.lastOutput = lines
				return m, nil
			case "consent":
				state := "off"
				if m.cfg.Destructive {
					state = "on"
				}
				arg := ""
				if len(args) > 0 {
					arg = strings.ToLower(args[0])
				}
				switch arg {
				case "on":
					m.cfg.Destructive = true
					m.output = append(m.output,
						output.WarnStyle.Render(`  ⚠ consent granted — state-modifying modules (login spray, role tampering) may now POST to targets.`),
						output.FaintStyle.Render("  Revoke with 'consent off'. Authorized targets only."),
					)
				case "off":
					m.cfg.Destructive = false
					m.output = append(m.output,
						output.MutedStyle.Render("  consent revoked — state-modifying modules withheld again."),
					)
				default:
					m.output = append(m.output,
						output.MutedStyle.Render("  destructive consent: "+state),
						output.FaintStyle.Render("  usage: consent on | consent off"),
					)
				}
				return m, nil
			case "copy":
				scope, src := "last output", m.lastOutput
				if len(args) > 0 && strings.EqualFold(args[0], "all") {
					scope, src = "full scrollback", m.output
				}
				return m, m.copyOutput(src, scope)
			case "history":
				lines := m.historyText()
				m.output = append(m.output, lines...)
				m.lastOutput = lines
				return m, nil
			case "scan", "audit", "tech", "tls":
				if len(args) == 0 || strings.HasPrefix(args[0], "-") {
					m.output = append(m.output, lipgloss.NewStyle().Foreground(clCoral).Render("  Missing URL. Usage: "+cmd+" <url>"))
					return m, nil
				}
				return m, m.exec(cmd, args[0], runOpts{})
			case "exploit":
				target, o := parseRunArgs(args)
				if target == "" {
					m.output = append(m.output, lipgloss.NewStyle().Foreground(clCoral).Render("  Missing URL. Usage: exploit <url> [--creds u:p] [--cookie n=v] [--idor 1-50] [--all]"))
					return m, nil
				}
				return m, m.exec("exploit", target, o)
			default:
				m.output = append(m.output, lipgloss.NewStyle().Foreground(clCoral).Render("  Unknown command: "+cmd))
				m.output = append(m.output, lipgloss.NewStyle().Foreground(clMuted).Render("  Type 'help' for available commands."))
				return m, nil
			}
		}

	case cmdResultMsg:
		m.output = append(m.output, msg...)
		m.lastOutput = []string(msg)
		m.scrollOffset = 0
		return m, nil

	case cmdNoticeMsg:
		m.output = append(m.output, msg...)
		m.scrollOffset = 0
		return m, nil
	}

	var cmd tea.Cmd
	m.input, cmd = m.input.Update(msg)
	return m, cmd
}

func (m *Model) View() string {
	if !m.ready {
		return output.RenderLogoCompact() + "\n\n" + lipgloss.NewStyle().Foreground(clMuted).Render("  Initializing...")
	}

	var b strings.Builder

	b.WriteString(output.RenderLogoCompact())
	b.WriteString("\n")

	sessionInfo := m.session.display()
	if sessionInfo != "" {
		b.WriteString(lipgloss.NewStyle().Foreground(clMuted).Padding(0, 2).Render(sessionInfo))
		b.WriteString("\n")
		b.WriteString(lipgloss.NewStyle().Foreground(clDim).Padding(0, 2).Render(panelSep))
		b.WriteString("\n")
	}

	visible := m.output
	pageSize := m.scrollPageSize()
	if len(visible) > pageSize {
		start := len(visible) - pageSize - m.scrollOffset
		if start < 0 {
			start = 0
		}
		end := start + pageSize
		if end > len(visible) {
			end = len(visible)
		}
		visible = visible[start:end]
	}

	for _, line := range visible {
		b.WriteString(line)
		b.WriteString("\n")
	}

	b.WriteString("\n")
	scrollInfo := ""
	total := len(m.output)
	showing := len(visible)
	if total > showing {
		scrollInfo = fmt.Sprintf("  (pg↑↓ scroll · %d/%d lines)", showing, total)
	}
	b.WriteString(lipgloss.NewStyle().Foreground(clDim).Padding(0, 2).Render(panelSep + scrollInfo))
	b.WriteString("\n")
	b.WriteString("\n")
	b.WriteString(m.input.View())

	return lipgloss.NewStyle().Padding(0, 2).Render(b.String())
}

// shellTargetScope normalizes a user-typed interactive target and derives
// the credential scope to bind for the shell's shared client for that one
// command. Normalized target is always returned; scope is empty when the
// input is degenerate (scheme-detection is case-insensitive, pseudo-hosts
// like "https" or colon artifacts must never become a credential scope).
func shellTargetScope(target string) (normalized, scope string) {
	lower := strings.ToLower(target)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		target = "https://" + target
	}
	normalized = strings.TrimRight(target, "/")
	scope = transport.HostDomain(normalized)
	// Degenerate inputs must fail closed: an empty or colon-artifact host
	// (":", "::", ...) would otherwise become the credential scope — and a
	// single-label name like "https" is resolvable inside corporate search
	// domains, so operator cookies must never bind to it.
	if parsed, err := url.Parse(normalized); err != nil || parsed.Host == "" || strings.HasPrefix(parsed.Host, ":") {
		return normalized, ""
	}
	return normalized, scope
}

func (m *Model) Close() {
	if m.client != nil {
		// Close frees transport resources shared with the session; a
		// close error at this point has no interactive recovery path.
		_ = m.client.Close()
	}
}
