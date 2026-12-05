package shell

import (
	"fmt"
	"strings"
	"time"

	"github.com/NICE-DEV226/nice-Scan/internal/engine"
	"github.com/NICE-DEV226/nice-Scan/internal/output"
	"github.com/NICE-DEV226/nice-Scan/internal/types"

	"github.com/charmbracelet/lipgloss"
)

// Report rendering for the interactive shell: session summary,
// stack/finding blocks, session list and help text.

func (s *session) display() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	parts := []string{}
	if len(s.targets) > 0 {
		parts = append(parts, fmt.Sprintf("%d target(s)", len(s.targets)))
	}
	if len(s.findings) > 0 {
		parts = append(parts, fmt.Sprintf("%d finding(s)", len(s.findings)))
	}
	if s.requests > 0 {
		parts = append(parts, fmt.Sprintf("%d requests", s.requests))
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, " · ")
}

// renderStacks puts the fingerprint-first detail on screen before the
// findings: the stack read from the homepage, and whether family-specific
// probes were conditioned on it.
func (m *Model) renderStacks(stacks []engine.StackReport) []string {
	var lines []string
	muted := lipgloss.NewStyle().Foreground(clMuted).Padding(0, 2)
	value := lipgloss.NewStyle().Foreground(output.Ink).Padding(0, 2)
	for _, st := range stacks {
		lines = append(lines, value.Render("  stack: "+st.Detail))
		if st.Conditioned {
			lines = append(lines, muted.Render("  probes: stack-conditioned (foreign-family paths skipped)"))
		} else {
			lines = append(lines, muted.Render("  probes: full set kept — no stack signal"))
		}
	}
	return lines
}

func (m *Model) renderFindings(findings []types.Finding, stats engine.ScanStats) []string {
	var lines []string

	if len(findings) == 0 {
		lines = append(lines, lipgloss.NewStyle().Foreground(clMuted).Padding(0, 2).Render("  No issues detected."))
		return lines
	}

	order := []types.Severity{
		types.SeverityCritical,
		types.SeverityHigh,
		types.SeverityMedium,
		types.SeverityLow,
		types.SeverityInfo,
	}

	for _, sev := range order {
		var group []types.Finding
		for _, f := range findings {
			if f.Severity == sev {
				group = append(group, f)
			}
		}
		if len(group) == 0 {
			continue
		}

		sym := severitySym[sev]
		label := severityLabel[sev]
		color := output.SeverityColor(string(sev))

		header := lipgloss.NewStyle().Foreground(color).Bold(true).Padding(0, 2).Render(fmt.Sprintf("  %s  %s  (%d)", sym, label, len(group)))
		lines = append(lines, "", header)

		for _, f := range group {
			name := lipgloss.NewStyle().Foreground(clName).Padding(0, 4).Render(f.Name)
			lines = append(lines, name)
			if f.Metadata != nil {
				if v, ok := f.Metadata["version"]; ok && v != "" {
					ver := lipgloss.NewStyle().Foreground(clDim).Padding(0, 6).Render(v)
					lines = append(lines, ver)
				}
			}
			if f.Evidence != "" {
				ev := truncate(f.Evidence, 68)
				lines = append(lines, lipgloss.NewStyle().Foreground(clMuted).Padding(0, 4).Render(ev))
			}
		}
	}

	summary := lipgloss.NewStyle().Foreground(clMuted).Padding(0, 2).Render(
		fmt.Sprintf("  %d/%d requests · %v", stats.Completed, stats.Total, stats.Duration.Round(time.Millisecond)),
	)
	lines = append(lines, "", summary)

	return lines
}

func (m *Model) listSession() []string {
	m.session.mu.Lock()
	defer m.session.mu.Unlock()

	if len(m.session.targets) == 0 {
		return []string{lipgloss.NewStyle().Foreground(clMuted).Padding(0, 2).Render("  No targets scanned yet.")}
	}

	var lines []string
	lines = append(lines, "")
	lines = append(lines, lipgloss.NewStyle().Foreground(clName).Bold(true).Padding(0, 2).Render("  Session Summary"))
	lines = append(lines, "")
	lines = append(lines, lipgloss.NewStyle().Foreground(clMuted).Padding(0, 2).Render(fmt.Sprintf("  %d targets  ·  %d findings  ·  %d requests  ·  %s",
		len(m.session.targets), len(m.session.findings), m.session.requests, m.session.duration.Round(time.Second))))

	lines = append(lines, "")
	lines = append(lines, lipgloss.NewStyle().Foreground(clDim).Padding(0, 2).Render("  Targets:"))
	for _, t := range m.session.targets {
		lines = append(lines, lipgloss.NewStyle().Foreground(clMuted).Padding(0, 4).Render("  · "+t))
	}

	if len(m.session.findings) > 0 {
		lines = append(lines, "")
		lines = append(lines, lipgloss.NewStyle().Foreground(clDim).Padding(0, 2).Render("  Findings by Severity:"))
		bySev := map[types.Severity][]string{}
		order := []types.Severity{types.SeverityCritical, types.SeverityHigh, types.SeverityMedium, types.SeverityLow, types.SeverityInfo}
		for _, f := range m.session.findings {
			bySev[f.Severity] = append(bySev[f.Severity], f.Name)
		}
		for _, sev := range order {
			items := bySev[sev]
			if len(items) == 0 {
				continue
			}
			label := severityLabel[sev]
			sym := severitySym[sev]
			cl := output.SeverityColor(string(sev))
			lines = append(lines, lipgloss.NewStyle().Foreground(cl).Padding(0, 4).Render(fmt.Sprintf("  %s %s  (%d)", sym, label, len(items))))
			for _, item := range items {
				lines = append(lines, lipgloss.NewStyle().Foreground(clMuted).Padding(0, 6).Render("  · "+item))
			}
		}
	}

	lines = append(lines, "")
	return lines
}

func (m *Model) helpText() []string {
	var lines []string
	lines = append(lines, "")
	lines = append(lines, lipgloss.NewStyle().Foreground(clName).Bold(true).Padding(0, 2).Render("  Commands:"))
	lines = append(lines, "")
	for _, c := range commands {
		name := lipgloss.NewStyle().Foreground(clName).Bold(true).Render("    " + c.name)
		args := lipgloss.NewStyle().Foreground(clMuted).Render(c.args)
		desc := lipgloss.NewStyle().Foreground(clMuted).Render(c.desc)
		line := fmt.Sprintf("%s %s  %s", name, args, desc)
		lines = append(lines, line)
	}
	lines = append(lines, "")
	lines = append(lines, lipgloss.NewStyle().Foreground(clDim).Padding(0, 2).Render("  Navigation:  ↑↓ history  ·  Tab complete  ·  PgUp/PgDn scroll  ·  Ctrl+Y / copy: clipboard  ·  Ctrl+C quit"))
	lines = append(lines, "")
	return lines
}
