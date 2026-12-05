package shell

import (
	"fmt"
	"strings"

	"github.com/NICE-DEV226/nice-Scan/internal/output"
	"github.com/NICE-DEV226/nice-Scan/internal/types"

	"github.com/charmbracelet/lipgloss"
)

// Input handling: autocomplete, scrolling, line parsing and
// command history.

func (m *Model) autocomplete() {
	val := m.input.Value()
	parts := strings.Fields(val)
	current := strings.ToLower(val)

	if len(parts) <= 1 {
		for _, c := range commands {
			if strings.HasPrefix(c.name, current) && c.name != current {
				m.input.SetValue(c.name + " ")
				return
			}
		}
	}
}

func (m *Model) scrollPageSize() int {
	available := m.height - 7
	if available < 10 {
		available = 10
	}
	return available
}

func (m *Model) maxScrollOffset() int {
	pageSize := m.scrollPageSize()
	total := len(m.output)
	if total <= pageSize {
		return 0
	}
	return total - pageSize
}

func (m *Model) clampScroll() {
	max := m.maxScrollOffset()
	if m.scrollOffset > max {
		m.scrollOffset = max
	}
	if m.scrollOffset < 0 {
		m.scrollOffset = 0
	}
}

func parseLine(line string) (string, []string) {
	parts := strings.Fields(line)
	if len(parts) == 0 {
		return "", nil
	}
	return strings.ToLower(parts[0]), parts[1:]
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

// ── Command history ───────────────────────────────────────────────────────

const maxHistory = 200

// pushHistory records an entered command (deduping an immediate repeat) and
// parks the recall pointer at the fresh line, so the first ↑ yields the
// command just run.
func (m *Model) pushHistory(line string) {
	if line == "" {
		return
	}
	if n := len(m.history); n > 0 && m.history[n-1] == line {
		m.histIdx = n
		return
	}
	m.history = append(m.history, line)
	if len(m.history) > maxHistory {
		m.history = m.history[len(m.history)-maxHistory:]
	}
	m.histIdx = len(m.history)
}

// recallHistory walks the buffer: dir<0 → older (↑), dir>0 → newer (↓).
// histIdx==len(history) is the fresh, empty line.
func (m *Model) recallHistory(dir int) {
	n := len(m.history)
	if n == 0 {
		return
	}
	if m.histIdx > n {
		m.histIdx = n
	}
	ni := m.histIdx + dir
	if ni < 0 {
		ni = 0
	}
	if ni > n {
		ni = n
	}
	m.histIdx = ni
	if m.histIdx == n {
		m.input.SetValue("")
		m.input.SetCursor(0)
		return
	}
	v := m.history[m.histIdx]
	m.input.SetValue(v)
	m.input.SetCursor(len(v))
}

func (m *Model) historyText() []string {
	if len(m.history) == 0 {
		return []string{output.MutedStyle.Render("  No commands entered yet.")}
	}
	lines := []string{
		"",
		lipgloss.NewStyle().Foreground(clName).Bold(true).Padding(0, 2).Render("  Command history (oldest first)"),
	}
	for i, h := range m.history {
		lines = append(lines, lipgloss.NewStyle().Foreground(clMuted).Padding(0, 2).Render(
			fmt.Sprintf("  %3d  %s", i+1, types.Sanitize(h)),
		))
	}
	lines = append(lines, "")
	return lines
}
