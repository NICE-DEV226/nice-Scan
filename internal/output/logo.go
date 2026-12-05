package output

import (
	"fmt"
	"os"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/term"
)

// Version is stamped by the CLI entry point (ldflags version); the
// renderers stay free of the build-time wiring.
var Version = "dev"

// RenderLogoCompact returns the sober wordmark block: bold name, version
// and tagline — no ASCII art.
func RenderLogoCompact() string {
	name := lipgloss.NewStyle().Foreground(Ink).Bold(true).Render("nice-scan")
	ver := FaintStyle.Render("v" + strings.TrimPrefix(Version, "v"))
	tag := MutedStyle.Render("Modern security reconnaissance — authorized use only")
	return "  " + name + "  " + ver + "\n  " + tag
}

// RenderLogoOneLine returns the compact identity glyph for header rows.
func RenderLogoOneLine() string {
	return AccentStyle.Render("◆")
}

func SetTabTitle(title string) {
	// The escape only makes sense on a real terminal: piped --json/--sarif
	// output must stay byte-clean for jq and CI parsers.
	if !term.IsTerminal(os.Stdout.Fd()) {
		return
	}
	// OSC 0 (icon+title) and OSC 2 (window title) cover the terminals that
	// honor only one of them; both are idempotent where both are supported.
	fmt.Print("\x1b]0;" + title + "\x07\x1b]2;" + title + "\x07")
}

func SetTab() {
	SetTabTitle("nice_scan")
}
