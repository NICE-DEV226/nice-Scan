package main

// scan and audit commands plus CI output emission.

import (
	"fmt"
	"os"
	"strings"

	"github.com/NICE-DEV226/nice-Scan/internal/engine"
	"github.com/NICE-DEV226/nice-Scan/internal/output"
	"github.com/NICE-DEV226/nice-Scan/internal/tui"
	"github.com/NICE-DEV226/nice-Scan/internal/types"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/spf13/cobra"
)

func scanCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "scan [target]",
		Short: "Full reconnaissance scan (passive + active checks)",
		Long:  "Complete scan: reads the target stack from its homepage FIRST, then fires only probes that stack makes sense for (a Python server never gets /phpinfo.php or /wp-login.php), plus header analysis, TLS, exposures, SQLi, XSS, CORS, HTTP methods, token extraction, auth detection, privilege escalation, data extraction. Generates ~50 requests. Use -R for HTML report.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := normalizeTarget(args[0])

			svc, err := newService(target)
			if err != nil {
				return err
			}
			defer func() { _ = svc.Close() }()
			scanner := svc.Scanner()

			if interactive {
				model := tui.NewModel(scanner, []string{target})
				p := tea.NewProgram(model, tea.WithAltScreen())
				fm, err := p.Run()
				if err != nil {
					return err
				}
				// The alt-screen dashboard closes with the program; the
				// final model carries the outcome — print it on the
				// regular screen or a finished (and a fully-failed) scan
				// leaves the terminal empty.
				if final, ok := fm.(*tui.Model); ok {
					fmt.Print(final.PostRunSummary())
				}
				return nil
			}

			renderer := output.NewTerminal()
			renderBanner(renderer)

			ctx, cancel := signalContext()
			defer cancel()

			result := scanner.Scan(ctx, []string{target})

			if jsonOutput {
				renderer.RenderJSON(result)
			} else {
				renderer.RenderResult(result)
				renderer.RenderTransportStats(svc.Stats())
			}

			if reportFile != "" {
				report := engine.GenerateReport(result)
				html := report.RenderHTML()
				// Reports embed scan evidence (URLs, tokens, responses):
				// operator-private, 0600 regardless of umask.
				if err := os.WriteFile(reportFile, []byte(html), 0600); err != nil {
					return fmt.Errorf("failed to write report: %w", err)
				}
				fmt.Println()
				fmt.Println(output.MutedStyle.Render("  Report saved: ") + output.ValueStyle.Render(reportFile))
			}

			if clientFile != "" {
				report := engine.GenerateReport(result)
				// Same 0600 rule as --report: the document embeds scan
				// evidence even though it is written for the client.
				if err := os.WriteFile(clientFile, []byte(report.RenderClientHTML()), 0600); err != nil {
					return fmt.Errorf("failed to write client report: %w", err)
				}
				fmt.Println(output.MutedStyle.Render("  Client report saved: ") + output.ValueStyle.Render(clientFile))
			}

			return emitCIOutputs(result)
		},
	}
}

func auditCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "audit [target]",
		Short: "Deep audit with ALL checks and verbose output",
		Long:  "Same as scan but forces verbose output, shows every module's findings in detail, and generates HTML report by default. Use for comprehensive assessment.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := normalizeTarget(args[0])

			cfg.Verbose = true
			if reportFile == "" {
				reportFile = "audit_report.html"
			}

			svc, err := newService(target)
			if err != nil {
				return err
			}
			defer func() { _ = svc.Close() }()

			renderer := output.NewTerminal()
			renderBanner(renderer)

			ctx, cancel := signalContext()
			defer cancel()

			result := svc.Scanner().Scan(ctx, []string{target})

			renderer.RenderResult(result)
			renderer.RenderTransportStats(svc.Stats())

			if reportFile != "" {
				report := engine.GenerateReport(result)
				html := report.RenderHTML()
				// Reports embed scan evidence (URLs, tokens, responses):
				// operator-private, 0600 regardless of umask.
				if err := os.WriteFile(reportFile, []byte(html), 0600); err != nil {
					return fmt.Errorf("failed to write report: %w", err)
				}
				fmt.Println()
				fmt.Println(output.MutedStyle.Render("  Full audit report: ") + output.ValueStyle.Render(reportFile))
			}

			return emitCIOutputs(result)
		},
	}
}

// emitCIOutputs runs the pipeline-facing sinks after every human-facing
// one: --sarif writes the SARIF 2.1.0 document, --fail-on-severity turns
// the finding set into a gate exit code. An error here is a real failure —
// a pipeline that asked for SARIF and got none must not pass silently.
func emitCIOutputs(res *engine.ScanResult) error {
	if sarifFile != "" {
		if err := output.WriteSARIFFile(sarifFile, res, version); err != nil {
			return fmt.Errorf("failed to write SARIF report: %w", err)
		}
		if sarifFile != "-" {
			fmt.Println(output.MutedStyle.Render("  SARIF report saved: ") + output.ValueStyle.Render(sarifFile))
		}
	}
	if failOnSeverity != "" {
		min := types.Severity(strings.ToLower(failOnSeverity))
		if n, _ := output.SeverityAtOrAbove(res.Findings, min); n > 0 {
			return fmt.Errorf("fail-on-severity %s: %d finding(s) at or above %s", failOnSeverity, n, min)
		}
	}
	return nil
}
