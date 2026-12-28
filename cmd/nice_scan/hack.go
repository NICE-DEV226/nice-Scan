package main

// hack command: deep chained engagement mode.

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"

	"github.com/NICE-DEV226/nice-Scan/internal/hacker"
	"github.com/NICE-DEV226/nice-Scan/internal/hacker/agent"
	"github.com/NICE-DEV226/nice-Scan/internal/output"
	"github.com/NICE-DEV226/nice-Scan/internal/transport"
	"github.com/NICE-DEV226/nice-Scan/internal/types"
	"github.com/NICE-DEV226/nice-Scan/internal/ui"

	"github.com/charmbracelet/lipgloss"
	"github.com/spf13/cobra"
)

func hackCmd() *cobra.Command {
	var agentFlag, uiFlag bool
	cmd := &cobra.Command{
		Use:   "hack [target]",
		Short: "Autonomous hacker — Decision Engine chains attacks automatically",
		Long: `
  Autonomous attack agent — the Decision Engine:
  1. Passive recon (crt.sh, Wayback) — discover subdomains
  2. Crawl — discover pages, forms, endpoints, JS files
  3. Fuzz — hidden endpoints and parameter discovery
  4. Port scan — TCP connect on top 100 ports
  5. Attack modules — JWT forge, SQLi, XSS, LFI detection
  6. GraphQL introspection, S3 bucket enumeration, OOB callbacks
  7. Attack chain detection + execution
  8. Complete attack report (terminal + HTML with -R)

  State-writing modules — login bruteforce, cmd injection, uploads,
  webshell, SQLi/LFI/S3 data dumps, GraphQL mutation fuzzing — are
  withheld unless you grant --destructive consent. The report lists
  exactly what was withheld; nothing vanishes silently.

  This is an offensive tool — only use on authorized targets.

  Examples:
    nice_scan hack example.com
    nice_scan hack https://example.com -R report.html
    nice_scan hack example.com --timeout 10s
    nice_scan hack example.com --destructive   # consent to state-writing
`,
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				fmt.Println()
				fmt.Println(output.Section("Autonomous attack agent — Decision Engine"))
				fmt.Println(output.MutedStyle.Render("  Usage:  nice_scan hack <target> [flags]"))
				fmt.Println()
				fmt.Printf("  %s\n", output.ValueStyle.Render("nice_scan hack example.com"))
				fmt.Printf("  %s\n", output.ValueStyle.Render("nice_scan hack https://example.com --timeout 10s -R report.html"))
				fmt.Println()
				return fmt.Errorf("target argument required")
			}
			if len(args) > 1 {
				return fmt.Errorf("too many arguments: expected 1 target, got %d", len(args))
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			target := normalizeTarget(args[0])

			svc, err := hacker.NewService(hacker.ServiceOptions{
				Config: cfg,
				Scope:  []string{transport.HostDomain(target)},
				Target: target,
			}, defaultHackActions(cfg)...)
			if err != nil {
				return err
			}
			defer func() { _ = svc.Close() }()

			renderer := output.NewTerminal()
			renderBanner(renderer)

			if cfg.Destructive {
				warning := lipgloss.NewStyle().Foreground(clFail).Render(
					"  ⚠ destructive mode — state-modifying actions enabled (cmd injection, shell upload, credential spray, data dumps)",
				)
				if jsonOutput {
					// stdout carries one JSON document; the warning still
					// has to reach the operator.
					fmt.Fprintln(os.Stderr, warning)
				} else {
					fmt.Println(warning)
				}
			}

			// The extras are always registered; consent is enforced at
			// dispatch, so runtime-spawned actions are covered too.
			svc.Brain().AppendAction(&hacker.CMDInjectAction{}, &hacker.UploadAction{})
			svc.Brain().AppendAction(&hacker.GraphQLAction{},
				&hacker.S3Action{Proxy: cfg.Proxy},
				hacker.NewOOBAction(),
			)
			svc.Brain().SetOutput(os.Stdout)
			if jsonOutput {
				// A machine caller gets one JSON document on stdout and
				// nothing else: progress lines would corrupt the stream.
				svc.Brain().SetOutput(io.Discard)
			}

			// Optional LLM planner backend: the model sees only the
			// sanitized AgentView and may only NAME an action — Claim
			// re-validates eligibility, so a bad answer degrades to the
			// deterministic scorer, never to an out-of-plan dispatch.
			agentCfg, err := agent.Resolve(agentFlag)
			if err != nil {
				return err
			}
			if agentCfg != nil {
				svc.Brain().SetChooser(agent.NewPlanner(agentCfg).Choose)
				if !jsonOutput {
					fmt.Println(output.MutedStyle.Render(
						fmt.Sprintf("  planner backend: %s/%s", agentCfg.Provider, agentCfg.Model)))
				}
			}

			// Live dashboard: localhost-only SSE server fed by the same
			// event sink the terminal uses. The scan is unaffected —
			// Publish is non-blocking by contract.
			var uiSrv *ui.Server
			if uiFlag {
				uiSrv = ui.New()
				addr, err := uiSrv.Listen("127.0.0.1:0")
				if err != nil {
					return fmt.Errorf("ui listen failed: %w", err)
				}
				svc.Brain().SetEventSink(uiSrv.Publish)
				go func() { _ = uiSrv.Serve() }()
				defer uiSrv.Close()
				dashURL := "http://" + addr
				openBrowser(dashURL)
				if jsonOutput {
					fmt.Fprintf(os.Stderr, "  dashboard: %s\n", dashURL)
				} else {
					fmt.Println(output.MutedStyle.Render("  dashboard: ") + output.ValueStyle.Render(dashURL))
				}
			}

			ctx, cancel := signalContext()
			defer cancel()

			report := svc.Run(ctx)
			if uiSrv != nil {
				uiSrv.Finish(report)
			}
			if jsonOutput {
				data, err := hacker.RenderJSONReport(report)
				if err != nil {
					return fmt.Errorf("failed to encode JSON report: %w", err)
				}
				fmt.Println(string(data))
			} else {
				svc.RenderReport(report, os.Stdout)
			}

			if reportFile != "" {
				html := hacker.RenderHTMLReport(report)
				// Reports embed scan evidence (URLs, tokens, responses):
				// operator-private, 0600 regardless of umask.
				if err := os.WriteFile(reportFile, []byte(html), 0600); err != nil {
					return fmt.Errorf("failed to write HTML report: %w", err)
				}
				if !jsonOutput {
					fmt.Println()
					fmt.Println(output.MutedStyle.Render("  HTML report saved: ") + output.ValueStyle.Render(reportFile))
				}
			}

			// --ui asked for a dashboard: the run is over but the report
			// it streams is not — hold the process open so the operator
			// can still read findings, decisions and download the JSON.
			// Ctrl+C (the same signalContext) releases it.
			if uiSrv != nil {
				if !jsonOutput {
					fmt.Println()
					fmt.Println(output.MutedStyle.Render("  dashboard stays up — Ctrl+C to exit"))
				}
				<-ctx.Done()
			}

			return nil
		},
	}
	cmd.Flags().BoolVar(&agentFlag, "agent", false,
		"let an LLM backend pick the next action (NICE_SCAN_AGENT_PROVIDER/_MODEL, provider API key env)")
	cmd.Flags().BoolVar(&uiFlag, "ui", false,
		"serve a live dashboard on 127.0.0.1 (findings, planner decisions, coverage over SSE)")
	return cmd
}

// openBrowser launches the dashboard URL in the operator's browser.
// Best-effort by design: a headless box, WSL without a browser or a
// missing xdg-open must never fail a scan — the URL is always printed.
func openBrowser(url string) {
	var cmd string
	var args []string
	switch runtime.GOOS {
	case "darwin":
		cmd, args = "open", []string{url}
	case "windows":
		cmd, args = "rundll32", []string{"url.dll,FileProtocolHandler", url}
	default:
		cmd, args = "xdg-open", []string{url}
	}
	go func() {
		c := exec.Command(cmd, args...)
		c.Stdout, c.Stderr = io.Discard, io.Discard
		_ = c.Run()
	}()
}

// defaultHackActions is the registry every `hack` run loads. It is a
// separate function so a test can assert the modules are actually wired:
// three read-only modules (headers, JS secrets, source maps) existed with
// full implementations and were registered nowhere, so they never ran. A
// registry that silently omits an action is indistinguishable from one that
// works — hence the assertion in TestDefaultHackActionsIncludePassiveModules.
//
// Consent is enforced at dispatch (planner), not here: actions flagged
// Destructive — LoginBrute included — stay in the registry but are
// withheld and reported unless the operator granted --destructive.
func defaultHackActions(cfg *types.Config) []hacker.Action {
	return hacker.DefaultActions(cfg)
}
