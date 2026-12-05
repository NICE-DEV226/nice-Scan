package main

// tech, tls, subdomains recon commands and the interactive shell.

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/NICE-DEV226/nice-Scan/internal/engine"
	"github.com/NICE-DEV226/nice-Scan/internal/fingerprint"
	"github.com/NICE-DEV226/nice-Scan/internal/output"
	"github.com/NICE-DEV226/nice-Scan/internal/recon"
	"github.com/NICE-DEV226/nice-Scan/internal/shell"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/spf13/cobra"
)

func techCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "tech [target]",
		Short: "Detect technologies only (165 signatures)",
		Long:  "Identify frameworks, CDNs, WAFs, CMS, clouds, databases, analytics and other technologies with version extraction.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := normalizeTarget(args[0])

			renderer := output.NewTerminal()
			renderBanner(renderer)

			svc, err := newService(target, fingerprint.New())
			if err != nil {
				return err
			}
			defer func() { _ = svc.Close() }()

			ctx, cancel := signalContext()
			defer cancel()

			result := svc.Scanner().Scan(ctx, []string{target})

			if jsonOutput {
				renderer.RenderJSON(result)
			} else {
				renderer.RenderResult(result)
			}

			return nil
		},
	}
}

func tlsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "tls [target]",
		Short: "Analyze TLS/SSL configuration",
		Long:  "Check TLS version, cipher suites, certificate validity, and security of the TLS configuration.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := normalizeTarget(args[0])

			renderer := output.NewTerminal()
			renderBanner(renderer)

			svc, err := newService(target, engine.NewTLSAnalyzer())
			if err != nil {
				return err
			}
			defer func() { _ = svc.Close() }()

			ctx, cancel := signalContext()
			defer cancel()

			result := svc.Scanner().Scan(ctx, []string{target})

			if jsonOutput {
				renderer.RenderJSON(result)
			} else {
				renderer.RenderResult(result)
			}

			return nil
		},
	}
}

func subdomainsCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "subdomains [domain]",
		Aliases: []string{"subs"},
		Short:   "Discover high-confidence subdomains (CT logs + DNS corroboration)",
		Long: "Enumerate subdomains of a domain and report only those corroborated by two " +
			"independent sources: a public Certificate-Transparency log AND a live, non-wildcard " +
			"DNS resolution. Precision over volume — a name backed by only one source, or one that " +
			"resolves solely to a wildcard catch-all address, is listed as unconfirmed at best.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			renderer := output.NewTerminal()
			renderBanner(renderer)

			ctx, cancel := signalContext()
			defer cancel()

			res, err := recon.DiscoverSubdomains(ctx, args[0])
			if err != nil {
				return err
			}

			if jsonOutput {
				b, merr := json.MarshalIndent(res, "", "  ")
				if merr != nil {
					return merr
				}
				_, _ = fmt.Fprintln(os.Stdout, string(b))
				return nil
			}

			renderer.RenderFindings(res.Domain, recon.SubdomainFindings(res))
			return nil
		},
	}
}

func shellCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "shell",
		Short: "Start the interactive reconnaissance shell",
		Long:  "Persistent interactive shell — type scan, audit, tech, tls, exploit commands without restarting. Full session context with scrollback.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			model, err := shell.NewModel(cfg)
			if err != nil {
				return err
			}
			defer model.Close()
			p := tea.NewProgram(model, tea.WithAltScreen(), tea.WithMouseCellMotion())
			if _, err := p.Run(); err != nil {
				return err
			}
			return nil
		},
	}
}
