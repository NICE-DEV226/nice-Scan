package main

import (
	"fmt"
	"log/slog"
	"os"
	"runtime/debug"
	"strings"

	"github.com/NICE-DEV226/nice-Scan/internal/output"
	"github.com/NICE-DEV226/nice-Scan/internal/types"

	"github.com/spf13/cobra"
)

var (
	cfg         = types.DefaultConfig()
	jsonOutput  bool
	interactive bool
	reportFile  string
	clientFile  string
	showVersion bool
	// allowOutOfScope is the operator's escape hatch on the scope boundary
	// (a target that legitimately redirects to a CDN, a scan by IP). Held
	// negated because the boundary is on by default; --block-internal is the
	// other way round and binds straight to cfg.
	allowOutOfScope bool
	// sarifFile is the CI sink: "-" writes SARIF 2.1.0 to stdout so a
	// pipeline can pipe it straight to an upload step.
	sarifFile string
	// failOnSeverity gates the exit code for CI: a scan that finds
	// anything at or above it exits non-zero, like grep -q.
	failOnSeverity string
	// Two-identity differential inputs: private markers + per-session
	// header sets. Sessions are repeatable "Name: value" flags.
	sessionA, sessionB []string
)

// version is the ldflags stamp set by the release workflow; source
// builds fall back to the Go toolchain's own module version record
// (go install @vX.Y.Z stamps it) and finally to "dev" for plain
// working-tree builds. displayV prefixes the "v" exactly once — the
// module record arrives already prefixed ("v0.2.1").
var version = "dev"

func displayVersion() string {
	if version != "" && version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return strings.TrimPrefix(bi.Main.Version, "v")
	}
	return version
}

func displayV() string {
	return "v" + displayVersion()
}

func init() {
	version = displayVersion()
	output.Version = version
}

// Chrome styles are the shared design system (internal/output); these
// aliases keep the local call sites readable.
var (
	clMuted = output.Muted
	clFail  = output.Fail
	clWarn  = output.Warn
)

func main() {
	// Claim the terminal tab immediately: on a slow terminal the banner may
	// take a moment, but the title is a 9-byte escape that lands first —
	// same as devin cli. Covers every command, including --json runs where
	// the banner is suppressed.
	output.SetTab()

	root := &cobra.Command{
		Use:   "nice_scan",
		Short: "Fast. Precise. Intelligent. — Modern Security Reconnaissance Engine",
		Long: `
  nice-scan ` + version + `
  Fast. Precise. Intelligent. — Modern Security Reconnaissance Engine`,
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRun: func(cmd *cobra.Command, args []string) {
			if jsonOutput {
				cfg.OutputFormat = "json"
			}
			cfg.EnforceScope = !allowOutOfScope
			if allowOutOfScope {
				slog.Warn("scope boundary off: requests and redirects may leave the target host")
			}
			// Single source of truth for --header values: populate cfg.Headers
			// so the CLI client and the interactive shell client both honor
			// them (the shell previously dropped cookie/proxy/headers).
			headerMap := parseHeaderFlags(headers)
			if len(headerMap) > 0 {
				cfg.Headers = headerMap
			}
			// Fail fast on an unusable proxy: silently ignoring a configured
			// proxy broke the operator's OPSEC assumption (traffic would
			// leave without the configured tunnel).
			if err := validateProxy(cfg.Proxy); err != nil {
				slog.Error("invalid --proxy", "error", err)
				os.Exit(2)
			}
			// A typo'd severity would silently never gate — reject it
			// before the scan runs rather than after.
			if failOnSeverity != "" && !output.ValidSeverity(failOnSeverity) {
				slog.Error("invalid --fail-on-severity", "value", failOnSeverity, "want", "info|low|medium|high|critical")
				os.Exit(2)
			}
			// BOLA differential needs all four pieces; partial config
			// would scan normally but silently skip the check.
			cfg.SessionA = parseHeaderFlags(sessionA)
			cfg.SessionB = parseHeaderFlags(sessionB)
			notifyNewRelease(cmd)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if showVersion {
				fmt.Printf("nice_scan v%s\n", version)
				return nil
			}
			fmt.Println()
			fmt.Println(output.RenderLogoCompact())
			fmt.Println("  " + output.Rule(52))
			fmt.Println()
			fmt.Println(output.Section("Quick start"))
			fmt.Println()
			quickStart := [][2]string{
				{"nice_scan hack example.com", "autonomous recon + exploitation agent"},
				{"nice_scan scan example.com --json", "full scan, JSON for pipelines"},
				{"nice_scan hack example.com -R report.html", "agent + HTML report"},
				{"nice_scan --help", "all commands and flags"},
			}
			for _, q := range quickStart {
				fmt.Printf("  %s\n      %s\n", output.ValueStyle.Render(q[0]), output.MutedStyle.Render(q[1]))
			}
			fmt.Println()
			return cmd.Help()
		},
	}

	root.Flags().BoolVarP(&showVersion, "version", "", false, "show version")

	root.PersistentFlags().IntVarP(&cfg.Workers, "workers", "w", 64, "number of concurrent workers")
	root.PersistentFlags().DurationVar(&cfg.Timeout, "timeout", types.DefaultConfig().Timeout, "request timeout")
	root.PersistentFlags().IntVar(&cfg.Retries, "retries", types.DefaultConfig().Retries, "max retries per request")
	root.PersistentFlags().IntVar(&cfg.RateLimit, "rate-limit", 0, "requests per second (0 = unlimited)")
	root.PersistentFlags().StringVar(&cfg.Proxy, "proxy", "", "HTTP proxy URL")
	root.PersistentFlags().BoolVarP(&jsonOutput, "json", "j", false, "output as JSON")
	root.PersistentFlags().BoolVarP(&interactive, "interactive", "i", false, "interactive live dashboard")
	root.PersistentFlags().BoolVarP(&cfg.Verbose, "verbose", "v", false, "verbose output")
	root.PersistentFlags().StringVar(&cfg.Cookie, "cookie", "", "cookie header to include")
	root.PersistentFlags().StringSliceVar(&headers, "header", nil, "custom headers (key:value)")
	root.PersistentFlags().BoolVar(&cfg.FollowRedirects, "follow-redirects", true, "follow redirects")
	root.PersistentFlags().IntVar(&cfg.MaxRedirects, "max-redirects", 5, "max redirects to follow")
	root.PersistentFlags().BoolVar(&allowOutOfScope, "allow-out-of-scope", false, "let requests and redirects leave the target host (default: hard scope boundary)")
	root.PersistentFlags().BoolVar(&cfg.BlockInternal, "block-internal", false, "refuse to dial loopback, private, link-local or cloud-metadata addresses (defeats a hostname pointing inward)")
	root.PersistentFlags().StringVarP(&reportFile, "report", "R", "", "save detailed HTML report to file")
	root.PersistentFlags().StringVar(&clientFile, "client-report", "", "save client-facing assessment report (standalone, print-to-PDF ready) to file")
	root.PersistentFlags().StringVar(&sarifFile, "sarif", "", "write SARIF 2.1.0 report to file ('-' for stdout) — scan/audit, for CI pipelines")
	root.PersistentFlags().StringVar(&failOnSeverity, "fail-on-severity", "", "exit non-zero when a finding at or above this severity exists (info|low|medium|high|critical)")
	root.PersistentFlags().StringVar(&cfg.IdentityA, "identity-a", "", "private identifier of user A (email/internal id — never a public username) for the BOLA differential")
	root.PersistentFlags().StringVar(&cfg.IdentityB, "identity-b", "", "private identifier of user B for the BOLA differential")
	root.PersistentFlags().StringArrayVar(&sessionA, "session-a", nil, "session A header, 'Name: value' (repeatable, e.g. --session-a 'Cookie: sid=A')")
	root.PersistentFlags().StringArrayVar(&sessionB, "session-b", nil, "session B header, 'Name: value' (repeatable)")
	root.PersistentFlags().StringVar(&cfg.OpenAPIPath, "openapi", "", "OpenAPI 3.x spec file (JSON/YAML) — declared paths become scan probes (read-only methods only)")
	root.PersistentFlags().BoolVar(&cfg.Destructive, "destructive", false, "consent to state-modifying actions (command upload/registration spawns) — modifies target state, authorized targets only")
	root.PersistentFlags().BoolVar(&noUpdateCheck, "no-update-check", false, "disable the automatic new-release check (also honored via NICE_SCAN_NO_UPDATE_CHECK=1)")

	root.AddCommand(scanCmd())
	root.AddCommand(auditCmd())
	root.AddCommand(techCmd())
	root.AddCommand(tlsCmd())
	root.AddCommand(subdomainsCmd())
	root.AddCommand(accessCmd())
	root.AddCommand(exploitCmd())
	root.AddCommand(hackCmd())
	root.AddCommand(shellCmd())
	root.AddCommand(updateCmd())

	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

var headers []string
