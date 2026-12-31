package main

// Shared helpers used across commands: header/proxy parsing,
// service construction, banner, target normalization, signal handling.

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/NICE-DEV226/nice-Scan/internal/engine"
	"github.com/NICE-DEV226/nice-Scan/internal/output"
	"github.com/NICE-DEV226/nice-Scan/internal/recon"
	"github.com/NICE-DEV226/nice-Scan/internal/types"
)

// parseHeaderFlags converts "Key: value" flag repeats into a header map,
// placing everything before the first colon as the key.
func parseHeaderFlags(headerLines []string) map[string]string {
	out := make(map[string]string, len(headerLines))
	for _, h := range headerLines {
		parts := strings.SplitN(h, ":", 2)
		if len(parts) == 2 {
			out[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		}
	}
	return out
}

// newService binds the command's target to a scoped reconnaissance service.
// The scope is that one host: everything the tool sends is aimed there, and a
// caller that is not a human reading the output cannot steer it elsewhere.
// Passing analyzers narrows the run to one capability (tech, tls); leaving them
// nil takes the default roster.
func newService(target string, analyzers ...engine.Analyzer) (*recon.Service, error) {
	return recon.New(recon.Options{
		Config:    cfg,
		Scope:     []string{target},
		Analyzers: analyzers,
	})
}

// validateProxy rejects malformed --proxy values up front. The transport
// used to log-and-ignore them, silently sending direct traffic while the
// operator believed a tunnel was active.
func validateProxy(proxy string) error {
	if proxy == "" {
		return nil
	}
	parsed, err := url.Parse(proxy)
	if err != nil {
		return fmt.Errorf("could not parse proxy URL: %w", err)
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http", "https", "socks5":
	default:
		return fmt.Errorf("unsupported proxy scheme %q (want http, https or socks5)", parsed.Scheme)
	}
	if parsed.Hostname() == "" {
		return fmt.Errorf("proxy URL is missing a host")
	}
	return nil
}

// renderBanner prints the decoration on stdout, except when the machine-facing
// sink was asked for. A consumer piping `scan --json` into jq or into a model
// gets parseable bytes or nothing: the banner is not part of the report, and
// the version it shows is already in the JSON.
func renderBanner(renderer *output.TerminalRenderer) {
	if jsonOutput {
		return
	}
	renderer.RenderBanner()
}

func normalizeTarget(target string) string {
	lower := strings.ToLower(target)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		target = "https://" + target
	}
	target = strings.TrimRight(target, "/")
	return target
}

func signalContext() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		cancel()
	}()
	return ctx, cancel
}

func truncateStr(s string, n int) string {
	// Print sink: remote-derived result fields (evidence, payloads) may
	// carry terminal control sequences. Sanitize before truncation.
	s = types.Sanitize(s)
	if n <= 0 {
		return ""
	}
	// Truncate on rune boundaries: byte slicing of remote unicode
	// evidence would emit a corrupted partial rune into the terminal.
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	return string(runes[:n-1]) + "…"
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// totalSuffix renders PostgREST's Content-Range total as honest evidence
// text: "(reports ~412 rows)" — the count the API itself claimed, never a
// number we extrapolated.
func totalSuffix(total string) string {
	if total == "" {
		return ""
	}
	return " (table reports ~" + total + " rows)"
}
