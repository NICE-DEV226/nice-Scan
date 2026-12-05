package main

// Update command and the new-release notification check.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/NICE-DEV226/nice-Scan/internal/update"

	"github.com/charmbracelet/lipgloss"
	"github.com/spf13/cobra"
)

var noUpdateCheck bool

// comparableReleaseVersion resolves the release version a build can be
// compared against: the strict tag for release binaries, or the base of a
// pseudo-version for `go install @latest` builds (main's head descends
// from the last tag, so its base IS the meaningful comparison point).
// ok=false only for truly unversioned builds ("dev").
func comparableReleaseVersion(v string) (string, bool) {
	if update.IsComparable(v) {
		return v, true
	}
	return update.BaseVersion(v)
}

// notifyNewRelease tells the operator the running binary is behind the
// latest published release. One network call per day (cache), 3 s
// budget, silent fail-open: the CLI must never break or slow a session
// over an advisory. Dev builds (source trees) never get compared —
// their version carries no registry meaning.
func notifyNewRelease(cmd *cobra.Command) {
	if showVersion || noUpdateCheck || os.Getenv("NICE_SCAN_NO_UPDATE_CHECK") == "1" {
		return
	}
	if cmd != nil && cmd.Name() == "update" {
		return // the update command performs its own, fresher check
	}
	current, ok := comparableReleaseVersion(displayVersion())
	if !ok {
		return // dev trees: pseudo-versions carry no registry meaning
	}

	latest, fresh, _ := update.CachedLatest()
	if !fresh {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		tag, err := update.DefaultClient().Latest(ctx)
		if err != nil {
			return // offline / rate-limited: silent, fail-open
		}
		latest = tag
		update.StoreCheck(tag)
	}
	if !update.IsNewer(latest, current) {
		return
	}

	fmt.Println()
	fmt.Println(lipgloss.NewStyle().Foreground(clMuted).Render(
		"  Update available: " + latest + " (running v" + current + ") — run \"nice_scan update\" (--no-update-check disables)"))
}

func updateCmd() *cobra.Command {
	var checkOnly bool
	var force bool
	cmd := &cobra.Command{
		Use:   "update",
		Short: "Self-update to the latest release (checksum-verified)",
		Long: `Resolve the latest GitHub release, download the asset for this
platform, verify it against the release's published sha256 checksums
(fail-closed on any mismatch) and atomically replace the running
binary. The previous binary is kept as nice_scan.old next to it for
rollback.

The full GPG-verified supply chain (pinned fingerprint, builder
attestations) remains on the installer path: this in-place update is
checksum-verified only, and says so.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			current := displayVersion()
			cmpVersion, comparable := comparableReleaseVersion(current)

			ctx, cancel := signalContext()
			defer cancel()

			client := update.DefaultClient()
			rel, err := client.FetchRelease(ctx)
			if err != nil {
				return err
			}

			if checkOnly {
				if !comparable {
					fmt.Printf("  Latest release: %s — running %q (non-release build, no comparison)\n", rel.TagName, current)
					return nil
				}
				if update.IsNewer(rel.TagName, cmpVersion) {
					fmt.Printf("  Update available: %s (running %s)\n", rel.TagName, current)
				} else {
					fmt.Printf("  Up to date: %s\n", current)
				}
				update.StoreCheck(rel.TagName)
				return nil
			}

			if !comparable && !force {
				return fmt.Errorf("running %q (non-release build): version comparison is meaningless here — use --force to replace it with %s", current, rel.TagName)
			}
			if comparable && !update.IsNewer(rel.TagName, cmpVersion) {
				fmt.Printf("  Up to date: %s (latest release %s)\n", current, rel.TagName)
				update.StoreCheck(rel.TagName)
				return nil
			}
			if !comparable {
				fmt.Printf("  Installing %s over the non-release build %q\n", rel.TagName, current)
			} else if cmpVersion != current {
				fmt.Printf("  Updating dev build %q (base %s) to release %s\n", current, cmpVersion, rel.TagName)
			}

			assets, err := client.Assets(ctx, rel, runtime.GOOS, runtime.GOARCH)
			if err != nil {
				return err
			}

			fmt.Printf("  Downloading %s…\n", assets[0].Name)
			archivePath, err := client.Download(ctx, assets[0])
			if err != nil {
				return err
			}
			defer func() { _ = os.Remove(archivePath) }()

			binPath, err := update.Extract(archivePath, runtime.GOOS)
			if err != nil {
				return err
			}
			defer func() { _ = os.RemoveAll(filepath.Dir(binPath)) }()

			installed, backup, err := update.ReplaceSelf(binPath)
			if err != nil {
				return err
			}

			fmt.Printf("  Updated nice_scan → %s\n", rel.TagName)
			fmt.Printf("  Installed at %s (previous binary kept as %s for rollback)\n", installed, backup)
			fmt.Println(lipgloss.NewStyle().Foreground(clMuted).Render("  Verified: sha256 against the release's published checksums. The GPG-signed chain (pinned fingerprint) remains on the installer path."))
			fmt.Println(lipgloss.NewStyle().Foreground(clMuted).Render("  Restart nice_scan to run the new version."))
			return nil
		},
	}
	cmd.Flags().BoolVar(&checkOnly, "check", false, "only report the comparison with the latest release, no download")
	cmd.Flags().BoolVar(&force, "force", false, "download and install even when the running version is a dev build")
	return cmd
}
