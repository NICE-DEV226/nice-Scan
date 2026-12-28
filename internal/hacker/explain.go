package hacker

import (
	"fmt"
	"sort"
	"strings"
)

// explainRun distills the decision trace and coverage ledger into the
// few sentences an engagement report actually needs. It reads only what
// the planner recorded — a narrative that cannot disagree with the trace
// because it IS the trace, compressed.
func explainRun(decisions []Decision, cov Coverage) []string {
	if len(decisions) == 0 && cov == (Coverage{}) {
		return nil
	}
	var out []string

	ran, spawned, revisit, chooser := 0, 0, 0, 0
	missingCaps := map[string][]string{}
	for _, d := range decisions {
		switch d.Verdict {
		case DecisionRan:
			ran++
			if d.Revisit {
				revisit++
			}
			if d.Backend == "chooser" {
				chooser++
			}
		case DecisionSpawned:
			spawned++
		case DecisionBlocked, DecisionWithheld, DecisionUnfinished:
			for _, m := range d.Missing {
				missingCaps[m] = append(missingCaps[m], d.Action)
			}
		}
	}

	if ran+spawned+revisit+chooser > 0 {
		parts := []string{fmt.Sprintf("%d actions executed", ran)}
		if spawned > 0 {
			parts = append(parts, fmt.Sprintf("%d spawned mid-run by findings", spawned))
		}
		if revisit > 0 {
			parts = append(parts, fmt.Sprintf("%d re-ran on upgraded evidence", revisit))
		}
		if chooser > 0 {
			parts = append(parts, fmt.Sprintf("%d picked by the LLM chooser", chooser))
		}
		out = append(out, strings.Join(parts, ", ")+".")
	}

	// The honest gap: which evidence the run never obtained, and which
	// actions it kept waiting on. Sorted for determinism; capped so a
	// starved run does not produce a wall of text.
	if len(missingCaps) > 0 {
		type cluster struct {
			cap  string
			acts []string
		}
		var clusters []cluster
		for cap, acts := range missingCaps {
			clusters = append(clusters, cluster{cap, acts})
		}
		sort.Slice(clusters, func(i, j int) bool {
			if len(clusters[i].acts) != len(clusters[j].acts) {
				return len(clusters[i].acts) > len(clusters[j].acts)
			}
			return clusters[i].cap < clusters[j].cap
		})
		var bits []string
		for i, c := range clusters {
			if i == 3 {
				bits = append(bits, fmt.Sprintf("and %d more", len(clusters)-3))
				break
			}
			shown := c.acts
			if len(shown) > 2 {
				shown = append(append([]string{}, shown[:2]...), "…")
			}
			bits = append(bits, fmt.Sprintf("%s (waiting on %s)", strings.Join(shown, ", "), c.cap))
		}
		out = append(out, "Evidence never obtained — "+strings.Join(bits, "; ")+".")
	}

	if cov.Pages+cov.Endpoints+cov.Paths+cov.Params > 0 {
		out = append(out, fmt.Sprintf(
			"Coverage ledger: %d pages · %d endpoints · %d paths · %d parameter probes (%d duplicate requests refused).",
			cov.Pages, cov.Endpoints, cov.Paths, cov.Params, cov.Checked))
	}
	return out
}
