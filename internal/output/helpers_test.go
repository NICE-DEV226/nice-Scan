package output

import (
	"strings"
	"testing"
)

// Characterization tests for the terminal helpers not covered elsewhere —
// the progress bar and the evidence wrap width are what keep long evidence
// readable on narrow terminals.

func TestProgressBar(t *testing.T) {
	r := &TerminalRenderer{width: 60}
	if got := r.progressBar(0, 0); got != "" {
		t.Errorf("progressBar(0,0) = %q, want empty", got)
	}
	if full := r.progressBar(10, 10); !strings.Contains(full, "100%") {
		t.Errorf("progressBar(10,10) missing 100%%: %q", full)
	}
	if half := r.progressBar(5, 10); !strings.Contains(half, "50%") {
		t.Errorf("progressBar(5,10) missing 50%%: %q", half)
	}
}

func TestEvidenceWrapWidth(t *testing.T) {
	if got := evidenceWrapWidth(200); got != 176 {
		t.Errorf("evidenceWrapWidth(200) = %d, want 176", got)
	}
	if got := evidenceWrapWidth(40); got != 48 {
		t.Errorf("evidenceWrapWidth(40) = %d, want floor 48", got)
	}
}
