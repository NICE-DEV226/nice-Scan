package shell

import "testing"

// Characterization tests for the input helpers split out of model.go —
// they pin current behavior before further refactors touch this code.

func TestParseLine(t *testing.T) {
	cases := []struct {
		in   string
		cmd  string
		args []string
	}{
		{"", "", nil},
		{"   ", "", nil},
		{"SCAN https://x.test", "scan", []string{"https://x.test"}},
		{"  Help  Me  ", "help", []string{"Me"}},
		{"EXPLOIT --login", "exploit", []string{"--login"}},
	}
	for _, c := range cases {
		cmd, args := parseLine(c.in)
		if cmd != c.cmd {
			t.Errorf("parseLine(%q) cmd = %q, want %q", c.in, cmd, c.cmd)
		}
		if len(args) != len(c.args) {
			t.Errorf("parseLine(%q) args = %v, want %v", c.in, args, c.args)
			continue
		}
		for i := range args {
			if args[i] != c.args[i] {
				t.Errorf("parseLine(%q) args = %v, want %v", c.in, args, c.args)
				break
			}
		}
	}
}

func TestTruncate(t *testing.T) {
	cases := []struct {
		in, want string
		n        int
	}{
		{"short", "short", 10},
		{"exactly10!", "exactly10!", 10},
		{"a very long line indeed", "a very lo…", 10},
		{"", "", 5},
	}
	for _, c := range cases {
		if got := truncate(c.in, c.n); got != c.want {
			t.Errorf("truncate(%q, %d) = %q, want %q", c.in, c.n, got, c.want)
		}
	}
}

func TestScrollBounds(t *testing.T) {
	m := &Model{height: 20}
	m.output = make([]string, 50)

	// pageSize = height - 7 = 13 → maxOffset = 50 - 13 = 37
	if got := m.scrollPageSize(); got != 13 {
		t.Errorf("scrollPageSize = %d, want 13", got)
	}
	if got := m.maxScrollOffset(); got != 37 {
		t.Errorf("maxScrollOffset = %d, want 37", got)
	}

	// clamp pins to [0, max]
	m.scrollOffset = 999
	m.clampScroll()
	if m.scrollOffset != 37 {
		t.Errorf("clampScroll high = %d, want 37", m.scrollOffset)
	}
	m.scrollOffset = -5
	m.clampScroll()
	if m.scrollOffset != 0 {
		t.Errorf("clampScroll low = %d, want 0", m.scrollOffset)
	}

	// tiny terminal: available floor is 10
	m.height = 5
	if got := m.scrollPageSize(); got != 10 {
		t.Errorf("scrollPageSize tiny = %d, want 10", got)
	}
}
