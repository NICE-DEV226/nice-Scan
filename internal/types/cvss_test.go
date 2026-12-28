package types

import (
	"strings"
	"testing"
)

// CVSS 3.3.1 worked examples — the spec's own vectors must reproduce
// their published scores, or the implementation is wrong regardless of
// what the mapping table says.
func TestCVSSSpecExamples(t *testing.T) {
	cases := []struct {
		vector string
		want   float64
	}{
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5},
		{"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", 3.7},
		{"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0},
	}
	for _, c := range cases {
		// Strip the "CVSS:3.1/" prefix our table doesn't carry.
		v := strings.TrimPrefix(c.vector, "CVSS:3.1/")
		m, ok := cvssVector(v)
		if !ok {
			t.Fatalf("vector %q failed to parse", v)
		}
		if got := m.score(); got != c.want {
			t.Errorf("%s → %.1f, want %.1f", v, got, c.want)
		}
	}
}

func TestCVSSForMapsFindingClasses(t *testing.T) {
	cases := []struct {
		f        Finding
		wantNil  bool
		minScore float64
	}{
		{Finding{Type: "sqli_boolean"}, false, 7.0},
		{Finding{Type: "xss_confirmed"}, false, 5.0},
		{Finding{Type: "lfi_confirmed"}, false, 7.0},
		{Finding{Type: "open_redirect"}, false, 4.0},
		{Finding{Type: "login_valid"}, false, 8.0},
		{Finding{Type: "exposure"}, false, 3.0},
		// Engine bucket types resolved through the name.
		{Finding{Type: FindingMisconfig, Name: "Cross-session object access (BOLA/IDOR)"}, false, 6.0},
		{Finding{Type: FindingMisconfig, Name: "Business parameter accepts boundary value"}, false, 4.0},
		{Finding{Type: FindingTLS, Name: "TLS 1.0 enabled"}, false, 3.0},
		// No honest vector: headers and recon notes score nothing.
		{Finding{Type: FindingHeader, Name: "Missing CSP"}, true, 0},
		{Finding{Type: "fuzz_complete"}, true, 0},
		{Finding{Type: "login_brute_complete"}, true, 0},
	}
	for _, c := range cases {
		got := CVSSFor(c.f)
		if c.wantNil {
			if got != nil {
				t.Errorf("%s/%s scored %v, want nil", c.f.Type, c.f.Name, got.Score)
			}
			continue
		}
		if got == nil {
			t.Errorf("%s/%s scored nil, want >= %.1f", c.f.Type, c.f.Name, c.minScore)
			continue
		}
		if got.Score < c.minScore {
			t.Errorf("%s/%s score %.1f < %.1f (%s)", c.f.Type, c.f.Name, got.Score, c.minScore, got.Vector)
		}
	}
}

func TestCVSSVectorRejectsMalformed(t *testing.T) {
	for _, bad := range []string{
		"",
		"AV:N/AC:L",                           // incomplete
		"AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", // unknown metric value
		"AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", // duplicate
	} {
		if _, ok := cvssVector(bad); ok {
			t.Errorf("malformed vector %q parsed", bad)
		}
	}
}
