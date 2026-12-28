package hacker

import "testing"

func TestLocationTargetsCanary(t *testing.T) {
	page := "https://manulofc.store/api/"
	host := "nicescan-openredirect.canary.invalid"
	cases := []struct {
		loc  string
		want bool
	}{
		// the FP: same-origin 308 echoing the encoded canary in query
		{"/api?next=https%3A%2F%2Fnicescan-openredirect.canary.invalid%2F", false},
		{"/api?url=https://nicescan-openredirect.canary.invalid/", false},
		// real open redirects
		{"https://nicescan-openredirect.canary.invalid/", true},
		{"https://nicescan-openredirect.canary.invalid/x?y=1", true},
		{"//nicescan-openredirect.canary.invalid/", true},
		{"https://sub.nicescan-openredirect.canary.invalid/", true},
		// benign same-origin
		{"/dashboard", false},
		{"https://manulofc.store/other", false},
		{"", false},
	}
	for _, c := range cases {
		if got := locationTargetsCanary(page, c.loc, host); got != c.want {
			t.Errorf("locationTargetsCanary(%q) = %v, want %v", c.loc, got, c.want)
		}
	}
}
