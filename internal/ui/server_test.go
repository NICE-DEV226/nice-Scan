package ui

import (
	"bufio"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/NICE-DEV226/nice-Scan/internal/hacker"
)

func TestSSEStreamsAndReplays(t *testing.T) {
	s := New()
	addr, err := s.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.Serve() }()
	defer s.Close()

	base := "http://" + addr

	// Publish before any client connects — the ring must replay it.
	s.Publish(hacker.Event{Kind: hacker.EventActionStart, Action: "Web Crawler"})
	s.Publish(hacker.Event{Kind: hacker.EventFinding, Action: "XSS", Finding: &hacker.Finding{
		Type: "xss_confirmed", Name: "Reflected XSS", Severity: "high",
	}})

	resp, err := http.Get(base + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	sc := bufio.NewScanner(resp.Body)
	var got []hacker.Event
	deadline := time.Now().Add(3 * time.Second)
	for len(got) < 2 && time.Now().Before(deadline) {
		if !sc.Scan() {
			t.Fatalf("stream ended early: %v", sc.Err())
		}
		line := sc.Text()
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		var e hacker.Event
		if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &e); err != nil {
			t.Fatalf("bad event JSON: %v", err)
		}
		got = append(got, e)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 replayed events, got %d", len(got))
	}
	if got[0].Kind != hacker.EventActionStart || got[0].Action != "Web Crawler" {
		t.Errorf("first event wrong: %+v", got[0])
	}
	if got[1].Kind != hacker.EventFinding || got[1].Finding == nil || got[1].Finding.Name != "Reflected XSS" {
		t.Errorf("second event wrong: %+v", got[1])
	}
}

func TestAPIReportLifecycle(t *testing.T) {
	s := New()
	addr, err := s.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.Serve() }()
	defer s.Close()
	base := "http://" + addr

	// Before Finish: 202.
	resp, err := http.Get(base + "/api/report")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("pre-finish report status = %d, want 202", resp.StatusCode)
	}

	s.Finish(&hacker.Report{Target: "example.com", RiskScore: 7.5})
	resp, err = http.Get(base + "/api/report")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("post-finish report status = %d", resp.StatusCode)
	}
	var rep hacker.Report
	if err := json.NewDecoder(resp.Body).Decode(&rep); err != nil {
		t.Fatal(err)
	}
	if rep.Target != "example.com" {
		t.Errorf("report target = %q", rep.Target)
	}
}

func TestDashboardServed(t *testing.T) {
	s := New()
	addr, err := s.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.Serve() }()
	defer s.Close()

	resp, err := http.Get("http://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("dashboard status = %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "html") {
		t.Errorf("dashboard content-type = %q", ct)
	}
}
