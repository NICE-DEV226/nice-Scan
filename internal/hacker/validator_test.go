package hacker

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/NICE-DEV226/nice-Scan/internal/transport"
)

// Revalidation fixture: the same endpoints answer differently on replay —
// /sqli keeps its boolean oracle, /sqli-flaky loses it, /xss keeps
// reflecting, /redir keeps redirecting to the recorded host, /lfi keeps
// serving the record, /gone 404s.
func validatorFixture(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch r.URL.Path {
		case "/sqli":
			if strings.Contains(q.Get("id"), "OR") {
				_, _ = w.Write([]byte(strings.Repeat("x", 200)))
				return
			}
			_, _ = w.Write([]byte("short"))
		case "/sqli-flaky":
			_, _ = w.Write([]byte("same"))
		case "/xss":
			_, _ = fmt.Fprintf(w, `<p>you said: %s</p>`, q.Get("q"))
		case "/redir":
			http.Redirect(w, r, "https://evil.example/collect", http.StatusFound)
		case "/lfi":
			_, _ = w.Write([]byte("root:x:0:0:root:/root:/bin/bash"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	return httptest.NewServer(mux)
}

func validatorClient(t *testing.T, base string) *transport.Client {
	t.Helper()
	c := transport.NewClient(
		transport.WithTargetScope(base),
		transport.WithPrivateNetworkAllowed(true),
		transport.WithTimeout(5*time.Second),
		transport.WithRetries(0),
	)
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestValidateSQLiBooleanReproduces(t *testing.T) {
	srv := validatorFixture(t)
	defer srv.Close()
	client := validatorClient(t, srv.URL)

	f := Finding{
		Type: "sqli_boolean",
		Name: "SQLi boolean-differential confirmed: param id",
		Evidence: fmt.Sprintf(
			"TRUE: %s?id=1%%27+OR+1%%3D1--+- → 200 B\nFALSE: %s?id=1%%27+AND+1%%3D2--+- → 5 B\nbaseline → 5 B",
			srv.URL+"/sqli", srv.URL+"/sqli"),
	}
	reproduced, detail := validateSQLiBoolean(context.Background(), client, f)
	if !reproduced {
		t.Fatalf("oracle still fires, got: %s", detail)
	}
}

func TestValidateSQLiBooleanDowngradesWhenOracleDies(t *testing.T) {
	srv := validatorFixture(t)
	defer srv.Close()
	client := validatorClient(t, srv.URL)

	f := Finding{
		Type: "sqli_boolean", Name: "SQLi boolean-differential confirmed: param id",
		Evidence: fmt.Sprintf(
			"TRUE: %s/sqli-flaky?id=1 → 200 B\nFALSE: %s/sqli-flaky?id=2 → 200 B",
			srv.URL, srv.URL),
	}
	reproduced, _ := validateSQLiBoolean(context.Background(), client, f)
	if reproduced {
		t.Fatal("identical responses must not reproduce the differential")
	}
}

func TestValidateXSSConfirmedReplaysCanary(t *testing.T) {
	srv := validatorFixture(t)
	defer srv.Close()
	client := validatorClient(t, srv.URL)

	f := Finding{
		Type: "xss_confirmed", Name: "XSS confirmed: tag-break vector via param q",
		Evidence: fmt.Sprintf("URL: %s/xss?q=%%22%%27%%3Ensx4b0e4fd493%%3E\nReflection: tag-break",
			srv.URL),
	}
	reproduced, detail := validateXSSConfirmed(context.Background(), client, f)
	if !reproduced {
		t.Fatalf("canary still reflects, got: %s", detail)
	}
}

func TestValidateOpenRedirectChecksRecordedHost(t *testing.T) {
	srv := validatorFixture(t)
	defer srv.Close()
	client := validatorClient(t, srv.URL)

	f := Finding{
		Type: "open_redirect", Name: "Open redirect via ?next=",
		Evidence: fmt.Sprintf("%s/redir?next=https%%3A%%2F%%2Fevil.example%%2Fcollect → 302 Location: https://evil.example/collect",
			srv.URL),
	}
	reproduced, detail := validateOpenRedirect(context.Background(), client, f)
	if !reproduced {
		t.Fatalf("redirect still lands on recorded host, got: %s", detail)
	}
}

func TestValidateLFIReplaysRecord(t *testing.T) {
	srv := validatorFixture(t)
	defer srv.Close()
	client := validatorClient(t, srv.URL)

	f := Finding{
		Type: "lfi_confirmed", Name: "LFI: param f reads structural file record",
		Evidence: "root:x:0:0:root @ " + srv.URL + "/lfi?f=../../etc/passwd",
	}
	reproduced, detail := validateLFIRecord(context.Background(), client, f)
	if !reproduced {
		t.Fatalf("record still reads, got: %s", detail)
	}
}

func TestAmendForValidationDowngradesConfidence(t *testing.T) {
	f := Finding{Type: "xss_confirmed", Name: "x", Confidence: 0.9}
	out := amendForValidation(f, false, "canary no longer reflects")
	if out.Metadata["revalidation"] != "not-reproduced" {
		t.Fatalf("missing revalidation mark: %+v", out.Metadata)
	}
	if out.Confidence >= 0.9 {
		t.Fatalf("confidence must drop on failed replay, got %v", out.Confidence)
	}

	ok := amendForValidation(f, true, "reproduced")
	if ok.Metadata["revalidation"] != "reproduced" || ok.Confidence != 0.9 {
		t.Fatalf("reproduced finding must keep confidence, got %+v", ok)
	}
}

func TestValidateFindingsSkipsCancelledContext(t *testing.T) {
	brain := NewBrain("https://target.test", nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// Must return immediately without touching findings or transport.
	brain.validateFindings(ctx)
}
