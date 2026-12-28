package engine

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/NICE-DEV226/nice-Scan/internal/transport"
	"github.com/NICE-DEV226/nice-Scan/internal/types"
)

// Business fixture:
//
//	/api/cart?qty=1    → echoes whatever qty it parsed (the bug under test)
//	/api/order?price=9 → 500s on negative price (unhandled path)
//	/api/basket?count=2→ properly refuses boundary values with 400
//	/about?qty=1       → non-business path; must never be probed
func bizFixture(t *testing.T, hits map[string]int) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		hits[r.URL.Path]++
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/cart":
			qty := r.URL.Query().Get("qty")
			_, _ = fmt.Fprintf(w, `{"qty":%s,"item":"widget","total":10}`, qty)
		case r.URL.Path == "/api/order":
			price := r.URL.Query().Get("price")
			if strings.HasPrefix(price, "-") {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_, _ = fmt.Fprintf(w, `{"price":%s,"status":"ok"}`, price)
		case r.URL.Path == "/api/basket":
			count := r.URL.Query().Get("count")
			if count == "-1" || count == "0" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = fmt.Fprintf(w, `{"count":%s,"status":"ok"}`, count)
		case r.URL.Path == "/about":
			_, _ = w.Write([]byte(`{"qty":1}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	return httptest.NewServer(mux)
}

func bizScanner(t *testing.T, base string) *Scanner {
	t.Helper()
	cfg := types.DefaultConfig()
	cfg.Targets = []string{base}
	client := transport.NewClient(transport.WithTargetScope(base), transport.WithPrivateNetworkAllowed(true))
	t.Cleanup(func() { _ = client.Close() })
	return NewScanner(cfg, client)
}

func bizResult(base string, urls ...string) *ScanResult {
	res := &ScanResult{}
	for _, u := range urls {
		res.Results = append(res.Results, &types.Result{
			Request:  &types.Request{Method: "GET", URL: u},
			Response: &types.Response{StatusCode: 200},
		})
	}
	return res
}

func TestBusinessLogicFindsAcceptedBoundaryValue(t *testing.T) {
	hits := map[string]int{}
	srv := bizFixture(t, hits)
	defer srv.Close()

	scanner := bizScanner(t, srv.URL)
	result := bizResult(srv.URL, srv.URL+"/api/cart?qty=1&item=widget")
	scanner.runBusinessLogicProbes(context.Background(), result)

	var accepted *types.Finding
	for i := range result.Findings {
		if strings.Contains(result.Findings[i].Name, "accepts boundary") {
			accepted = &result.Findings[i]
		}
	}
	if accepted == nil {
		t.Fatalf("expected boundary-acceptance finding, got %+v", result.Findings)
	}
	if accepted.Severity != types.SeverityMedium {
		t.Errorf("severity = %s, want medium", accepted.Severity)
	}
	if types.GradeOf(*accepted) != types.GradeProven {
		t.Errorf("grade = %s, want proven (JSON echo of tampered value)", types.GradeOf(*accepted))
	}
	if !strings.Contains(accepted.Evidence, "qty") || !strings.Contains(accepted.Evidence, "-1") {
		t.Errorf("evidence must cite param and value, got %q", accepted.Evidence)
	}
}

func TestBusinessLogicFindsUnhandledBoundaryError(t *testing.T) {
	hits := map[string]int{}
	srv := bizFixture(t, hits)
	defer srv.Close()

	scanner := bizScanner(t, srv.URL)
	result := bizResult(srv.URL, srv.URL+"/api/order?price=9")
	scanner.runBusinessLogicProbes(context.Background(), result)

	var serverErr *types.Finding
	for i := range result.Findings {
		if strings.Contains(result.Findings[i].Name, "server error") {
			serverErr = &result.Findings[i]
		}
	}
	if serverErr == nil {
		t.Fatalf("expected unhandled-input finding, got %+v", result.Findings)
	}
	if serverErr.Severity != types.SeverityLow {
		t.Errorf("severity = %s, want low", serverErr.Severity)
	}
	// -1 hits first and 500s; the 0 probe must not add a second verdict.
	if len(result.Findings) != 1 {
		t.Fatalf("one verdict per parameter, got %d findings", len(result.Findings))
	}
}

func TestBusinessLogicStaysSilentOnRefusalAndNonBusiness(t *testing.T) {
	hits := map[string]int{}
	srv := bizFixture(t, hits)
	defer srv.Close()

	scanner := bizScanner(t, srv.URL)
	result := bizResult(srv.URL,
		srv.URL+"/api/basket?count=2", // refuses boundary values → no finding
		srv.URL+"/about?qty=1",        // non-business path → never probed
	)
	scanner.runBusinessLogicProbes(context.Background(), result)

	for _, f := range result.Findings {
		t.Fatalf("false positive: %+v", f)
	}
	if hits["/about"] != 0 {
		t.Fatalf("non-business path must never receive a tamper probe, got %d hits", hits["/about"])
	}
}

func TestBusinessLogicCandidateAndParamFilters(t *testing.T) {
	results := []*types.Result{
		{Request: &types.Request{Method: "GET", URL: "https://t.example/api/cart?qty=1"}, Response: &types.Response{StatusCode: 200}},
		{Request: &types.Request{Method: "POST", URL: "https://t.example/api/cart?qty=2"}, Response: &types.Response{StatusCode: 200}},
		{Request: &types.Request{Method: "GET", URL: "https://t.example/api/cart?qty=3"}, Response: &types.Response{StatusCode: 404}},
		{Request: &types.Request{Method: "GET", URL: "https://t.example/about?qty=1"}, Response: &types.Response{StatusCode: 200}},
		{Request: &types.Request{Method: "GET", URL: "https://t.example/api/cart"}, Response: &types.Response{StatusCode: 200}}, // no query
	}
	got := bizCandidates(results)
	if len(got) != 1 || got[0] != "https://t.example/api/cart?qty=1" {
		t.Fatalf("candidates = %v", got)
	}

	// Numeric business params only: qty counts, item (string) and
	// redirect (non-business name) do not.
	params := bizParams("qty=1&item=abc&price=10.5&redirect=%2Fhome")
	want := []string{"price", "qty"}
	if fmt.Sprint(params) != fmt.Sprint(want) {
		t.Fatalf("params = %v, want %v", params, want)
	}
}
