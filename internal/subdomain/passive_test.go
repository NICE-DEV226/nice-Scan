package subdomain

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHackertargetParsesCSV(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("api.example.com,1.2.3.4\napp.example.com,5.6.7.8\napi.example.com,9.9.9.9\n"))
	}))
	defer srv.Close()
	s := &HackertargetSource{Client: srv.Client()}
	// point the URL at the test server by overriding via a custom client transport is
	// overkill — instead test the parsing through a stubbed URL by hitting the real
	// path shape: use a transport rewrite.
	s.Client = &http.Client{Transport: rewriteHost{srv.URL}}
	got, err := s.Hosts(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 deduped hosts, got %v", got)
	}
}

type rewriteHost struct{ target string }

func (r rewriteHost) RoundTrip(req *http.Request) (*http.Response, error) {
	u := *req.URL
	u.Scheme = "http"
	u.Host = r.target[len("http://"):]
	req2 := req.Clone(req.Context())
	req2.URL = &u
	return http.DefaultTransport.RoundTrip(req2)
}
