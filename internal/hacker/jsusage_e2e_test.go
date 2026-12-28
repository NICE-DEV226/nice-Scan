package hacker

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/NICE-DEV226/nice-Scan/internal/transport"
)

// A Next.js-style settings chunk: fetch("/api/dash/"+e) helper with
// call-site action names, plus an embedded ad-template HTML literal
// in the first KB (the real manulofc.store bundle trips the old
// looksLikeHTMLDocument heuristic on exactly this).
func TestJSSecretsAddsConcatEndpoints(t *testing.T) {
	bundle := `(self.webpackChunk_N_E=[]).push([[662],{1169:()=>{let ad='<!doctype html><html><head><style>x{}</style></head><body></body></html>';` +
		`async function R(e,t){try{let n=await fetch("/api/dash/"+e,{method:"POST",body:JSON.stringify(t)});return await n.json()}catch(e){}}` +
		`R("get-settings",{});R("send-otp",{});R("verify-otp",{});R("save-settings",{});R("logout",{});}])`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(bundle))
	}))
	defer srv.Close()

	client := transport.NewClient(transport.WithRetries(0), transport.WithTimeout(10*time.Second))
	defer func() { _ = client.Close() }()

	kb := NewKnowledge(srv.URL)
	kb.AddJSScript("/settings.js")

	(&JSSecretsAction{}).Execute(context.Background(), srv.URL, kb, client)

	var paths []string
	for _, e := range kb.GetEndpoints() {
		paths = append(paths, e.Path)
	}
	for _, want := range []string{"/api/dash/get-settings", "/api/dash/send-otp", "/api/dash/verify-otp"} {
		ok := false
		for _, p := range paths {
			if strings.HasSuffix(p, want) {
				ok = true
			}
		}
		if !ok {
			t.Errorf("endpoint %q not added; got %v", want, paths)
		}
	}
}
