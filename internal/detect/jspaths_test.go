package detect

import (
	"strings"
	"testing"
)

func TestExtractJSPaths(t *testing.T) {
	body := `
		const api = {
			users: "/api/v1/users",
			orders: '/api/v1/orders/{id}',
			admin: "/admin/panel",
			static: "/static/js/main.abc123.js",
			map: "/assets/index.js.map",
			img: "/img/logo.png",
			ext: "https://evil.example.com/steal",
			rel: "api/relative/path",
			ws: "/api/with space",
			pair: "/api/pair?number=",
			search: "/api/search?q=test&page=2",
		};
	`
	// Template literals carry ${} — never a concrete URL, must be skipped.
	body += "`/api/items/${id}`"
	got := ExtractJSPaths(body)
	set := map[string]bool{}
	for _, p := range got {
		set[p] = true
	}

	want := []string{"/api/v1/users", "/api/v1/orders/{id}", "/admin/panel", "/api/pair?number=", "/api/search?q=test&page=2"}
	for _, w := range want {
		if !set[w] {
			t.Errorf("missing path %q (got %v)", w, got)
		}
	}
	for _, p := range got {
		if strings.Contains(p, "evil.example.com") || strings.Contains(p, ".js") ||
			strings.Contains(p, ".map") || strings.Contains(p, ".png") ||
			strings.Contains(p, "relative") || strings.Contains(p, " ") ||
			strings.Contains(p, "$") {
			t.Errorf("non-path leaked: %q", p)
		}
	}
}

func TestExtractJSPathsDedupAndCap(t *testing.T) {
	var sb strings.Builder
	for i := 0; i < 200; i++ {
		sb.WriteString("'/api/ep" + strings.Repeat("x", i%7) + "'")
	}
	got := ExtractJSPaths(sb.String())
	if len(got) > JSPathMax {
		t.Fatalf("cap exceeded: %d > %d", len(got), JSPathMax)
	}
	seen := map[string]bool{}
	for _, p := range got {
		if seen[p] {
			t.Fatalf("duplicate path %q", p)
		}
		seen[p] = true
	}
}

func TestExtractJSAPIUsageConcat(t *testing.T) {
	// settings.js pattern: fetch("/api/dash/"+e) with R("get-settings") call sites.
	body := `async function R(e,t){let s=new AbortController;try{let n=await fetch("/api/dash/"+e,{method:"POST",body:JSON.stringify(t)}),a=await n.json();return{ok:n.ok}}catch(e){}}
		R("get-settings",{});R("send-otp",{});R("verify-otp",{});R("save-settings",{});R("logout",{});`
	u := ExtractJSAPIUsage(body)
	want := []string{"/api/dash/get-settings", "/api/dash/send-otp", "/api/dash/verify-otp", "/api/dash/save-settings", "/api/dash/logout"}
	for _, w := range want {
		found := false
		for _, ep := range u.Endpoints {
			if ep == w {
				found = true
			}
		}
		if !found {
			t.Errorf("missing concat endpoint %q (got %v)", w, u.Endpoints)
		}
	}
}

func TestExtractJSAPIUsageRPC(t *testing.T) {
	// admin.js pattern: fetch("/api/admin",{action:e}) with eF("overview") call sites.
	body := `async function eF(e){let a=await fetch("/api/admin",{method:"POST",body:JSON.stringify({password:g,action:e})});return await a.json()}
		eF("overview",{});eF("coins",{});eF("apikeys",{});eF("gold-adjust",{});`
	u := ExtractJSAPIUsage(body)
	acts := u.RPC["/api/admin"]
	for _, w := range []string{"overview", "coins", "apikeys", "gold-adjust"} {
		found := false
		for _, a := range acts {
			if a == w {
				found = true
			}
		}
		if !found {
			t.Errorf("missing rpc action %q (got %v)", w, acts)
		}
	}
}
