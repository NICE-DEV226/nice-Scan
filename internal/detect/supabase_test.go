package detect

import (
	"encoding/base64"
	"strings"
	"testing"
)

func jwtWithRole(role string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return "eyJhbGciOiJIUzI1NiJ9." + enc([]byte(`{"role":"`+role+`","ref":"abc"}`)) + "." + enc([]byte("signature-bytes-long-enough"))
}

func TestExtractSupabaseRefsFindsProjectAndSurface(t *testing.T) {
	anon := jwtWithRole("anon")
	text := `
		const sb = createClient("https://okabcernttvhuqhopowa.supabase.co",
			"` + anon + `");
		sb.from("profiles").select("*");
		sb.rpc("get_profile_by_phone", { p_phone: "1" });
		fetch("https://okabcernttvhuqhopowa.supabase.co/functions/v1/send-push");
	`
	refs := ExtractSupabaseRefs(text)
	if len(refs) != 1 {
		t.Fatalf("want 1 ref, got %d", len(refs))
	}
	r := refs[0]
	if r.ProjectURL != "https://okabcernttvhuqhopowa.supabase.co" {
		t.Fatalf("bad project URL %q", r.ProjectURL)
	}
	if r.AnonKey != anon || r.KeyRole != "anon" {
		t.Fatalf("anon key not decoded: role=%q", r.KeyRole)
	}
	for _, want := range []string{"profiles"} {
		if !contains(r.Tables, want) {
			t.Fatalf("table %q missing from %v", want, r.Tables)
		}
	}
	for _, want := range []string{"get_profile_by_phone"} {
		if !contains(r.RPCs, want) {
			t.Fatalf("rpc %q missing from %v", want, r.RPCs)
		}
	}
	for _, want := range []string{"send-push"} {
		if !contains(r.Functions, want) {
			t.Fatalf("function %q missing from %v", want, r.Functions)
		}
	}
}

func TestExtractSupabaseRefsSkipsServiceRoleKey(t *testing.T) {
	service := jwtWithRole("service_role")
	anon := jwtWithRole("anon")
	text := `url https://proj.supabase.co key ` + service + ` other ` + anon
	refs := ExtractSupabaseRefs(text)
	if len(refs) != 1 {
		t.Fatalf("want 1 ref, got %d", len(refs))
	}
	if refs[0].AnonKey != anon {
		t.Fatal("service_role JWT must not be picked as the anon key")
	}
}

func TestExtractSupabaseRefsNoProjectNoRef(t *testing.T) {
	if refs := ExtractSupabaseRefs(`fetch("/api/v1/users")`); refs != nil {
		t.Fatalf("no supabase URL must yield no refs, got %v", refs)
	}
}

func TestExtractSupabaseRefsPublishableKey(t *testing.T) {
	text := `sb.createClient("https://abc.supabase.co", "sb_publishable_4eC39HdaYlF-abcdef")`
	refs := ExtractSupabaseRefs(text)
	if len(refs) != 1 || refs[0].AnonKey == "" || refs[0].KeyRole != "publishable" {
		t.Fatalf("publishable key not captured: %+v", refs)
	}
}

func TestExtractSupabaseRefsDedupesProjectURL(t *testing.T) {
	text := strings.Repeat("https://dup.supabase.co ", 3)
	refs := ExtractSupabaseRefs(text)
	if len(refs) != 1 {
		t.Fatalf("duplicate project URLs must collapse to one ref, got %d", len(refs))
	}
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
