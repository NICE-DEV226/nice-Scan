package hacker

import "testing"

func TestRobotsDisallowPaths(t *testing.T) {
	body := `User-agent: *
Disallow: /admin/
Disallow: /backup.zip
Allow: /public/
Disallow: /private/*.bak
Disallow:
Disallow: /
Sitemap: https://example.com/sitemap.xml
`
	got := robotsDisallowPaths(body)
	want := map[string]bool{"/admin/": true, "/backup.zip": true, "/public/": true}
	if len(got) != len(want) {
		t.Fatalf("want %d paths, got %v", len(want), got)
	}
	for _, p := range got {
		if !want[p] {
			t.Fatalf("unexpected path %q in %v", p, got)
		}
	}
}

func TestSitemapLocs(t *testing.T) {
	body := `<?xml version="1.0"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://example.com/</loc></url>
  <url><loc>https://example.com/about</loc></url>
  <url><loc>https://example.com/</loc></url>
</urlset>`
	got := sitemapLocs(body)
	if len(got) != 2 {
		t.Fatalf("want 2 deduped locs, got %v", got)
	}
}
