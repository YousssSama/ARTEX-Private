package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestSurfaceDiffEmptyMarshalsArraysNotNull(t *testing.T) {
	// An empty diff must serialize its slices as [] (not null): the web panel
	// indexes delta.new/.new_params/.new_ports directly and a null crashes it.
	d := SurfaceDiff(nil, nil)
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{`"new":[]`, `"new_params":[]`, `"new_ports":[]`, `"removed":[]`} {
		if !strings.Contains(s, want) {
			t.Fatalf("empty diff JSON missing %q\n%s", want, s)
		}
	}
	if strings.Contains(s, "null") {
		t.Fatalf("empty diff JSON must not contain null: %s", s)
	}
}

func ptrInt(i int) *int { return &i }

func endpointAsset(id int64, method, url string, params ...map[string]any) *db.Asset {
	return &db.Asset{ID: id, Type: "endpoint", Method: method, URL: url, Params: params}
}

func param(location, name string) map[string]any {
	return map[string]any{"location": location, "name": name}
}

func TestAssetSurfaceKeyMatchesUniqueIndexes(t *testing.T) {
	cases := []struct {
		name string
		a    *db.Asset
		want string
	}{
		{"subdomain", &db.Asset{Type: "subdomain", Domain: "API.Example.com", RecordType: "A"}, "sub:api.example.com|a"},
		{"ip", &db.Asset{Type: "ip", IP: "203.0.113.5"}, "ip:203.0.113.5"},
		{"service http", &db.Asset{Type: "service", ServiceType: "http", URL: "https://App.Example.com/login/"}, "svc:https://app.example.com/login"},
		{"endpoint default method", &db.Asset{Type: "endpoint", URL: "https://x.io/a"}, "ep:GET https://x.io/a"},
		{"endpoint case path kept", &db.Asset{Type: "endpoint", Method: "post", URL: "https://X.io/API/User"}, "ep:POST https://x.io/API/User"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := AssetSurfaceKey(c.a); got != c.want {
				t.Fatalf("key = %q, want %q", got, c.want)
			}
		})
	}
}

func TestNormalizeSurfaceURLCollapsesSpellings(t *testing.T) {
	a := normalizeSurfaceURL("HTTPS://Example.com/Path/")
	b := normalizeSurfaceURL("https://example.com/Path")
	if a != b {
		t.Fatalf("expected equal, got %q vs %q", a, b)
	}
	// Query string is preserved.
	if got := normalizeSurfaceURL("https://x.io/s?a=1"); got != "https://x.io/s?a=1" {
		t.Fatalf("query stripped: %q", got)
	}
}

func TestSurfaceDiffNewAssets(t *testing.T) {
	prev := []*db.Asset{
		{ID: 1, Type: "subdomain", Domain: "www.example.com"},
		endpointAsset(2, "GET", "https://www.example.com/home"),
	}
	cur := []*db.Asset{
		{ID: 1, Type: "subdomain", Domain: "www.example.com"},
		{ID: 3, Type: "subdomain", Domain: "admin.example.com"}, // new
		endpointAsset(2, "GET", "https://www.example.com/home"),
		endpointAsset(4, "POST", "https://www.example.com/api/pay"),                     // new
		{ID: 5, Type: "service", ServiceType: "http", URL: "https://admin.example.com"}, // new
	}
	d := SurfaceDiff(prev, cur)

	if len(d.New) != 3 {
		t.Fatalf("new = %d, want 3: %+v", len(d.New), d.New)
	}
	if d.PrevCount != 2 || d.CurrCount != 5 {
		t.Fatalf("counts prev=%d cur=%d", d.PrevCount, d.CurrCount)
	}
	// Ordering: subdomain before service before endpoint.
	if d.New[0].Category != SurfaceSubdomain || d.New[0].Label != "admin.example.com" {
		t.Fatalf("first new item = %+v", d.New[0])
	}
	byCat := d.NewByCategory()
	if len(byCat[SurfaceEndpoint]) != 1 || byCat[SurfaceEndpoint][0].Label != "POST https://www.example.com/api/pay" {
		t.Fatalf("endpoint bucket = %+v", byCat[SurfaceEndpoint])
	}
}

func TestSurfaceDiffNewParamsOnKnownEndpoint(t *testing.T) {
	prev := []*db.Asset{
		endpointAsset(2, "GET", "https://x.io/search", param("query", "q")),
	}
	cur := []*db.Asset{
		endpointAsset(2, "GET", "https://x.io/search", param("query", "q"), param("query", "debug"), param("body", "token")),
	}
	d := SurfaceDiff(prev, cur)
	if len(d.New) != 0 {
		t.Fatalf("expected no brand-new assets, got %+v", d.New)
	}
	if len(d.NewParams) != 1 {
		t.Fatalf("new params additions = %d, want 1", len(d.NewParams))
	}
	got := d.NewParams[0]
	if got.Endpoint != "GET https://x.io/search" {
		t.Fatalf("endpoint label = %q", got.Endpoint)
	}
	// Sorted, deduped, only the additions (not the pre-existing query:q).
	want := []string{"body:token", "query:debug"}
	if strings.Join(got.Params, ",") != strings.Join(want, ",") {
		t.Fatalf("params = %v, want %v", got.Params, want)
	}
}

func TestSurfaceDiffNewPortsOnKnownHost(t *testing.T) {
	prev := []*db.Asset{
		{ID: 9, Type: "ip", IP: "203.0.113.9", OpenPorts: []map[string]any{{"port": float64(80), "service": "http"}}},
	}
	cur := []*db.Asset{
		{ID: 9, Type: "ip", IP: "203.0.113.9", OpenPorts: []map[string]any{
			{"port": float64(80), "service": "http"},
			{"port": float64(443), "service": "https"},
			{"port": float64(22), "service": "ssh"},
		}},
	}
	d := SurfaceDiff(prev, cur)
	if len(d.NewPorts) != 1 {
		t.Fatalf("new ports additions = %d, want 1", len(d.NewPorts))
	}
	want := []string{"22/ssh", "443/https"}
	if strings.Join(d.NewPorts[0].Ports, ",") != strings.Join(want, ",") {
		t.Fatalf("ports = %v, want %v", d.NewPorts[0].Ports, want)
	}
}

func TestSurfaceDiffRemoved(t *testing.T) {
	prev := []*db.Asset{
		{ID: 1, Type: "subdomain", Domain: "old.example.com"},
		{ID: 2, Type: "subdomain", Domain: "keep.example.com"},
	}
	cur := []*db.Asset{
		{ID: 2, Type: "subdomain", Domain: "keep.example.com"},
	}
	d := SurfaceDiff(prev, cur)
	if len(d.Removed) != 1 || d.Removed[0].Label != "old.example.com" {
		t.Fatalf("removed = %+v", d.Removed)
	}
}

func TestFreshSurfaceSinceTreatsAllAsNew(t *testing.T) {
	fresh := []*db.Asset{
		{ID: 1, Type: "subdomain", Domain: "new.example.com"},
		endpointAsset(2, "GET", "https://new.example.com/a"),
	}
	d := FreshSurfaceSince(fresh)
	if len(d.New) != 2 {
		t.Fatalf("new = %d, want 2", len(d.New))
	}
	// No previous set → no removed section ever.
	if len(d.Removed) != 0 {
		t.Fatalf("removed should be empty, got %+v", d.Removed)
	}
	if d.Empty() {
		t.Fatalf("delta should not be empty")
	}
}

func TestSurfaceDiffDedupesCurrentDuplicates(t *testing.T) {
	cur := []*db.Asset{
		{ID: 1, Type: "subdomain", Domain: "dup.example.com"},
		{ID: 2, Type: "subdomain", Domain: "dup.example.com"}, // same identity
	}
	d := SurfaceDiff(nil, cur)
	if len(d.New) != 1 {
		t.Fatalf("new = %d, want 1 (deduped)", len(d.New))
	}
}

func TestSurfaceDiffMarkdownRendersSections(t *testing.T) {
	d := &SurfaceDelta{
		New: []SurfaceItem{
			{Category: SurfaceSubdomain, Key: "sub:admin.example.com|", Label: "admin.example.com", AssetID: 3},
		},
		NewParams: []SurfaceParamAddition{
			{Endpoint: "GET https://x.io/s", Params: []string{"query:debug"}},
		},
		PrevCount: 1, CurrCount: 2,
	}
	since := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	md := SurfaceDiffMarkdown(d, since, now)
	for _, want := range []string{
		"# Fresh Attack Surface",
		"**Since**: 2026-11-28 10:00:00",
		"## New subdomains (1)",
		"admin.example.com",
		"## New parameters on known endpoints (1)",
		"query:debug",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown missing %q\n---\n%s", want, md)
		}
	}
}

func TestSurfaceDiffMarkdownEmpty(t *testing.T) {
	md := SurfaceDiffMarkdown(&SurfaceDelta{}, time.Time{}, time.Now())
	if !strings.Contains(md, "No surface change detected") {
		t.Fatalf("expected empty notice, got:\n%s", md)
	}
}

func TestSurfaceInlineCodeNeutralizesBackticks(t *testing.T) {
	a := &db.Asset{Type: "endpoint", Method: "GET", URL: "https://x.io/`whoami`"}
	d := FreshSurfaceSince([]*db.Asset{{ID: 1, Type: a.Type, Method: a.Method, URL: a.URL}})
	md := SurfaceDiffMarkdown(d, time.Time{}, time.Now())
	if strings.Contains(md, "`whoami`") {
		t.Fatalf("raw backticks leaked into markdown:\n%s", md)
	}
}

// Keep the ptrInt helper referenced so it is available for future port/status
// fixtures without tripping unused-symbol checks.
var _ = ptrInt
