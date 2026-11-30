package agent

import (
	"context"
	"net/http"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// fakeReplayer answers ReplayAuthz from a table keyed by the injected auth header's
// Cookie value, so a test can give identity_a and identity_b distinct responses.
type fakeReplayer struct {
	byCookie map[string]struct {
		status int
		body   string
		ref    string
	}
	calls int
}

func (f *fakeReplayer) ReplayAuthz(_ context.Context, _, _ string, headers http.Header, _ []byte) (int, string, string, bool, error) {
	f.calls++
	r := f.byCookie[headers.Get("Cookie")]
	return r.status, r.body, r.ref, r.ref != "", nil
}

func creds() []db.TaskCredential {
	return []db.TaskCredential{
		{ID: 1, Domain: "app.example.com", Username: "alice", AuthHeader: "Cookie: s=alice"},
		{ID: 2, Domain: "app.example.com", Username: "bob", AuthHeader: "Cookie: s=bob"},
		{ID: 3, Domain: "app.example.com", Username: "carol"}, // no session recorded
	}
}

func runItem(t *testing.T, rep AuthzReplayer, r diffAuthzReq) diffAuthzOut {
	t.Helper()
	ts := &ToolSet{authzReplayer: rep}
	out := diffAuthzOut{Results: []map[string]any{}, Errors: []map[string]any{}}
	ts.runDiffAuthzItem(context.Background(), 0, r, creds(), &out)
	return out
}

func TestDiffAuthzCrossTenant(t *testing.T) {
	// alice (not supposed to own it) sees the same object bob owns → cross-tenant.
	rep := &fakeReplayer{byCookie: map[string]struct {
		status int
		body   string
		ref    string
	}{
		"s=alice": {200, `{"id":7,"owner":"bob","balance":42}`, "100-0001"},
		"s=bob":   {200, `{"id":7,"owner":"bob","balance":42}`, "100-0002"},
	}}
	out := runItem(t, rep, diffAuthzReq{
		URL: "https://app.example.com/orders/7", Method: "GET",
		IdentityA: "alice", IdentityB: "bob", ExpectedA: "not_owns",
	})
	if len(out.Results) != 1 || len(out.Errors) != 0 {
		t.Fatalf("want 1 result 0 errors, got results=%v errors=%v", out.Results, out.Errors)
	}
	if v := out.Results[0]["verdict"]; v != "cross_tenant_access" {
		t.Errorf("verdict = %v, want cross_tenant_access", v)
	}
	if out.Results[0]["traffic_ref_a"] != "100-0001" || out.Results[0]["traffic_ref_b"] != "100-0002" {
		t.Errorf("traffic refs not surfaced: %v", out.Results[0])
	}
}

func TestDiffAuthzProperlyScopedOn403(t *testing.T) {
	rep := &fakeReplayer{byCookie: map[string]struct {
		status int
		body   string
		ref    string
	}{
		"s=alice": {403, `{"error":"forbidden"}`, "100-0003"},
		"s=bob":   {200, `{"id":7,"owner":"bob"}`, "100-0004"},
	}}
	out := runItem(t, rep, diffAuthzReq{
		URL: "https://app.example.com/orders/7", Method: "GET",
		IdentityA: "alice", IdentityB: "bob", ExpectedA: "not_owns",
	})
	if len(out.Results) != 1 {
		t.Fatalf("want 1 result, got %v / %v", out.Results, out.Errors)
	}
	if v := out.Results[0]["verdict"]; v != "properly_scoped" {
		t.Errorf("verdict = %v, want properly_scoped", v)
	}
}

func TestDiffAuthzSameTenant(t *testing.T) {
	out := runItem(t, &fakeReplayer{}, diffAuthzReq{
		URL: "https://app.example.com/orders/7", Method: "GET",
		IdentityA: "alice", IdentityB: "alice", ExpectedA: "not_owns",
	})
	if len(out.Errors) != 1 || out.Errors[0]["error"] == nil {
		t.Fatalf("want a same_tenant error, got %v", out.Errors)
	}
	if msg, _ := out.Errors[0]["error"].(string); msg[:11] != "same_tenant" {
		t.Errorf("error = %q, want same_tenant prefix", msg)
	}
}

func TestDiffAuthzMissingAuth(t *testing.T) {
	out := runItem(t, &fakeReplayer{}, diffAuthzReq{
		URL: "https://app.example.com/orders/7", Method: "GET",
		IdentityA: "carol", IdentityB: "bob", ExpectedA: "not_owns",
	})
	if len(out.Errors) != 1 {
		t.Fatalf("want a missing_auth error, got %v", out.Errors)
	}
}

func TestDiffAuthzUnknownIdentity(t *testing.T) {
	out := runItem(t, &fakeReplayer{}, diffAuthzReq{
		URL: "https://app.example.com/orders/7", Method: "GET",
		IdentityA: "mallory", IdentityB: "bob", ExpectedA: "not_owns",
	})
	if len(out.Errors) != 1 {
		t.Fatalf("want an unknown_identity error, got %v", out.Errors)
	}
}

func TestDiffAuthzWriteIsPending(t *testing.T) {
	rep := &fakeReplayer{}
	out := runItem(t, rep, diffAuthzReq{
		URL: "https://app.example.com/orders/7", Method: "DELETE",
		IdentityA: "alice", IdentityB: "bob", ExpectedA: "not_owns",
		SideEffectRisk: "write",
	})
	if len(out.Pending) != 1 {
		t.Fatalf("write replay should be pending, got pending=%v results=%v", out.Pending, out.Results)
	}
	if rep.calls != 0 {
		t.Errorf("write replay must not be dispatched, but replayer was called %d times", rep.calls)
	}
}

func TestDiffAuthzInconclusiveOn404(t *testing.T) {
	rep := &fakeReplayer{byCookie: map[string]struct {
		status int
		body   string
		ref    string
	}{
		"s=alice": {404, ``, "100-0005"},
		"s=bob":   {200, `{"id":7}`, "100-0006"},
	}}
	out := runItem(t, rep, diffAuthzReq{
		URL: "https://app.example.com/orders/7", Method: "GET",
		IdentityA: "alice", IdentityB: "bob", ExpectedA: "not_owns",
	})
	if len(out.Results) != 1 || out.Results[0]["verdict"] != "inconclusive" {
		t.Fatalf("want inconclusive, got %v / %v", out.Results, out.Errors)
	}
}

func TestJudgeAuthz(t *testing.T) {
	cases := []struct {
		name                  string
		sa, sb, la, lb        int
		onlyB                 []string
		expected, wantVerdict string
	}{
		{"owner-sees-own", 200, 200, 100, 100, nil, "owns", "properly_scoped"},
		{"cross-tenant", 200, 200, 100, 100, nil, "not_owns", "cross_tenant_access"},
		{"reduced-view", 200, 200, 20, 100, []string{"balance", "owner"}, "not_owns", "properly_scoped"},
		{"status-mismatch", 200, 500, 100, 100, nil, "not_owns", "inconclusive"},
	}
	for _, c := range cases {
		if got := judgeAuthz(c.sa, c.sb, c.la, c.lb, c.onlyB, c.expected); got != c.wantVerdict {
			t.Errorf("%s: judgeAuthz = %q, want %q", c.name, got, c.wantVerdict)
		}
	}
}
