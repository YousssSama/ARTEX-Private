package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestCurlFromSnapshotGET(t *testing.T) {
	cmd := CurlFromSnapshot(db.TrafficEvidenceSnapshot{
		Method:  "GET",
		URL:     "https://example.com/a?id=1",
		ReqHead: "GET /a?id=1 HTTP/1.1\r\nHost: example.com\r\nCookie: s=abc\r\nUser-Agent: x\r\nContent-Length: 0\r\n\r\n",
	})
	if !strings.HasPrefix(cmd, "curl -sk 'https://example.com/a?id=1'") {
		t.Fatalf("unexpected prefix: %s", cmd)
	}
	if strings.Contains(cmd, "-X GET") {
		t.Error("GET should not emit an explicit -X")
	}
	if !strings.Contains(cmd, "-H 'Cookie: s=abc'") || !strings.Contains(cmd, "-H 'User-Agent: x'") {
		t.Errorf("exploit-bearing headers dropped: %s", cmd)
	}
	for _, skip := range []string{"Host:", "Content-Length:"} {
		if strings.Contains(cmd, skip) {
			t.Errorf("curl-managed header %q should be skipped: %s", skip, cmd)
		}
	}
}

func TestCurlFromSnapshotPOSTWithBody(t *testing.T) {
	cmd := CurlFromSnapshot(db.TrafficEvidenceSnapshot{
		Method:  "POST",
		URL:     "https://example.com/login",
		ReqHead: "POST /login HTTP/1.1\r\nContent-Type: application/json\r\n\r\n",
		ReqLen:  42,
	})
	if !strings.Contains(cmd, "-X POST") {
		t.Errorf("POST should emit -X POST: %s", cmd)
	}
	if !strings.Contains(cmd, "--data-binary") || !strings.Contains(cmd, "request message") {
		t.Errorf("a request with a body should point at the attached message: %s", cmd)
	}
}

func TestCurlFromSnapshotQuotingAndEmpty(t *testing.T) {
	cmd := CurlFromSnapshot(db.TrafficEvidenceSnapshot{Method: "GET", URL: "https://e.com/x?q=a'b"})
	if !strings.Contains(cmd, `'https://e.com/x?q=a'\''b'`) {
		t.Fatalf("single quote not escaped: %s", cmd)
	}
	if CurlFromSnapshot(db.TrafficEvidenceSnapshot{Method: "", URL: ""}) != "" {
		t.Fatal("missing method/url should yield no command")
	}
}

func TestPoCRendersInExportAndDedups(t *testing.T) {
	snap := db.TrafficEvidenceSnapshot{Method: "GET", URL: "https://example.com/a", ReqHead: "GET /a HTTP/1.1\r\nCookie: s=1\r\n\r\n"}
	f := &db.DBFinding{
		VulnClass: "idor",
		Severity:  "high",
		TrafficBindings: []db.FindingTrafficBinding{
			{ID: 1, Role: "request", Snapshot: snap},
			{ID: 2, Role: "request", Snapshot: snap}, // identical → deduped
		},
	}
	md := SingleFindingMarkdown(f, time.Now())
	if !strings.Contains(md, "## Reproduction (curl)") || !strings.Contains(md, "```bash") {
		t.Fatalf("curl PoC missing from single export:\n%s", md)
	}
	if strings.Count(md, "curl -sk") != 1 {
		t.Errorf("identical requests should be deduped to one curl, got %d", strings.Count(md, "curl -sk"))
	}
	if !strings.Contains(FindingsMarkdown([]*db.DBFinding{f}, time.Now()), "Reproduction (curl)") {
		t.Error("curl PoC missing from summary export")
	}
}
