package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func tid(v int64) *int64 { return &v }

func TestDetectChainsSSRFCloudMetadata(t *testing.T) {
	ssrf := &db.DBFinding{ID: 1, VulnClass: "ssrf", Severity: "medium", AssetIDs: []int64{10}, PoELevel: 3}
	meta := &db.DBFinding{ID: 2, VulnClass: "info_disclosure", Name: "Instance metadata exposed",
		Summary: "reached 169.254.169.254 and read IAM credentials", Severity: "medium", AssetIDs: []int64{10}}
	chains := DetectChains([]*db.DBFinding{ssrf, meta})
	if len(chains) != 1 {
		t.Fatalf("expected exactly 1 chain, got %d: %+v", len(chains), chains)
	}
	c := chains[0]
	if c.Rule != "ssrf-cloud-metadata" || c.Severity != db.SeverityCritical {
		t.Fatalf("unexpected chain: rule=%s sev=%s", c.Rule, c.Severity)
	}
	if len(c.FindingIDs) != 2 || c.FindingIDs[0] != 1 || c.FindingIDs[1] != 2 {
		t.Fatalf("expected findings [1 2] in link order, got %v", c.FindingIDs)
	}
	// PoE>=3 on the primitive gives the bonus over the base of 85.
	if c.Score != 95 {
		t.Fatalf("expected score 95 (base 85 + PoE bonus), got %d", c.Score)
	}
}

func TestDetectChainsRequiresRelation(t *testing.T) {
	// Same classes, but on disjoint assets and different tasks → no shared surface,
	// so the two bugs must NOT be stitched into a chain.
	ssrf := &db.DBFinding{ID: 1, VulnClass: "ssrf", AssetIDs: []int64{10}, TaskID: tid(1)}
	meta := &db.DBFinding{ID: 2, VulnClass: "cloud_cred", Summary: "instance metadata",
		AssetIDs: []int64{99}, TaskID: tid(2)}
	if chains := DetectChains([]*db.DBFinding{ssrf, meta}); len(chains) != 0 {
		t.Fatalf("expected no chain across unrelated findings, got %d: %+v", len(chains), chains)
	}
	// Relate them through a shared task and the chain fires.
	meta.TaskID = tid(1)
	if chains := DetectChains([]*db.DBFinding{ssrf, meta}); len(chains) != 1 {
		t.Fatalf("expected 1 chain once related by task, got %d", len(chains))
	}
}

func TestDetectChainsIDORIdentifierLeak(t *testing.T) {
	leak := &db.DBFinding{ID: 5, VulnClass: "info_disclosure", Name: "Sequential user id leaked",
		Summary: "response exposes a predictable id", AssetIDs: []int64{3}}
	idor := &db.DBFinding{ID: 6, VulnClass: "idor", Severity: "medium", AssetIDs: []int64{3}}
	chains := DetectChains([]*db.DBFinding{leak, idor})
	if len(chains) != 1 || chains[0].Rule != "idor-sensitive-id-leak" {
		t.Fatalf("expected idor-sensitive-id-leak chain, got %+v", chains)
	}
}

func TestDetectChainsOpenRedirectOAuth(t *testing.T) {
	red := &db.DBFinding{ID: 7, VulnClass: "open_redirect", AssetIDs: []int64{4}}
	oauth := &db.DBFinding{ID: 8, VulnClass: "oauth_misconfig", Summary: "leaks access_token via redirect_uri", AssetIDs: []int64{4}}
	chains := DetectChains([]*db.DBFinding{red, oauth})
	if len(chains) != 1 || chains[0].Rule != "open-redirect-oauth-takeover" {
		t.Fatalf("expected open-redirect-oauth-takeover chain, got %+v", chains)
	}
}

func TestDetectChainsLFILogPoisoning(t *testing.T) {
	lfi := &db.DBFinding{ID: 9, VulnClass: "path_traversal", AssetIDs: []int64{5}}
	poison := &db.DBFinding{ID: 10, VulnClass: "log_injection", Summary: "attacker-controlled log poisoning", AssetIDs: []int64{5}}
	chains := DetectChains([]*db.DBFinding{lfi, poison})
	if len(chains) != 1 || chains[0].Rule != "lfi-log-poisoning-rce" {
		t.Fatalf("expected lfi-log-poisoning-rce chain, got %+v", chains)
	}
}

func TestDetectChainsExcludesRetractedFindings(t *testing.T) {
	ssrf := &db.DBFinding{ID: 1, VulnClass: "ssrf", AssetIDs: []int64{10}, Status: db.FindingFalsePositive}
	meta := &db.DBFinding{ID: 2, VulnClass: "cloud_cred", Summary: "instance metadata", AssetIDs: []int64{10}}
	if chains := DetectChains([]*db.DBFinding{ssrf, meta}); len(chains) != 0 {
		t.Fatalf("a false-positive primitive must not anchor a chain, got %+v", chains)
	}
}

func TestDetectChainsNoPoEPenalty(t *testing.T) {
	// cors-csrf has base 65; with no PoE on either finding it drops by 10 to 55.
	cors := &db.DBFinding{ID: 1, VulnClass: "cors_misconfig", Summary: "reflected origin", AssetIDs: []int64{1}}
	csrf := &db.DBFinding{ID: 2, VulnClass: "csrf", Summary: "state-changing request with no csrf token", AssetIDs: []int64{1}}
	chains := DetectChains([]*db.DBFinding{cors, csrf})
	if len(chains) != 1 {
		t.Fatalf("expected 1 cors-csrf chain, got %d", len(chains))
	}
	if chains[0].Score != 55 {
		t.Fatalf("expected score 55 (base 65 - no-PoE penalty), got %d", chains[0].Score)
	}
}

func TestDetectChainsSortedCriticalFirst(t *testing.T) {
	// A high-severity cors-csrf and a critical ssrf-metadata on the same surface;
	// the critical must sort first.
	fs := []*db.DBFinding{
		{ID: 1, VulnClass: "cors_misconfig", Summary: "reflected origin", AssetIDs: []int64{1}},
		{ID: 2, VulnClass: "csrf", Summary: "no csrf token", AssetIDs: []int64{1}},
		{ID: 3, VulnClass: "ssrf", AssetIDs: []int64{1}, PoELevel: 4},
		{ID: 4, VulnClass: "cloud_cred", Summary: "instance metadata endpoint", AssetIDs: []int64{1}},
	}
	chains := DetectChains(fs)
	if len(chains) < 2 {
		t.Fatalf("expected at least 2 chains, got %d", len(chains))
	}
	if chains[0].Severity != db.SeverityCritical {
		t.Fatalf("expected a critical chain first, got %s", chains[0].Severity)
	}
}

func TestDetectChainsDeduplicates(t *testing.T) {
	ssrf := &db.DBFinding{ID: 1, VulnClass: "ssrf", AssetIDs: []int64{10}}
	meta := &db.DBFinding{ID: 2, VulnClass: "cloud_cred", Summary: "instance metadata", AssetIDs: []int64{10}}
	// Passing the same findings twice must not double-report the chain.
	chains := DetectChains([]*db.DBFinding{ssrf, meta, ssrf, meta})
	if len(chains) != 1 {
		t.Fatalf("expected deduplicated single chain, got %d", len(chains))
	}
}

func TestDetectChainsNilAndEmptySafe(t *testing.T) {
	if chains := DetectChains(nil); len(chains) != 0 {
		t.Fatalf("nil input should yield no chains, got %+v", chains)
	}
	if chains := DetectChains([]*db.DBFinding{nil, {ID: 0, VulnClass: "ssrf"}}); len(chains) != 0 {
		t.Fatalf("nil / id-0 findings should be skipped, got %+v", chains)
	}
}

func TestChainsMarkdownRenders(t *testing.T) {
	ssrf := &db.DBFinding{ID: 1, VulnClass: "ssrf", Name: "Blind SSRF", AssetIDs: []int64{10}, PoELevel: 3}
	meta := &db.DBFinding{ID: 2, VulnClass: "cloud_cred", Name: "IMDS credential read",
		Summary: "instance metadata endpoint", AssetIDs: []int64{10}}
	md := ChainsMarkdown(DetectChains([]*db.DBFinding{ssrf, meta}))
	for _, want := range []string{"## Exploitation Chains", "SSRF", "Combined severity", "finding #1", "finding #2"} {
		if !strings.Contains(md, want) {
			t.Fatalf("chains markdown missing %q:\n%s", want, md)
		}
	}
	if ChainsMarkdown(nil) != "" {
		t.Fatal("no chains should render an empty string")
	}
}

func TestChainsAppearInFindingsExport(t *testing.T) {
	ssrf := &db.DBFinding{ID: 1, VulnClass: "ssrf", Severity: "medium", AssetIDs: []int64{10}, PoELevel: 3}
	meta := &db.DBFinding{ID: 2, VulnClass: "cloud_cred", Severity: "medium",
		Summary: "instance metadata endpoint credentials", AssetIDs: []int64{10}}
	md := FindingsMarkdown([]*db.DBFinding{ssrf, meta}, time.Now())
	if !strings.Contains(md, "## Exploitation Chains") {
		t.Fatalf("exploitation chains section missing from findings export:\n%s", md)
	}
}
