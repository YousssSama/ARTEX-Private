package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestFindingNoveltyDuplicatePronePattern(t *testing.T) {
	// A reflected XSS on a single asset with no proof is exactly what every
	// scanner reports → low novelty, high duplicate risk.
	n := FindingNovelty(&db.DBFinding{
		VulnClass: "reflected_xss",
		Severity:  "medium",
		AssetIDs:  []int64{7},
		PoELevel:  0,
	})
	if n.Tier != "low" || n.DuplicateRisk != "high" {
		t.Fatalf("expected low novelty / high dup risk, got tier=%s dup=%s score=%d", n.Tier, n.DuplicateRisk, n.Score)
	}
}

func TestFindingNoveltyOriginalChain(t *testing.T) {
	// A multi-asset business-logic chain with high PoE and counterevidence is the
	// kind of finding that is rarely a duplicate → high novelty, low dup risk.
	n := FindingNovelty(&db.DBFinding{
		VulnClass:       "business_logic",
		Severity:        "high",
		AssetIDs:        []int64{1, 2, 3},
		PoELevel:        4,
		Counterevidence: "tried X and Y, ruled out",
	})
	if n.Tier != "high" || n.DuplicateRisk != "low" {
		t.Fatalf("expected high novelty / low dup risk, got tier=%s dup=%s score=%d", n.Tier, n.DuplicateRisk, n.Score)
	}
	if n.Score <= FindingNovelty(&db.DBFinding{VulnClass: "reflected_xss", AssetIDs: []int64{1}}).Score {
		t.Fatal("chain finding should outscore a templatable single-asset finding")
	}
}

func TestFindingNoveltyBoundsAndNilSafe(t *testing.T) {
	if got := FindingNovelty(nil); got.Score != 50 || got.Tier != "medium" {
		t.Fatalf("nil finding should be neutral, got %+v", got)
	}
	for _, f := range []*db.DBFinding{
		{VulnClass: "reflected_xss", PoELevel: 0, ReportState: "duplicate", AssetIDs: []int64{9}},
		{VulnClass: "business_logic", PoELevel: 4, AssetIDs: []int64{1, 2, 3, 4}, Counterevidence: "x"},
	} {
		n := FindingNovelty(f)
		if n.Score < 0 || n.Score > 100 {
			t.Fatalf("score out of bounds: %d", n.Score)
		}
	}
}

func TestSortFindingsByNoveltyOriginalFirst(t *testing.T) {
	dup := &db.DBFinding{VulnClass: "clickjacking", Severity: "high", AssetIDs: []int64{1}, PoELevel: 0}
	orig := &db.DBFinding{VulnClass: "idor", Severity: "medium", AssetIDs: []int64{1, 2}, PoELevel: 3}
	fs := []*db.DBFinding{dup, orig}
	SortFindingsByNovelty(fs)
	if fs[0] != orig {
		t.Fatal("expected the original (higher-novelty) finding to sort first")
	}
}

func TestNoveltyBulletRendersInExport(t *testing.T) {
	f := &db.DBFinding{VulnClass: "business_logic", Severity: "high", AssetIDs: []int64{1, 2}, PoELevel: 4}
	md := SingleFindingMarkdown(f, time.Now())
	if !strings.Contains(md, "**Novelty**:") || !strings.Contains(md, "duplicate risk:") {
		t.Fatalf("novelty bullet missing from single-finding export:\n%s", md)
	}
	batch := FindingsMarkdown([]*db.DBFinding{f}, time.Now())
	if !strings.Contains(batch, "**Novelty**:") {
		t.Fatal("novelty bullet missing from summary export")
	}
}
