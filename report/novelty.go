package report

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Novelty is ARTEX's duplicate-risk signal: an estimate of how likely a finding
// is to be *original* rather than something another researcher's scanner already
// reported to the same program. It is not a severity and not a claim of validity
// — a Critical finding can still be a near-certain duplicate (a reflected XSS on
// a common parameter), and a Medium logic flaw can be unique.
//
// The point is triage economics. On a public target the easy, templatable classes
// on the picked-clean surface are what everyone's scanner finds, so reporting them
// burns signal and usually earns a "duplicate". Surfacing a novelty estimate lets
// the researcher (and the agent) spend effort and submit reports on the findings
// least likely to collide with the existing queue first.
//
// It is deliberately computed only from fields ARTEX already records — the
// vulnerability class, how many assets the finding spans (a multi-asset finding is
// usually a chain, not a single templatable bug), how far exploitation actually
// reached (PoE), and whether counterevidence was documented (a sign the finding
// was reasoned about, not pattern-matched). No network, no model call.
type Novelty struct {
	// Score is 0..100; higher means more likely original (lower duplicate risk).
	Score int
	// Tier buckets the score: "high" / "medium" / "low" novelty.
	Tier string
	// DuplicateRisk is the inverse band: "low" / "medium" / "high".
	DuplicateRisk string
	// Reasons are the human-readable drivers, most significant first.
	Reasons []string
}

var noveltyNonAlnum = regexp.MustCompile(`[^a-z0-9]+`)

// lowNoveltyClassTokens are substrings of vulnerability classes that scanners
// template and that dominate the duplicate queue on well-trodden public targets.
var lowNoveltyClassTokens = []string{
	"reflected_xss", "reflectedxss", "self_xss", "selfxss",
	"clickjack", "security_header", "securityheader", "missing_header", "x_frame",
	"open_redirect", "openredirect", "version_disclos", "banner", "fingerprint",
	"directory_listing", "dir_listing", "autocomplete", "cookie_flag", "cookie_without",
	"tls_", "ssl_", "weak_cipher", "mixed_content", "cors_wildcard", "cors_public",
	"spf", "dmarc", "dkim", "email_spoof", "host_header_basic", "rate_limit_basic",
	"verbose_error", "info_disclos", "robots", "default_page", "default_cred_known",
}

// highNoveltyClassTokens mark classes that are usually application-specific,
// reasoned chains, or authorization boundaries — the opposite of templatable.
var highNoveltyClassTokens = []string{
	"business_logic", "businesslogic", "logic_flaw",
	"idor", "bola", "broken_object", "broken_function", "bfla",
	"auth_bypass", "authbypass", "privilege_escal", "privesc", "account_takeover", "ato",
	"race_condition", "race", "toctou",
	"deserial", "ssti", "rce", "sqli", "nosqli", "ssrf", "xxe",
	"mass_assign", "prototype_pollut", "graphql", "oauth", "saml", "jwt",
	"chain", "workflow", "price", "quota", "entitlement",
}

// FindingNovelty estimates how original a finding is from the metadata ARTEX
// already holds. It is deterministic and side-effect free.
func FindingNovelty(f *db.DBFinding) Novelty {
	if f == nil {
		return Novelty{Score: 50, Tier: "medium", DuplicateRisk: "medium"}
	}
	score := 50
	var reasons []string

	cls := normalizeClassToken(f.VulnClass)
	switch {
	case matchesAnyToken(cls, highNoveltyClassTokens):
		score += 25
		reasons = append(reasons, "application-specific / chain-class vulnerability")
	case matchesAnyToken(cls, lowNoveltyClassTokens):
		score -= 30
		reasons = append(reasons, "scanner-templatable class (commonly already reported)")
	}

	// Asset span: a finding bound to several assets is almost always a chain or a
	// cross-asset authorization issue, not a single templatable bug.
	switch n := distinctAssetCount(f.AssetIDs); {
	case n >= 2:
		score += 15
		reasons = append(reasons, fmt.Sprintf("spans %d assets (likely a chain)", n))
	case n <= 1:
		score -= 5
	}

	// Proof-of-exploitation: a finding that actually reached impact is harder to
	// duplicate than a "potential" one a scanner flagged and moved on from.
	switch {
	case f.PoELevel >= 3:
		score += 15
		reasons = append(reasons, fmt.Sprintf("high proof-of-exploitation (PoE %d)", f.PoELevel))
	case f.PoELevel == 0:
		score -= 10
		reasons = append(reasons, "no exploitation proof declared")
	}

	// Documented counterevidence means the finding was reasoned about (what was
	// tried and ruled out), which correlates with depth over pattern-matching.
	if strings.TrimSpace(f.Counterevidence) != "" {
		score += 10
		reasons = append(reasons, "counterevidence documented (reasoned, not pattern-matched)")
	}

	// The program itself already told us when a finding was a duplicate.
	if strings.EqualFold(strings.TrimSpace(f.ReportState), "duplicate") {
		score -= 25
		reasons = append(reasons, "program marked a sibling report duplicate")
	}

	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}

	n := Novelty{Score: score, Reasons: reasons}
	switch {
	case score >= 65:
		n.Tier, n.DuplicateRisk = "high", "low"
	case score >= 35:
		n.Tier, n.DuplicateRisk = "medium", "medium"
	default:
		n.Tier, n.DuplicateRisk = "low", "high"
	}
	if len(n.Reasons) == 0 {
		n.Reasons = []string{"no strong novelty signal either way"}
	}
	return n
}

// noveltyBullet renders the one-line novelty estimate for a finding's report
// block. Empty finding → empty string, so callers can always append it.
func noveltyBullet(f *db.DBFinding) string {
	if f == nil {
		return ""
	}
	n := FindingNovelty(f)
	return fmt.Sprintf("- **Novelty**: %s (duplicate risk: %s, score %d/100) — %s\n",
		n.Tier, n.DuplicateRisk, n.Score, strings.Join(n.Reasons, "; "))
}

// SortFindingsByNovelty orders findings most-original first, so a researcher can
// submit the reports least likely to be duplicates before the rest. Severity is
// the tie-break (a unique Critical still outranks a unique Low). Stable and
// side-effect free apart from reordering the slice in place.
func SortFindingsByNovelty(fs []*db.DBFinding) {
	sort.SliceStable(fs, func(i, j int) bool {
		si, sj := FindingNovelty(fs[i]).Score, FindingNovelty(fs[j]).Score
		if si != sj {
			return si > sj
		}
		ri, rj := sevRank[fs[i].Severity], sevRank[fs[j].Severity]
		if ri != rj {
			return ri < rj
		}
		return fs[i].CreatedAt.After(fs[j].CreatedAt)
	})
}

func normalizeClassToken(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.Trim(noveltyNonAlnum.ReplaceAllString(s, "_"), "_")
}

func matchesAnyToken(normalizedClass string, tokens []string) bool {
	if normalizedClass == "" {
		return false
	}
	for _, t := range tokens {
		if strings.Contains(normalizedClass, t) {
			return true
		}
	}
	return false
}

func distinctAssetCount(ids []int64) int {
	if len(ids) == 0 {
		return 0
	}
	seen := make(map[int64]struct{}, len(ids))
	for _, id := range ids {
		if id > 0 {
			seen[id] = struct{}{}
		}
	}
	return len(seen)
}
