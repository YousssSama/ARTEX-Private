package report

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Exploitation-chain detection.
//
// ARTEX records vulnerabilities as individual findings. Looked at one at a time,
// several of them read as "medium": an open redirect, a leaked object id, a
// permissive CORS policy, an SSRF that only reaches an internal host. In a real
// program the money is in the *combination* — an SSRF that reaches the cloud
// metadata endpoint is a cloud-account takeover; a leaked id that feeds an IDOR
// is bulk data extraction. Reviewing findings piece by piece is exactly how those
// critical chains get missed.
//
// DetectChains is a deterministic, side-effect-free pass over the findings a task
// already holds. It knows a small catalogue of well-understood chain patterns
// (chainRule) and, whenever a set of *related* findings satisfies one, emits a
// Chain whose combined severity and impact exceed the sum of its parts. It is the
// post-hoc, machine-side complement to the planner's "chain synthesis" guidance
// (see agent/planner.go): the planner asks the LLM to compose primitives while it
// hunts; this surfaces the compositions it already proved, so none is left
// isolated in the report.
//
// Like FindingNovelty it is computed only from metadata ARTEX already stores — the
// vulnerability class, the finding's name/summary text, which assets it anchors,
// its proof-of-exploitation level and verification state. No network, no model
// call, so the same findings always yield the same chains.
//
// Adding a pattern is a one-entry change to chainRules; the rules and the
// procedure for extending them are documented in docs/chaining.md.

// Chain is a composition of individually-reported findings that together reach a
// higher impact than any one of them alone.
type Chain struct {
	// Rule is the matched pattern's stable id (e.g. "ssrf-cloud-metadata").
	Rule string `json:"rule"`
	// Title is the human-readable chain name.
	Title string `json:"title"`
	// Severity is the chain's combined severity (critical/high/medium/low) — by
	// construction at least as high as, and usually higher than, any member.
	Severity string `json:"severity"`
	// Impact is a one-line description of what the combined chain achieves.
	Impact string `json:"impact"`
	// Score is 0..100: confidence that this is a genuine, exploitable chain.
	Score int `json:"score"`
	// FindingIDs are the contributing findings' standalone-table ids, in link order.
	FindingIDs []int64 `json:"finding_ids"`
	// Steps narrate the chain, one entry per contributing finding, in link order.
	Steps []ChainStep `json:"steps"`
	// Rationale explains, in one line, why these findings combine.
	Rationale string `json:"rationale"`
}

// ChainStep is one link of a chain: the finding that plays a given role.
type ChainStep struct {
	FindingID int64  `json:"finding_id"`
	Role      string `json:"role"` // the link's role in the chain, e.g. "primitive", "sink"
	Class     string `json:"class"`
	Title     string `json:"title"`
	Severity  string `json:"severity"`
}

// chainRule is one catalogued chain pattern: an ordered list of links that each
// a distinct, related finding must satisfy for the chain to fire.
type chainRule struct {
	ID       string
	Title    string
	Severity string // the combined severity when the rule matches
	Impact   string
	Base     int // base confidence score before per-finding bonuses
	Links    []chainLink
}

// chainLink is one position in a rule. A finding satisfies it when its normalized
// vulnerability class contains any Class token, or its name/summary text contains
// any Keyword. Keywords catch signals the class field does not capture (an SSRF
// finding whose class is "ssrf" but whose summary mentions "169.254.169.254").
type chainLink struct {
	Role     string
	Class    []string
	Keywords []string
}

// chainRules is the catalogue. Each entry is a widely-recognised bug-bounty chain
// whose combined impact is strictly greater than its isolated parts. Order is not
// significant; every rule is evaluated against every related finding set. To add a
// pattern, append a rule here and a case to chains_test.go — see docs/chaining.md.
var chainRules = []chainRule{
	{
		ID:       "ssrf-cloud-metadata",
		Title:    "SSRF → cloud metadata → credential theft",
		Severity: db.SeverityCritical,
		Impact:   "An SSRF primitive reaches the cloud instance-metadata endpoint and exfiltrates IAM credentials, escalating a request-forgery bug into full cloud-account compromise.",
		Base:     85,
		Links: []chainLink{
			{Role: "primitive", Class: []string{"ssrf", "xxe"}, Keywords: []string{"server-side request", "ssrf"}},
			{Role: "sink", Class: []string{"metadata", "imds", "cloud_cred", "instance_credential"}, Keywords: []string{"169.254.169.254", "instance metadata", "metadata endpoint", "imds", "iam credential", "instance profile", "metadata.google", "access key"}},
		},
	},
	{
		ID:       "idor-sensitive-id-leak",
		Title:    "Identifier leak → IDOR/BOLA → bulk data extraction",
		Severity: db.SeverityCritical,
		Impact:   "A leaked or guessable object identifier feeds an IDOR/BOLA, turning a single-record access flaw into enumeration of other users' records at scale.",
		Base:     80,
		Links: []chainLink{
			{Role: "primitive", Class: []string{"id_leak", "predictable_id", "sequential_id", "enumerat", "token_leak", "info_disclos"}, Keywords: []string{"predictable id", "sequential id", "guessable id", "leaked identifier", "exposed user id", "enumerable"}},
			{Role: "sink", Class: []string{"idor", "bola", "broken_object", "broken_function", "bfla"}, Keywords: []string{"insecure direct object", "idor", "object-level authorization"}},
		},
	},
	{
		ID:       "open-redirect-oauth-takeover",
		Title:    "Open redirect → OAuth token theft → account takeover",
		Severity: db.SeverityCritical,
		Impact:   "An open redirect on an OAuth-trusted host captures the authorization code / access token delivered to redirect_uri, yielding a full account takeover.",
		Base:     80,
		Links: []chainLink{
			{Role: "primitive", Class: []string{"open_redirect", "openredirect"}, Keywords: []string{"open redirect", "unvalidated redirect"}},
			{Role: "sink", Class: []string{"oauth", "saml", "jwt", "sso", "token"}, Keywords: []string{"oauth", "access_token", "authorization code", "redirect_uri", "id_token", "sso"}},
		},
	},
	{
		ID:       "lfi-log-poisoning-rce",
		Title:    "Path traversal/LFI → log or file poisoning → RCE",
		Severity: db.SeverityCritical,
		Impact:   "Local file inclusion / path traversal reads a log or file whose contents an attacker controls, promoting file disclosure into remote code execution.",
		Base:     82,
		Links: []chainLink{
			{Role: "primitive", Class: []string{"lfi", "path_traversal", "directory_traversal", "file_read", "arbitrary_file_read"}, Keywords: []string{"local file inclusion", "path traversal", "directory traversal", "arbitrary file read"}},
			{Role: "sink", Class: []string{"log_poison", "log_injection", "file_write", "arbitrary_file_write", "file_upload", "upload"}, Keywords: []string{"log poisoning", "log injection", "arbitrary file write", "file upload", "poison the log"}},
		},
	},
	{
		ID:       "cors-csrf-state-change",
		Title:    "Permissive CORS → token/session read → forged state change",
		Severity: db.SeverityHigh,
		Impact:   "A permissive CORS policy lets an attacker's origin read the anti-CSRF token or session data, enabling a forged state-changing request the CSRF protection was meant to stop.",
		Base:     65,
		Links: []chainLink{
			{Role: "primitive", Class: []string{"cors"}, Keywords: []string{"access-control-allow-origin", "reflected origin", "permissive cors", "cors misconfig"}},
			{Role: "sink", Class: []string{"csrf", "state_chang"}, Keywords: []string{"cross-site request forgery", "csrf", "state-changing", "missing csrf token", "no csrf"}},
		},
	},
}

// DetectChains scans a batch of findings and returns every exploitation chain the
// rule catalogue recognises, most severe first. It is deterministic and does not
// mutate its input.
//
// Only "live" findings are considered: those a human or the agent marked false
// positive, ignored or duplicate are excluded, so a retracted primitive never
// anchors a chain. Findings are chainable only when related — they share an
// anchored asset or originate from the same task — which keeps a rule from
// stitching together unrelated bugs on different targets.
func DetectChains(fs []*db.DBFinding) []Chain {
	active := make([]*db.DBFinding, 0, len(fs))
	for _, f := range fs {
		if f == nil || f.ID == 0 {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(f.Status)) {
		case db.FindingFalsePositive, db.FindingIgnored, db.FindingDuplicate:
			continue
		}
		active = append(active, f)
	}

	var chains []Chain
	seen := map[string]bool{}
	for _, rule := range chainRules {
		matchRule(rule, active, seen, &chains)
	}

	sortChains(chains)
	return chains
}

// matchRule fills a rule's links by backtracking: each link is satisfied by a
// distinct finding, and every finding after the first must be related to one
// already chosen, so the matched set forms a connected chain rather than an
// arbitrary cross-product. Distinct matched sets are de-duplicated per rule.
func matchRule(rule chainRule, fs []*db.DBFinding, seen map[string]bool, out *[]Chain) {
	chosen := make([]*db.DBFinding, 0, len(rule.Links))
	used := make(map[int64]bool, len(rule.Links))

	var rec func(linkIdx int)
	rec = func(linkIdx int) {
		if linkIdx == len(rule.Links) {
			emitChain(rule, chosen, seen, out)
			return
		}
		link := rule.Links[linkIdx]
		for _, f := range fs {
			if used[f.ID] || !linkMatches(link, f) {
				continue
			}
			if linkIdx > 0 && !relatedToAny(f, chosen) {
				continue
			}
			used[f.ID] = true
			chosen = append(chosen, f)
			rec(linkIdx + 1)
			chosen = chosen[:len(chosen)-1]
			used[f.ID] = false
		}
	}
	rec(0)
}

// emitChain materializes one matched assignment into a Chain, de-duplicating by
// rule id + the sorted set of contributing finding ids.
func emitChain(rule chainRule, chosen []*db.DBFinding, seen map[string]bool, out *[]Chain) {
	ids := make([]int64, len(chosen))
	for i, f := range chosen {
		ids[i] = f.ID
	}
	key := rule.ID + "|" + dedupKey(ids)
	if seen[key] {
		return
	}
	seen[key] = true

	steps := make([]ChainStep, len(chosen))
	for i, f := range chosen {
		steps[i] = ChainStep{
			FindingID: f.ID,
			Role:      rule.Links[i].Role,
			Class:     f.VulnClass,
			Title:     findingTitle(f),
			Severity:  nz(f.Severity, "info"),
		}
	}

	*out = append(*out, Chain{
		Rule:       rule.ID,
		Title:      rule.Title,
		Severity:   rule.Severity,
		Impact:     rule.Impact,
		Score:      chainScore(rule, chosen),
		FindingIDs: ids,
		Steps:      steps,
		Rationale:  chainRationale(rule, steps),
	})
}

// chainScore starts from the rule's base confidence and adjusts for how far the
// contributing findings were actually proven, mirroring FindingNovelty's additive,
// clamped style. A chain built from exploited, verified findings is more credible
// than one stitched from two "potential" scanner hits.
func chainScore(rule chainRule, chosen []*db.DBFinding) int {
	score := rule.Base

	maxPoE, allZeroPoE := 0, true
	allVerified := true
	for _, f := range chosen {
		if f.PoELevel > maxPoE {
			maxPoE = f.PoELevel
		}
		if f.PoELevel > 0 {
			allZeroPoE = false
		}
		if !strings.EqualFold(strings.TrimSpace(f.VerificationStatus), "verified") {
			allVerified = false
		}
	}
	switch {
	case maxPoE >= 3:
		score += 10
	case allZeroPoE:
		score -= 10
	}
	if allVerified {
		score += 5
	}

	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	return score
}

func chainRationale(rule chainRule, steps []ChainStep) string {
	parts := make([]string, len(steps))
	for i, s := range steps {
		parts[i] = fmt.Sprintf("%s (#%d, %s)", s.Role, s.FindingID, nz(s.Class, "unclassified"))
	}
	return strings.Join(parts, " → ")
}

// linkMatches reports whether a finding satisfies a link: its normalized class
// contains a Class token, or its name/summary/class text contains a Keyword.
func linkMatches(link chainLink, f *db.DBFinding) bool {
	if matchesAnyToken(normalizeClassToken(f.VulnClass), link.Class) {
		return true
	}
	hay := strings.ToLower(f.Name + " " + f.Summary + " " + f.VulnClass)
	for _, kw := range link.Keywords {
		if kw != "" && strings.Contains(hay, kw) {
			return true
		}
	}
	return false
}

// relatedToAny reports whether f chains to at least one already-chosen finding.
func relatedToAny(f *db.DBFinding, chosen []*db.DBFinding) bool {
	for _, c := range chosen {
		if findingsRelated(f, c) {
			return true
		}
	}
	return false
}

// findingsRelated reports whether two findings belong to the same surface: they
// share an anchored asset, or they originate from the same task.
func findingsRelated(a, b *db.DBFinding) bool {
	if a == nil || b == nil || a.ID == b.ID {
		return false
	}
	if sharesAsset(a.AssetIDs, b.AssetIDs) {
		return true
	}
	if a.TaskID != nil && b.TaskID != nil && *a.TaskID == *b.TaskID {
		return true
	}
	return false
}

func sharesAsset(a, b []int64) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	set := make(map[int64]struct{}, len(a))
	for _, id := range a {
		if id > 0 {
			set[id] = struct{}{}
		}
	}
	for _, id := range b {
		if id > 0 {
			if _, ok := set[id]; ok {
				return true
			}
		}
	}
	return false
}

func dedupKey(ids []int64) string {
	c := append([]int64(nil), ids...)
	sort.Slice(c, func(i, j int) bool { return c[i] < c[j] })
	parts := make([]string, len(c))
	for i, id := range c {
		parts[i] = fmt.Sprint(id)
	}
	return strings.Join(parts, ",")
}

// sortChains orders chains most severe first, then by score, then by the lowest
// contributing finding id for a stable, deterministic order.
func sortChains(chains []Chain) {
	sort.SliceStable(chains, func(i, j int) bool {
		ri, rj := sevRank[chains[i].Severity], sevRank[chains[j].Severity]
		if ri != rj {
			return ri < rj
		}
		if chains[i].Score != chains[j].Score {
			return chains[i].Score > chains[j].Score
		}
		return minID(chains[i].FindingIDs) < minID(chains[j].FindingIDs)
	})
}

func minID(ids []int64) int64 {
	if len(ids) == 0 {
		return 0
	}
	m := ids[0]
	for _, id := range ids[1:] {
		if id < m {
			m = id
		}
	}
	return m
}

// ChainsMarkdown renders the detected chains as a report section. Returns "" when
// there are none, so callers can always append it.
func ChainsMarkdown(chains []Chain) string {
	if len(chains) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("## Exploitation Chains\n\n")
	fmt.Fprintf(&b, "%d chain(s) detected: isolated findings that combine into a higher-impact result. "+
		"Each is scored for confidence and listed most severe first.\n\n", len(chains))
	for i, c := range chains {
		fmt.Fprintf(&b, "### C%d. [%s] %s\n\n", i+1, strings.ToUpper(c.Severity), c.Title)
		fmt.Fprintf(&b, "- **Combined severity**: %s (confidence score %d/100)\n", c.Severity, c.Score)
		fmt.Fprintf(&b, "- **Impact**: %s\n", c.Impact)
		b.WriteString("- **Chain**:\n")
		for j, s := range c.Steps {
			fmt.Fprintf(&b, "  %d. _%s_ — [%s] %s (finding #%d)\n", j+1, s.Role, strings.ToUpper(s.Severity), s.Title, s.FindingID)
		}
		b.WriteString("\n")
	}
	return b.String()
}
