package agent

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// overviewListKeys are the graph_overview fields whose loading changed when the
// overview switched to bounded reads (targeted lineage, SQL counts, windows
// loaded at display size).
var overviewListKeys = []string{
	"open_intents", "running_intents", "paused_intents", "recent_done_intents",
	"finding_list", "recent_facts", "findings_total", "facts", "stagnation_warning",
}

func overviewJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// foldNewestColdFacts adds one active digest over the newest cold, non-ledger
// facts (and a few cold finished intents) so the recent_* windows have hidden
// members to skip, not only the oldest region the seed folds.
func foldNewestColdFacts(t *testing.T, ts *db.ExplorationStore, facts, intents int) []int64 {
	t.Helper()
	cg, err := loadColdGraph(ts)
	if err != nil {
		t.Fatal(err)
	}
	hot := cg.hotSet()
	covered, err := ts.CoveredMembers()
	if err != nil {
		t.Fatal(err)
	}
	all, err := ts.Nodes(1 << 30)
	if err != nil {
		t.Fatal(err)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].ID > all[j].ID })
	var members []int64
	nf, ni := 0, 0
	for _, n := range all {
		if hot[n.ID] {
			continue
		}
		if _, ok := covered[n.ID]; ok {
			continue
		}
		switch {
		case n.Kind == db.KindFact && nf < facts:
			if _, h := isHypothesisNode(n); h {
				continue
			}
			if _, c := isCapabilityNode(n); c {
				continue
			}
			members = append(members, n.ID)
			nf++
		case n.Kind == db.KindIntent && ni < intents && (n.State == "done" || n.State == "blocked" || n.State == "exhausted"):
			members = append(members, n.ID)
			ni++
		}
	}
	if nf == 0 {
		t.Fatal("no cold fact to fold")
	}
	if _, err := ts.AddDigest(map[string]any{"body": "test fold", "generation": 1, "signature": "test-fold"}, members); err != nil {
		t.Fatal(err)
	}
	return members
}

// legacyOverviewLists is a verbatim copy of the pre-bounded algorithm
// (Edges(5000), ListByKind windows of 1000/1000/300, full-graph hot set). On a
// graph below those limits it is the reference the bounded overview must match.
func legacyOverviewLists(t *testing.T, ts *db.ExplorationStore) map[string]any {
	t.Helper()
	out := map[string]any{}
	edges, _ := ts.Edges(5000)
	parentsOf := map[int64][]int64{}
	yieldsOf := map[int64][]int64{}
	factFrom := map[int64]int64{}
	for _, e := range edges {
		switch e.Rel {
		case db.RelDerivedFrom, db.RelSpawns:
			parentsOf[e.To] = append(parentsOf[e.To], e.From)
		case db.RelYields:
			yieldsOf[e.From] = append(yieldsOf[e.From], e.To)
			factFrom[e.To] = e.From
		}
	}
	covered, _ := ts.CoveredMembers()
	var hotAtRender map[int64]bool
	if cg, err := loadColdGraph(ts); err == nil {
		hotAtRender = cg.hotSet()
	}
	hidden := func(id int64) bool { _, c := covered[id]; return c && !hotAtRender[id] }
	fr, _ := ts.Frontier(30)
	out["open_intents"] = compactIntents(fr, parentsOf, yieldsOf)
	all, _ := ts.ListByKind(db.KindIntent, 300)
	var running, recentDone []*db.Node
	for _, n := range all {
		switch n.State {
		case "running":
			running = append(running, n)
		case "done", "blocked", "exhausted":
			if hidden(n.ID) {
				continue
			}
			recentDone = append(recentDone, n)
		}
	}
	out["running_intents"] = compactIntents(running, parentsOf, yieldsOf)
	paused, _, _ := ts.NodesPage(db.NodeFilter{Kinds: []string{db.KindIntent}, States: []string{"paused"}}, 1, 100)
	out["paused_intents"] = compactIntents(paused, parentsOf, yieldsOf)
	vulnNodes, _ := ts.ListByKind(db.KindFinding, 1000)
	factNodes, _ := ts.ListByKind(db.KindFact, 1000)
	out["findings_total"] = countActionableFindings(vulnNodes)
	out["facts"] = len(factNodes)
	if stale := detectStagnation(recentDone, vulnNodes); len(stale) > 0 {
		out["stagnation_warning"] = map[string]any{"directions": stale}
	}
	findingList := make([]map[string]any, 0, 10)
	for _, n := range vulnNodes {
		if len(findingList) >= 10 {
			break
		}
		var fp map[string]any
		_ = json.Unmarshal(n.Payload, &fp)
		m := map[string]any{"id": n.ID, "summary": fp["summary"]}
		if st, ok := fp["status"].(string); ok && strings.TrimSpace(st) != "" {
			m["status"] = st
		}
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from
		}
		findingList = append(findingList, m)
	}
	out["finding_list"] = findingList
	recentFacts := make([]map[string]any, 0, 20)
	for _, n := range factNodes {
		if len(recentFacts) >= 20 {
			break
		}
		if _, isHyp := isHypothesisNode(n); isHyp {
			continue
		}
		if _, isCap := isCapabilityNode(n); isCap {
			continue
		}
		if hidden(n.ID) {
			continue
		}
		m := compactFact(n)
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from
		}
		var fp map[string]any
		if json.Unmarshal(n.Payload, &fp) == nil {
			if c, ok := fp["confidence"].(string); ok && c != "" {
				m["confidence"] = c
			}
		}
		recentFacts = append(recentFacts, m)
	}
	out["recent_facts"] = recentFacts
	if len(recentDone) > 12 {
		recentDone = recentDone[:12]
	}
	out["recent_done_intents"] = compactIntents(recentDone, parentsOf, yieldsOf)
	return out
}

// fullOverviewReference computes the same lists from the whole graph loaded in
// memory (every node, every edge, no window), with the bounded overview's
// intended semantics: running = every running intent, recent_done and
// stagnation over the newest 300 finished intents.
func fullOverviewReference(t *testing.T, ts *db.ExplorationStore) map[string]any {
	t.Helper()
	nodes, err := ts.Nodes(1 << 30)
	if err != nil {
		t.Fatal(err)
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID > nodes[j].ID }) // newest first
	edges, err := ts.AllEdges()
	if err != nil {
		t.Fatal(err)
	}
	sort.Slice(edges, func(i, j int) bool {
		a, b := edges[i], edges[j]
		if a.From != b.From {
			return a.From < b.From
		}
		if a.Rel != b.Rel {
			return a.Rel < b.Rel
		}
		return a.To < b.To
	})
	parentsOf := map[int64][]int64{}
	yieldsOf := map[int64][]int64{}
	factFrom := map[int64]int64{}
	for _, e := range edges {
		switch e.Rel {
		case db.RelDerivedFrom, db.RelSpawns:
			parentsOf[e.To] = append(parentsOf[e.To], e.From)
		case db.RelYields:
			yieldsOf[e.From] = append(yieldsOf[e.From], e.To)
			factFrom[e.To] = e.From
		}
	}
	covered, _ := ts.CoveredMembers()
	cg, err := loadColdGraph(ts)
	if err != nil {
		t.Fatal(err)
	}
	hot := cg.hotSet()
	hidden := func(id int64) bool { _, c := covered[id]; return c && !hot[id] }

	var open, running, paused, finished, findings, facts []*db.Node
	for _, n := range nodes {
		switch n.Kind {
		case db.KindIntent:
			switch n.State {
			case "open":
				open = append(open, n)
			case "running":
				running = append(running, n)
			case "paused":
				paused = append(paused, n)
			case "done", "blocked", "exhausted":
				finished = append(finished, n)
			}
		case db.KindFinding:
			findings = append(findings, n)
		case db.KindFact:
			facts = append(facts, n)
		}
	}
	sort.SliceStable(open, func(i, j int) bool {
		if open[i].Priority != open[j].Priority {
			return open[i].Priority > open[j].Priority
		}
		return open[i].ID < open[j].ID
	})
	if len(open) > 30 {
		open = open[:30]
	}
	if len(paused) > 100 {
		paused = paused[:100]
	}
	if len(finished) > overviewFinishedIntentsWindow {
		finished = finished[:overviewFinishedIntentsWindow]
	}
	var recentDone []*db.Node
	for _, n := range finished {
		if !hidden(n.ID) {
			recentDone = append(recentDone, n)
		}
	}
	out := map[string]any{}
	out["open_intents"] = compactIntents(open, parentsOf, yieldsOf)
	out["running_intents"] = compactIntents(running, parentsOf, yieldsOf)
	out["paused_intents"] = compactIntents(paused, parentsOf, yieldsOf)
	out["findings_total"] = countActionableFindings(findings)
	out["facts"] = len(facts)
	if stale := detectStagnation(recentDone, findings); len(stale) > 0 {
		out["stagnation_warning"] = map[string]any{"directions": stale}
	}
	findingList := make([]map[string]any, 0, 10)
	for _, n := range findings {
		if len(findingList) >= 10 {
			break
		}
		var fp map[string]any
		_ = json.Unmarshal(n.Payload, &fp)
		m := map[string]any{"id": n.ID, "summary": fp["summary"]}
		if st, ok := fp["status"].(string); ok && strings.TrimSpace(st) != "" {
			m["status"] = st
		}
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from
		}
		findingList = append(findingList, m)
	}
	out["finding_list"] = findingList
	recentFacts := make([]map[string]any, 0, 20)
	for _, n := range facts {
		if len(recentFacts) >= 20 {
			break
		}
		if _, isHyp := isHypothesisNode(n); isHyp {
			continue
		}
		if _, isCap := isCapabilityNode(n); isCap {
			continue
		}
		if hidden(n.ID) {
			continue
		}
		m := compactFact(n)
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from
		}
		var fp map[string]any
		if json.Unmarshal(n.Payload, &fp) == nil {
			if c, ok := fp["confidence"].(string); ok && c != "" {
				m["confidence"] = c
			}
		}
		recentFacts = append(recentFacts, m)
	}
	out["recent_facts"] = recentFacts
	if len(recentDone) > 12 {
		recentDone = recentDone[:12]
	}
	out["recent_done_intents"] = compactIntents(recentDone, parentsOf, yieldsOf)
	return out
}

func compareOverviewLists(t *testing.T, got, want map[string]any) {
	t.Helper()
	for _, k := range overviewListKeys {
		g, w := got[k], want[k]
		if k == "stagnation_warning" && g != nil {
			g = map[string]any{"directions": g.(map[string]any)["directions"]}
		}
		if gs, ws := overviewJSON(t, g), overviewJSON(t, w); gs != ws {
			t.Errorf("%s differs:\n got=%s\nwant=%s", k, gs, ws)
		}
	}
}

// addTrickyFindings adds findings whose triage status exercises the Go
// normalization (case, unicode spaces, non-string values) the SQL count copies.
func addTrickyFindings(t *testing.T, ts *db.ExplorationStore) {
	t.Helper()
	for _, st := range []any{" False_Positive ", "\tIGNORED\n", " duplicate", "risk_accepted", 5, nil, true, "falsepositive", "", "\u0085ignored\u0085"} {
		p := map[string]any{"summary": "tricky status"}
		if st != nil {
			p["status"] = st
		}
		addGuardNode(t, ts, db.KindFinding, p, "confirmed")
	}
	// A finding whose payload has no status key at all.
	addGuardNode(t, ts, db.KindFinding, map[string]any{"summary": "no status"}, "confirmed")
}

// addStagnatingIntents adds three settled intents with the same direction and
// no finding after them, so stagnation_warning is exercised.
func addStagnatingIntents(t *testing.T, ts *db.ExplorationStore) {
	t.Helper()
	for i := 0; i < 3; i++ {
		addGuardNode(t, ts, db.KindIntent, map[string]any{"summary": "brute force the admin login 3 times"}, "done")
	}
}

// On a graph below every legacy limit, the bounded overview returns exactly
// what the previous algorithm returned.
func TestGraphOverviewBoundedMatchesLegacyOnSmallGraph(t *testing.T) {
	g := seedOverviewScaleGraph(t, 60, 3, 2)
	addTrickyFindings(t, g.store)
	folded := foldNewestColdFacts(t, g.store, 4, 2)
	addStagnatingIntents(t, g.store)
	edges, _ := g.store.AllEdges()
	facts, _ := g.store.CountByKind(db.KindFact)
	intents, _ := g.store.CountByKind(db.KindIntent)
	if len(edges) >= 5000 || facts >= 1000 || intents >= 300 {
		t.Fatalf("graph exceeds the legacy windows: edges=%d facts=%d intents=%d", len(edges), facts, intents)
	}
	got := NewToolSet(g.store, "planner").graphOverviewDataFor(context.Background(), true)
	if got["stagnation_warning"] == nil {
		t.Fatal("stagnation_warning not exercised")
	}
	compareOverviewLists(t, got, legacyOverviewLists(t, g.store))
	// The fold must actually hide something from recent_facts.
	shown := map[int64]bool{}
	for _, m := range got["recent_facts"].([]map[string]any) {
		shown[m["id"].(int64)] = true
	}
	for _, id := range folded {
		if shown[id] {
			t.Fatalf("folded cold member %d still listed in recent_facts", id)
		}
	}
}

// On a graph past every legacy limit (>5000 edges, >1000 facts, >300 intents)
// the bounded overview is exact: complete lineage of every displayed item, true
// totals, and the same windows as a full in-memory computation.
func TestGraphOverviewBoundedExactOnLargeGraph(t *testing.T) {
	if testing.Short() {
		t.Skip("large graph")
	}
	g := seedOverviewScaleGraph(t, 1500, 4, 40)
	addTrickyFindings(t, g.store)
	foldNewestColdFacts(t, g.store, 6, 3)
	addStagnatingIntents(t, g.store)
	edges, _ := g.store.AllEdges()
	facts, _ := g.store.CountByKind(db.KindFact)
	if len(edges) <= 5000 || facts <= 1000 || g.intents <= 300 {
		t.Fatalf("graph too small to exercise the old limits: edges=%d facts=%d intents=%d", len(edges), facts, g.intents)
	}
	got := NewToolSet(g.store, "planner").graphOverviewDataFor(context.Background(), true)
	want := fullOverviewReference(t, g.store)
	compareOverviewLists(t, got, want)
	if got["facts"] != facts {
		t.Fatalf("facts=%v, want true total %d", got["facts"], facts)
	}
	// The old window capped facts at 1000; make sure the reference is not capped too.
	if facts <= 1000 || want["facts"] != facts {
		t.Fatalf("reference facts=%v total=%d", want["facts"], facts)
	}
}

// The SQL findings_total count reads the triage status exactly like the Go
// helper findingTriageBlocksGoal(findingPayloadStatus(n)).
func TestCountActionableFindingsMatchesGo(t *testing.T) {
	s := guardTaskStore(t)
	addTrickyFindings(t, s)
	for _, st := range []string{"false_positive", "Duplicate", "ignored ", "confirmed", "fixed"} {
		addGuardNode(t, s, db.KindFinding, map[string]any{"summary": "x", "status": st}, "confirmed")
	}
	nodes, err := s.ListByKind(db.KindFinding, 1000)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.CountActionableFindings()
	if err != nil {
		t.Fatal(err)
	}
	if want := countActionableFindings(nodes); got != want {
		t.Fatalf("CountActionableFindings=%d, Go count=%d", got, want)
	}
}
