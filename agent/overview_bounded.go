package agent

import (
	"context"
	"log/slog"
	"sort"
	"time"

	"github.com/Autumn-27/artex/db"
)

// graph_overview runs every planner round and at every worker intent start, so
// its cost must not grow with the exploration graph. The helpers below load
// only what the overview displays: the windows themselves, the edges touching a
// displayed node, and payload-free node states for the hot set.

const (
	// overviewRunningIntentsCap bounds running_intents. Running intents are
	// limited by the worker pool, so the cap only guards a corrupted state.
	overviewRunningIntentsCap = 200
	// overviewFinishedIntentsWindow is the newest finished (done/blocked/
	// exhausted) intents read for recent_done_intents and stagnation detection.
	overviewFinishedIntentsWindow = 300
	// recentFactsPage is the page size used to find the newest visible facts.
	recentFactsPage = 50
	// recentFactsMaxScan stops the recent_facts scan after this many rows when
	// nearly every recent fact is a hypothesis/capability ledger row, so the
	// worst case stays bounded. Folded members are excluded in SQL and do not
	// count towards it.
	recentFactsMaxScan = 2000
	// ledgerOverviewFacts is the newest-facts window the capability,
	// gate-constant and hypothesis ledger views read (one shared read).
	ledgerOverviewFacts = 500
)

// overviewHotCovered returns the render-time hot set (coldGraph.hotSet over
// node states and edges, no payload) when some member is covered by an active
// digest, and an empty set otherwise: only covered members consult it, so a
// graph without digests skips the whole-graph read.
//
// A recursive-CTE version of the walk (ancestors of live intents + their
// direct children, restricted to the covered ids) was measured against this on
// the 21k-node benchmark graph: ~30-36 ms either way, because the hot set spans
// most of the graph, so the Go walk is kept.
func overviewHotCovered(ts *db.ExplorationStore, covered map[int64]int64) (map[int64]bool, error) {
	if len(covered) == 0 {
		return map[int64]bool{}, nil
	}
	cg, err := loadColdGraph(ts)
	if err != nil {
		return map[int64]bool{}, err
	}
	return cg.hotSet(), nil
}

// overviewLineage reads the edges touching the given (displayed) nodes and
// returns the lineage maps the overview renders: parentsOf (derived_from /
// spawns upstream of an intent), yieldsOf (facts/findings an intent produced)
// and factFrom (fact/finding → producing intent). Every entry keyed by one of
// ids is complete, because every edge with that id at either end is read.
// Edges are sorted by (from, rel, to) so list order is deterministic.
func overviewLineage(ts *db.ExplorationStore, ids []int64) (parentsOf, yieldsOf map[int64][]int64, factFrom map[int64]int64, err error) {
	parentsOf = map[int64][]int64{}
	yieldsOf = map[int64][]int64{}
	factFrom = map[int64]int64{}
	if len(ids) == 0 {
		return
	}
	seen := make(map[int64]bool, len(ids))
	uniq := make([]int64, 0, len(ids))
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			uniq = append(uniq, id)
		}
	}
	edges, err := ts.EdgesTouching(uniq)
	if err != nil {
		return parentsOf, yieldsOf, factFrom, err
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
	for _, e := range edges {
		switch e.Rel {
		case db.RelDerivedFrom, db.RelSpawns: // upstream: derived_from (fact/finding/intent→intent) or spawns (origin fact→goal, legacy begin→intent)
			parentsOf[e.To] = append(parentsOf[e.To], e.From)
		case db.RelYields: // intent --yields--> fact/finding
			yieldsOf[e.From] = append(yieldsOf[e.From], e.To)
			factFrom[e.To] = e.From
		}
	}
	return
}

// recentVisibleFacts returns the newest `limit` facts the overview shows in
// recent_facts: not a hypothesis or capability ledger row, and not hidden
// (covered by an active digest while still cold). Hidden members are excluded
// in SQL; ledger rows are filtered here with isHypothesisNode/isCapabilityNode
// so the classification stays the one the ledger tools use.
func recentVisibleFacts(ts *db.ExplorationStore, covered map[int64]int64, hot map[int64]bool, limit int) ([]*db.Node, error) {
	out := make([]*db.Node, 0, limit)
	var exclude []int64
	for id := range covered {
		if !hot[id] {
			exclude = append(exclude, id)
		}
	}
	cursor, scanned := int64(0), 0
	for len(out) < limit && scanned < recentFactsMaxScan {
		page, more, err := ts.ListByKindPageExcluding(db.KindFact, cursor, recentFactsPage, exclude)
		if err != nil {
			return out, err
		}
		if len(page) == 0 {
			break
		}
		scanned += len(page)
		for _, n := range page {
			if _, isHyp := isHypothesisNode(n); isHyp {
				continue
			}
			if _, isCap := isCapabilityNode(n); isCap {
				continue
			}
			out = append(out, n)
			if len(out) >= limit {
				break
			}
		}
		if !more {
			break
		}
		cursor = page[len(page)-1].ID
	}
	return out, nil
}

// overviewTimer records how long each graph_overview section takes and logs
// it at debug level when the overview returns. It costs nothing when debug
// logging is off.
type overviewTimer struct {
	ctx   context.Context
	on    bool
	start time.Time
	last  time.Time
	attrs []any
}

func newOverviewTimer(ctx context.Context) *overviewTimer {
	if ctx == nil {
		ctx = context.Background()
	}
	t := &overviewTimer{ctx: ctx, on: slog.Default().Enabled(ctx, slog.LevelDebug)}
	if t.on {
		t.start = time.Now()
		t.last = t.start
	}
	return t
}

func (t *overviewTimer) mark(section string) {
	if !t.on {
		return
	}
	now := time.Now()
	t.attrs = append(t.attrs, section, now.Sub(t.last))
	t.last = now
}

// attr adds one key/value to the timing log line.
func (t *overviewTimer) attr(key string, value any) {
	if !t.on {
		return
	}
	t.attrs = append(t.attrs, key, value)
}

func (t *overviewTimer) done(ts *db.ExplorationStore, planning bool) {
	if !t.on {
		return
	}
	var exp int64
	if ts != nil {
		exp = ts.ID()
	}
	attrs := append([]any{"exp", exp, "planning", planning, "total", time.Since(t.start)}, t.attrs...)
	slog.DebugContext(t.ctx, "[overview] timing", attrs...)
}
