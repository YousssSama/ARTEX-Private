package agent

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// seedSurfaceScale attaches a large scope to the synthetic overview graph:
// `assets` in-scope assets on one fresh root domain (one subdomain per five
// assets, four endpoints per subdomain) plus as many out-of-scope assets on
// another root (shared-store noise), a root_domain scope row, and one anchor
// per intent/fact/finding of the graph onto an in-scope asset spread over the
// first 30% of them. Returns the scope root.
func seedSurfaceScale(tb testing.TB, g *overviewScaleGraph, assets int) string {
	tb.Helper()
	d := g.db
	stamp := time.Now().UnixNano()
	root := fmt.Sprintf("scale%d.example", stamp)
	noise := fmt.Sprintf("noise%d.example", stamp)
	tb.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE root_domain IN ($1,$2)`, root, noise)
	})
	subs := max(assets/5, 1)
	for _, r := range []string{root, noise} {
		if _, err := d.Exec(`INSERT INTO assets(type, domain, root_domain)
SELECT 'subdomain', 's'||g||'.'||$1::text, $1::text FROM generate_series(1,$2::int) g`, r, subs); err != nil {
			tb.Fatal(err)
		}
		if _, err := d.Exec(`INSERT INTO assets(type, domain, root_domain, url, method)
SELECT 'endpoint', 's'||(g % $2::int + 1)||'.'||$1::text, $1::text, 'https://s'||(g % $2::int + 1)||'.'||$1::text||'/p'||g, 'GET'
FROM generate_series(1,$3::int) g`, r, subs, assets-subs); err != nil {
			tb.Fatal(err)
		}
	}
	if _, err := d.Assets().AddAgentScope(g.task.ID, "root_domain", root, "scale", "manual"); err != nil {
		tb.Fatal(err)
	}
	spread := max(assets*3/10, 1)
	if _, err := d.Exec(`WITH n AS (
  SELECT id, row_number() OVER (ORDER BY id) AS rn FROM exploration_nodes
  WHERE exploration_id=$1 AND kind IN ('intent','fact','finding')
), a AS (
  SELECT id, row_number() OVER (ORDER BY id) AS rn FROM assets WHERE root_domain=$2
)
INSERT INTO exploration_anchors(node_id, asset_id)
SELECT n.id, a.id FROM n JOIN a ON a.rn = (n.rn * 7919) % $3 + 1
ON CONFLICT DO NOTHING`, g.task.ExplorationID, root, spread); err != nil {
		tb.Fatal(err)
	}
	if _, err := d.Exec(`ANALYZE assets; ANALYZE exploration_anchors; ANALYZE exploration_nodes; ANALYZE exploration_edges; ANALYZE task_scope`); err != nil {
		tb.Logf("analyze: %v", err)
	}
	return root
}

func surfaceBenchAssets() int {
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("ARTEX_SURFACE_BENCH_ASSETS"))); err == nil && v > 0 {
		return v
	}
	if testing.Short() {
		return 5000
	}
	return 50000
}

// TestSurfaceSummaryScale times the surfaces query at scale (50k in-scope
// assets, as many out of scope, ~21k nodes all anchored). Opt-in
// (ARTEX_SURFACE_PERF=1), since seeding takes a few seconds; EXPLAIN
// (ANALYZE, BUFFERS) is logged with -v.
//
//	ARTEX_SURFACE_PERF=1 ARTEX_PG_DSN=... go test ./agent -run SurfaceSummaryScale -v
func TestSurfaceSummaryScale(t *testing.T) {
	if os.Getenv("ARTEX_SURFACE_PERF") != "1" {
		t.Skip("set ARTEX_SURFACE_PERF=1 to run the surfaces scale measurement")
	}
	g := seedOverviewScaleGraph(t, overviewBenchIntents(), 4, 40)
	n := surfaceBenchAssets()
	seedSurfaceScale(t, g, n)
	as := g.db.Assets()
	sum, err := as.TaskSurfaceSummaryWithSources(g.task.ID, surfaceWindow)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("seeded nodes=%d edges=%d assets=%d(+%d noise) -> surfaces total=%d touched=%d tested=%d never=%d findings=%d dead=%d",
		g.nodes, g.edges, n, n, sum.Total, sum.Touched, sum.Tested, sum.NeverTouched, sum.WithFindings, sum.WithDeadEnds)
	ds := make([]time.Duration, 9)
	for i := range ds {
		start := time.Now()
		if _, err := as.TaskSurfaceSummaryWithSources(g.task.ID, surfaceWindow); err != nil {
			t.Fatal(err)
		}
		ds[i] = time.Since(start)
	}
	sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
	t.Logf("TaskSurfaceSummaryWithSources: min=%v median=%v max=%v", ds[0], ds[len(ds)/2], ds[len(ds)-1])
	if testing.Verbose() {
		tx, err := g.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if _, err := tx.Exec(`SET LOCAL jit = off`); err != nil {
			t.Fatal(err)
		}
		rows, err := tx.Query(`EXPLAIN (ANALYZE, BUFFERS) `+db.TaskSurfaceSummaryQuery(), g.task.ID, surfaceWindow)
		if err == nil {
			var b strings.Builder
			for rows.Next() {
				var line string
				_ = rows.Scan(&line)
				b.WriteString(line + "\n")
			}
			rows.Close()
			t.Log("\n" + b.String())
		}
	}
	// Whole planner overview with the flag on vs off (cache off: the live cost).
	tsx := NewToolSet(g.store, "planner")
	tsx.SetAssetStore(as, g.db.Companies())
	tsx.SetTaskID(g.task.ID)
	tsx.SetCoverageEnabled(true)
	t.Setenv(OverviewCacheEnv, "off")
	for _, flag := range []string{"0", "1"} {
		t.Setenv(ScalePlannerEnv, flag)
		ctx := context.Background()
		_ = tsx.graphOverviewDataFor(ctx, true)
		start := time.Now()
		for i := 0; i < 5; i++ {
			_ = tsx.graphOverviewDataFor(ctx, true)
		}
		t.Logf("graph_overview planner (cache off) ARTEX_SCALE_PLANNER=%s: %v/op", flag, time.Since(start)/5)
	}
	// The design target is 50ms at 50k assets / ~20k nodes; the measured
	// floor on a dev machine with every node anchored is ~75ms (see
	// docs/ARCHITECTURE.md §4). The test only guards against a regression to
	// the plan shapes measured before the rewrite (JIT, id de-duplication and a
	// wide join back to assets: 0.4-10s).
	if med := ds[len(ds)/2]; n >= 50000 {
		t.Logf("surfaces median %v (target 50ms)", med)
		if med > 150*time.Millisecond {
			t.Errorf("surfaces median %v: regression above 150ms", med)
		}
	}
}

// BenchmarkSurfaceSummaryScale is the go-bench form of the same measurement.
//
//	ARTEX_PG_DSN=... go test ./agent -run '^$' -bench SurfaceSummaryScale -benchtime 20x
func BenchmarkSurfaceSummaryScale(b *testing.B) {
	g := seedOverviewScaleGraph(b, overviewBenchIntents(), 4, 40)
	seedSurfaceScale(b, g, surfaceBenchAssets())
	as := g.db.Assets()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := as.TaskSurfaceSummaryWithSources(g.task.ID, surfaceWindow); err != nil {
			b.Fatal(err)
		}
	}
}
