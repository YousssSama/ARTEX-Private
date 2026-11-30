package agent

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// uncachedOverview computes the overview with the cache disabled.
func uncachedOverview(t *testing.T, tsx *ToolSet, planning bool) map[string]any {
	t.Helper()
	t.Setenv(OverviewCacheEnv, "off")
	defer t.Setenv(OverviewCacheEnv, "on")
	return tsx.graphOverviewDataFor(context.Background(), planning)
}

// A cached overview (miss then hit) is identical to the uncached one on a
// graph with digests, folded members, ledgers and stagnation.
func TestGraphOverviewCacheMatchesUncached(t *testing.T) {
	t.Setenv(OverviewCacheEnv, "on")
	g := seedOverviewScaleGraph(t, 200, 3, 4)
	addTrickyFindings(t, g.store)
	foldNewestColdFacts(t, g.store, 4, 2)
	addStagnatingIntents(t, g.store)
	tsx := NewToolSet(g.store, "planner")
	for _, planning := range []bool{true, false} {
		want := overviewJSON(t, uncachedOverview(t, tsx, planning))
		before := graphOverviewCache.computes.Load()
		miss := overviewJSON(t, tsx.graphOverviewDataFor(context.Background(), planning))
		hit := overviewJSON(t, tsx.graphOverviewDataFor(context.Background(), planning))
		if n := graphOverviewCache.computes.Load() - before; n != 1 {
			t.Fatalf("planning=%v: %d computations for two calls on an unchanged graph, want 1", planning, n)
		}
		if miss != want || hit != want {
			t.Fatalf("planning=%v: cached overview differs from the uncached one\nmiss=%s\nhit=%s\nwant=%s", planning, miss, hit, want)
		}
	}
}

// Every kind of graph write moves the version and the next overview reflects
// it; planning and worker overviews are cached apart; a caller mutating its
// overview cannot corrupt the cache; the env switch bypasses the cache.
func TestGraphOverviewCacheInvalidation(t *testing.T) {
	t.Setenv(OverviewCacheEnv, "on")
	s := guardTaskStore(t)
	ctx := context.Background()
	tsx := NewToolSet(s, "planner")
	intent := addGuardNode(t, s, db.KindIntent, map[string]any{"summary": "probe the api"}, "open")
	fact := addGuardNode(t, s, db.KindFact, map[string]any{"summary": "api answers 200"}, "confirmed")

	computes := func() int64 { return graphOverviewCache.computes.Load() }
	check := func(name string, write func(), changed func(map[string]any) bool) {
		t.Helper()
		before := tsx.graphOverviewDataFor(ctx, true)
		_ = tsx.graphOverviewDataFor(ctx, true)
		c0 := computes()
		v0, _ := s.GraphVersion(ctx)
		write()
		v1, _ := s.GraphVersion(ctx)
		if v1 == v0 {
			t.Fatalf("%s: graph version did not move", name)
		}
		after := tsx.graphOverviewDataFor(ctx, true)
		if computes() != c0+1 {
			t.Fatalf("%s: overview not recomputed after a graph write", name)
		}
		if changed != nil && !changed(after) {
			t.Fatalf("%s: overview did not reflect the write\nbefore=%s\nafter=%s", name, overviewJSON(t, before), overviewJSON(t, after))
		}
		if got, want := overviewJSON(t, after), overviewJSON(t, uncachedOverview(t, tsx, true)); got != want {
			t.Fatalf("%s: cached overview differs from the uncached one\ngot=%s\nwant=%s", name, got, want)
		}
	}
	recentHas := func(id int64) func(map[string]any) bool {
		return func(m map[string]any) bool {
			for _, f := range m["recent_facts"].([]map[string]any) {
				if f["id"] == id {
					return true
				}
			}
			return false
		}
	}
	var fact2 int64
	factsBefore := tsx.graphOverviewDataFor(ctx, true)["facts"].(int)
	check("add fact", func() {
		fact2 = addGuardNode(t, s, db.KindFact, map[string]any{"summary": "admin answers 403"}, "confirmed")
	}, func(m map[string]any) bool { return m["facts"] == factsBefore+1 && recentHas(fact2)(m) })
	check("add edge", func() {
		if err := s.Link(intent, db.RelYields, fact); err != nil {
			t.Fatal(err)
		}
	}, func(m map[string]any) bool {
		oi := m["open_intents"].([]map[string]any)
		return len(oi) == 1 && reflect.DeepEqual(oi[0]["yields"], []int64{fact})
	})
	check("state change", func() {
		if err := s.SetIntentState(intent, "done"); err != nil {
			t.Fatal(err)
		}
	}, func(m map[string]any) bool {
		return len(m["open_intents"].([]map[string]any)) == 0 && len(m["recent_done_intents"].([]map[string]any)) == 1
	})
	var assetID int64
	if err := s.Database().QueryRow(`INSERT INTO assets(type,domain,root_domain,last_seen) VALUES ('subdomain','cache.example.test','example.test',now()) RETURNING id`).Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.Database().Exec(`DELETE FROM assets WHERE id=$1`, assetID) })
	check("anchor", func() {
		if _, err := s.Database().Exec(`INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1,$2)`, fact, assetID); err != nil {
			t.Fatal(err)
		}
	}, nil)

	// planning and worker overviews are separate entries.
	p := tsx.graphOverviewDataFor(ctx, true)
	w := tsx.graphOverviewDataFor(ctx, false)
	if p["goals_total"] == nil || p["planning_continuations"] == nil {
		t.Fatalf("planning overview lacks the planning sections: %s", overviewJSON(t, p))
	}
	if w["goals_total"] != nil || w["planning_continuations"] != nil {
		t.Fatalf("worker overview carries planning sections: %s", overviewJSON(t, w))
	}

	// A caller mutating its overview (the worker renderer deletes keys and
	// truncates digest bodies in place) does not reach the cache.
	want := overviewJSON(t, tsx.graphOverviewDataFor(ctx, false))
	m := tsx.graphOverviewDataFor(ctx, false)
	_ = renderWorkerGraphOverview(m, newDataEnvelope())
	for k, v := range m {
		if list, ok := v.([]map[string]any); ok {
			for _, e := range list {
				e["id"] = int64(-1)
			}
		}
		delete(m, k)
	}
	if got := overviewJSON(t, tsx.graphOverviewDataFor(ctx, false)); got != want {
		t.Fatalf("caller mutation leaked into the cache\ngot=%s\nwant=%s", got, want)
	}

	// Disabled by env: every call computes, nothing is stored.
	t.Setenv(OverviewCacheEnv, "0")
	c0, n0 := computes(), graphOverviewCache.len()
	_ = tsx.graphOverviewDataFor(ctx, true)
	_ = tsx.graphOverviewDataFor(ctx, true)
	if computes() != c0 || graphOverviewCache.len() != n0 {
		t.Fatal("ARTEX_OVERVIEW_CACHE=0 still went through the cache")
	}
}

// Two explorations never share an entry, even at the same graph version.
func TestGraphOverviewCacheNoCrossExplorationLeak(t *testing.T) {
	t.Setenv(OverviewCacheEnv, "on")
	a, b := guardTaskStore(t), guardTaskStore(t)
	addGuardNode(t, a, db.KindFact, map[string]any{"summary": "only in task A"}, "confirmed")
	addGuardNode(t, b, db.KindFact, map[string]any{"summary": "only in task B"}, "confirmed")
	va, _ := a.GraphVersion(context.Background())
	vb, _ := b.GraphVersion(context.Background())
	if va != vb {
		t.Fatalf("setup: versions %d/%d should match to exercise the key", va, vb)
	}
	ta, tb := NewToolSet(a, "planner"), NewToolSet(b, "planner")
	for i := 0; i < 2; i++ {
		ja := overviewJSON(t, ta.graphOverviewDataFor(context.Background(), true))
		jb := overviewJSON(t, tb.graphOverviewDataFor(context.Background(), true))
		if !strings.Contains(ja, "only in task A") || strings.Contains(ja, "only in task B") {
			t.Fatalf("task A overview: %s", ja)
		}
		if !strings.Contains(jb, "only in task B") || strings.Contains(jb, "only in task A") {
			t.Fatalf("task B overview: %s", jb)
		}
	}
}

// Concurrent overviews (planner + workers) while workers write facts: no race
// (run with -race), every overview is well formed, and after the writes stop
// the cached overview matches the uncached one.
func TestGraphOverviewCacheConcurrent(t *testing.T) {
	t.Setenv(OverviewCacheEnv, "on")
	g := seedOverviewScaleGraph(t, 80, 3, 2)
	ctx := context.Background()
	var wg sync.WaitGroup
	errs := make(chan string, 64)
	for w := 0; w < 2; w++ {
		wg.Go(func() {
			for i := 0; i < 10; i++ {
				if _, err := g.store.AddNode(db.KindFact, map[string]any{"summary": fmt.Sprintf("concurrent fact %d.%d", w, i)}, 0, "confirmed", "worker-1", nil); err != nil {
					errs <- err.Error()
				}
			}
		})
	}
	for r := 0; r < 8; r++ {
		wg.Go(func() {
			tsx := NewToolSet(g.store, "worker-1")
			for i := 0; i < 10; i++ {
				m := tsx.graphOverviewDataFor(ctx, r%2 == 0)
				if _, ok := m["recent_facts"].([]map[string]any); !ok {
					errs <- "overview without recent_facts"
				}
				_ = renderWorkerGraphOverview(m, newDataEnvelope())
			}
		})
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
	tsx := NewToolSet(g.store, "planner")
	got := overviewJSON(t, tsx.graphOverviewDataFor(ctx, true))
	if want := overviewJSON(t, uncachedOverview(t, tsx, true)); got != want {
		t.Fatalf("cached overview after concurrent writes differs from uncached\ngot=%s\nwant=%s", got, want)
	}
}

// N workers starting together on an unchanged graph compute the overview once.
func TestGraphOverviewCacheSingleFlightPG(t *testing.T) {
	t.Setenv(OverviewCacheEnv, "on")
	g := seedOverviewScaleGraph(t, 300, 3, 4)
	// Move the version so no earlier entry can answer.
	addGuardNode(t, g.store, db.KindHint, map[string]any{"text": "fresh"}, "active")
	before := graphOverviewCache.computes.Load()
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 12 {
		wg.Go(func() {
			<-start
			_ = NewToolSet(g.store, "worker-1").graphOverviewDataFor(context.Background(), false)
		})
	}
	close(start)
	wg.Wait()
	if n := graphOverviewCache.computes.Load() - before; n != 1 {
		t.Fatalf("%d computations for 12 concurrent workers on one graph version, want 1", n)
	}
}
