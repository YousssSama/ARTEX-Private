package agent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// surfaceFixture is a small task on a fresh root domain:
//
//	root            root_domain, never touched
//	s01..s12.root   subdomains, never touched
//	a.root          subdomain + endpoint https://a.root/login: a fact and a
//	                finding anchored on the endpoint, 2 done intents without
//	                yield + 1 blocked (3 dead ends) + 1 open intent
//	b.root          subdomain: a done intent that yielded a fact anchored on it
//	c.root          subdomain: one open intent only (touched, not tested)
type surfaceFixture struct {
	d       *db.DB
	task    *db.Task
	store   *db.ExplorationStore
	root    string
	rootID  int64
	subIDs  []int64 // s01..s12
	aID     int64
	aEPID   int64
	bID     int64
	cID     int64
	surface int
}

func openSurfaceDB(t *testing.T) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func seedSurfaceFixture(t *testing.T) *surfaceFixture {
	t.Helper()
	d := openSurfaceDB(t)
	task, err := d.CreateTaskWithOptions("surface fixture", "find an account takeover", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	f := &surfaceFixture{d: d, task: task, store: d.Exploration(task.ExplorationID)}
	f.root = fmt.Sprintf("sp%d.example", time.Now().UnixNano())
	as := d.Assets()
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE root_domain=$1 OR domain=$1`, f.root)
	})
	if _, err := as.AddAgentScope(task.ID, "root_domain", f.root, "fixture", "manual"); err != nil {
		t.Fatal(err)
	}
	sub := func(name string) int64 {
		id, err := as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: name + "." + f.root, TaskID: task.ID})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	if f.rootID, err = as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: f.root, TaskID: task.ID}); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 12; i++ {
		f.subIDs = append(f.subIDs, sub(fmt.Sprintf("s%02d", i)))
	}
	f.aID, f.bID, f.cID = sub("a"), sub("b"), sub("c")
	if f.aEPID, err = as.UpsertEndpoint(db.UpsertEndpointReq{URL: "https://a." + f.root + "/login", Method: "POST", TaskID: task.ID}); err != nil {
		t.Fatal(err)
	}
	f.surface = 16

	s := f.store
	intent := func(state string, anchors ...int64) int64 {
		id, err := s.AddIntent(map[string]any{"summary": "intent " + state}, 5, anchors, "planner")
		if err != nil {
			t.Fatal(err)
		}
		if state != "open" {
			if err := s.SetIntentState(id, state); err != nil {
				t.Fatal(err)
			}
		}
		return id
	}
	node := func(kind, state string, anchors ...int64) int64 {
		id, err := s.AddNode(kind, map[string]any{"summary": kind + " node"}, 1, state, "worker", anchors)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	// a: 3 dead ends, 1 open, one fact + one finding on the endpoint.
	intent("done", f.aEPID)
	intent("done", f.aID)
	intent("blocked", f.aEPID)
	intent("open", f.aID)
	aYield := intent("done", f.aID) // yields the finding: not a dead end
	fa := node(db.KindFact, "confirmed", f.aEPID)
	fi := node(db.KindFinding, "confirmed", f.aEPID)
	if err := s.Link(aYield, db.RelYields, fi); err != nil {
		t.Fatal(err)
	}
	_ = fa
	// b: done intent that yielded a fact anchored on b.
	bi := intent("done", f.bID)
	fb := node(db.KindFact, "confirmed", f.bID)
	if err := s.Link(bi, db.RelYields, fb); err != nil {
		t.Fatal(err)
	}
	// c: one open intent.
	intent("open", f.cID)
	// A deleted intent on s01 must not count it as touched.
	intent("deleted", f.subIDs[0])
	return f
}

// TestOverviewFlagOffKeysGolden pins the planner overview's key set on a fixed
// graph with ARTEX_SCALE_PLANNER off to the pre-change set, and checks that an
// unset flag and an explicit "0" give the same overview and rendering.
func TestOverviewFlagOffKeysGolden(t *testing.T) {
	f := seedSurfaceFixture(t)
	tsx := NewToolSet(f.store, "planner")
	tsx.SetAssetStore(f.d.Assets(), f.d.Companies())
	tsx.SetTaskID(f.task.ID)
	tsx.SetCoverageEnabled(true)
	t.Setenv(OverviewCacheEnv, "off")

	t.Setenv(ScalePlannerEnv, "")
	unset := tsx.graphOverviewDataFor(context.Background(), true)
	t.Setenv(ScalePlannerEnv, "0")
	zero := tsx.graphOverviewDataFor(context.Background(), true)

	keys := make([]string, 0, len(unset))
	for k := range unset {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	got := strings.Join(keys, "\n") + "\n"
	path := filepath.Join("testdata", "overview_keys_flag_off.golden")
	if os.Getenv("ARTEX_UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Fatalf("overview keys changed with the flag off:\n%s\nwant:\n%s", got, want)
	}
	env := dataEnvelope{nonce: "fixed"}
	if a, b := renderGraphOverview(unset, env), renderGraphOverview(zero, env); a != b {
		t.Fatalf("flag unset vs 0 render differently:\n%s\n---\n%s", a, b)
	}
}

// TestSurfaceSummaryFixture checks the surfaces section on the fixture:
// counters, both windows (content and order), determinism, and the data
// envelope around the host labels.
func TestSurfaceSummaryFixture(t *testing.T) {
	f := seedSurfaceFixture(t)
	sum, err := f.d.Assets().TaskSurfaceSummaryWithSources(f.task.ID, 15)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Total != f.surface || sum.Touched != 3 || sum.Tested != 2 || sum.NeverTouched != 13 || sum.WithFindings != 1 || sum.WithDeadEnds != 1 {
		t.Fatalf("counters: %+v", sum)
	}
	// never touched: the root domain first (type rank), then s01..s12 by id.
	wantUntouched := append([]int64{f.rootID}, f.subIDs...)
	if len(sum.Untouched) != len(wantUntouched) {
		t.Fatalf("untouched window: %+v", sum.Untouched)
	}
	for i, s := range sum.Untouched {
		if s.AssetID != wantUntouched[i] {
			t.Fatalf("untouched[%d] = %d (%s), want %d", i, s.AssetID, s.Host, wantUntouched[i])
		}
	}
	if sum.Untouched[0].Host != f.root || sum.Untouched[0].Type != "root_domain" || sum.Untouched[1].Host != "s01."+f.root {
		t.Fatalf("untouched labels: %+v", sum.Untouched[:2])
	}
	if len(sum.DeadEndTop) != 1 {
		t.Fatalf("dead end window: %+v", sum.DeadEndTop)
	}
	want := db.TaskSurface{AssetID: f.aID, Type: "subdomain", Host: "a." + f.root, Tested: true, OpenIntents: 1, DoneIntents: 4, DeadEnds: 3, Findings: 1}
	if got := sum.DeadEndTop[0]; got != want {
		t.Fatalf("dead end a = %+v, want %+v", got, want)
	}
	// A smaller window is a prefix of the same order.
	small, err := f.d.Assets().TaskSurfaceSummaryWithSources(f.task.ID, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(small.Untouched) != 3 || small.Untouched[2].AssetID != f.subIDs[1] || small.NeverTouched != 13 {
		t.Fatalf("window 3: %+v", small)
	}

	// The overview section: flag on, planner only, labels framed.
	tsx := NewToolSet(f.store, "planner")
	tsx.SetAssetStore(f.d.Assets(), f.d.Companies())
	tsx.SetTaskID(f.task.ID)
	tsx.SetCoverageEnabled(true)
	t.Setenv(OverviewCacheEnv, "off")
	t.Setenv(ScalePlannerEnv, "on")
	data := tsx.graphOverviewDataFor(context.Background(), true)
	sec, ok := data["surfaces"].(map[string]any)
	if !ok || sec["never_touched"] != 13 || sec["total"] != f.surface {
		t.Fatalf("surfaces section: %#v", data["surfaces"])
	}
	if _, ok := tsx.graphOverviewDataFor(context.Background(), false)["surfaces"]; ok {
		t.Fatal("worker overview must not carry surfaces")
	}
	env := dataEnvelope{nonce: "n0nce"}
	out := renderGraphOverview(data, env)
	open := "[[ARTEX_DATA nonce=n0nce field=surface_labels]]"
	i := strings.Index(out, open)
	if i < 0 {
		t.Fatalf("no surface_labels frame:\n%s", out)
	}
	j := strings.Index(out[i:], "[[END_ARTEX_DATA nonce=n0nce]]")
	if j < 0 {
		t.Fatal("unterminated frame")
	}
	framed := out[i : i+j]
	if !strings.Contains(framed, "s01."+f.root) || !strings.Contains(framed, "a."+f.root) {
		t.Fatalf("labels not framed: %s", framed)
	}
	if strings.Contains(out[:i], f.root) || strings.Contains(out[i+j:], f.root) {
		t.Fatalf("a host label leaked outside the frame:\n%s", out)
	}
	if !strings.Contains(out[:i], `"never_touched":13`) {
		t.Fatalf("counters missing from the plain section:\n%s", out[:i])
	}
	if again := renderGraphOverview(tsx.graphOverviewDataFor(context.Background(), true), env); again != out {
		t.Fatal("non-deterministic rendering")
	}
	if _, ok := sec["untouched_top"].([]map[string]any)[0]["host"]; !ok {
		t.Fatal("renderer mutated the overview")
	}
}
