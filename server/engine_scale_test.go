package server

import (
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestScaleDebounce(t *testing.T) {
	base := 800 * time.Millisecond
	full := agent.WorkerCapacity{Total: 4, Busy: 4}
	cases := []struct {
		name       string
		deferrable bool
		c          agent.WorkerCapacity
		open       int
		want       time.Duration
	}{
		{"saturated, frontier covers the pool", true, full, 4, 3200 * time.Millisecond},
		{"frontier larger than the pool", true, full, 50, 3200 * time.Millisecond},
		{"not deferrable (human/control trigger)", false, full, 50, base},
		{"a worker is free", true, agent.WorkerCapacity{Total: 4, Busy: 3}, 50, base},
		{"frontier below the pool", true, full, 3, base},
		{"no pool known", true, agent.WorkerCapacity{}, 50, base},
	}
	for _, c := range cases {
		if got := scaleDebounce(base, c.deferrable, c.c, c.open); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
	// Capped at scaleDebounceMax, never below the base.
	if got := scaleDebounce(2*time.Second, true, full, 4); got != scaleDebounceMax {
		t.Errorf("cap: got %v", got)
	}
	if got := scaleDebounce(10*time.Second, true, full, 4); got != 10*time.Second {
		t.Errorf("base above the cap must be kept: got %v", got)
	}
}

func TestDeferrableTriggers(t *testing.T) {
	ev := func(kinds ...string) []agent.TriggerEvent {
		out := make([]agent.TriggerEvent, 0, len(kinds))
		for _, k := range kinds {
			out = append(out, agent.TriggerEvent{Kind: k})
		}
		return out
	}
	if deferrableTriggers(nil) {
		t.Error("a bare Notify (resume, kill, seed) must not be delayed")
	}
	if !deferrableTriggers(ev("done", "finding", "done")) {
		t.Error("a burst of worker results is deferrable")
	}
	for _, k := range []string{"goal", "hint", "goal_deleted", "goal_edited", "cancelled", "planning_recovery"} {
		if deferrableTriggers(ev("done", k)) {
			t.Errorf("%s must never be delayed", k)
		}
	}
}

// TestRoundDebounce drives the engine's decision on a real task: flag off,
// non-edge sources, human triggers and an unsaturated pool keep the base
// debounce; a saturated pool fed by the frontier lengthens it.
func TestRoundDebounce(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	created, err := m.CreateTaskWithOptions("scale debounce probe", "probe goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(created.ID, DeleteTaskOptions{}) })
	tt, ok := m.Task(created.ID)
	if !ok {
		t.Fatal("task not found")
	}
	e := NewEngine(m)
	base := e.debounce
	e.poolSize.Store(tt.ID, 2)
	e.busyCounter(tt.ID).Store(2)
	for i := 0; i < 2; i++ {
		if _, err := tt.Store.AddIntent(map[string]any{"summary": "queued"}, 5, nil, "planner"); err != nil {
			t.Fatal(err)
		}
	}
	tt.NotifyDone(1)
	t.Cleanup(func() { tt.drainTriggers() })

	t.Setenv(agent.ScalePlannerEnv, "")
	if got := e.roundDebounce(tt, "edge"); got != base {
		t.Fatalf("flag off: got %v want %v", got, base)
	}
	t.Setenv(agent.ScalePlannerEnv, "1")
	want := scaleDebounce(base, true, agent.WorkerCapacity{Total: 2, Busy: 2}, 2)
	if want == base {
		t.Fatal("test setup does not saturate the pool")
	}
	if got := e.roundDebounce(tt, "edge"); got != want {
		t.Fatalf("saturated: got %v want %v", got, want)
	}
	for _, src := range []string{"heartbeat", "recovery"} {
		if got := e.roundDebounce(tt, src); got != base {
			t.Fatalf("%s must keep the base debounce: got %v", src, got)
		}
	}
	e.busyCounter(tt.ID).Store(1)
	if got := e.roundDebounce(tt, "edge"); got != base {
		t.Fatalf("free worker: got %v", got)
	}
	e.busyCounter(tt.ID).Store(2)
	tt.NotifyHint("human", []string{"look at /admin"})
	if got := e.roundDebounce(tt, "edge"); got != base {
		t.Fatalf("human hint pending: got %v", got)
	}
	if c := e.workerCapacity(tt.ID); c != (agent.WorkerCapacity{Total: 2, Busy: 2}) {
		t.Fatalf("capacity: %+v", c)
	}
}
