package server

import (
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
)

// Scale planner, engine side (ARTEX_SCALE_PLANNER, off by default; see
// agent/scale_planner.go). The engine knows its worker pool: the pool size is
// recorded when Run starts the N worker loops, and each loop counts itself
// busy while it runs a claimed intent. That state reaches the planner round on
// ctx (agent.WithWorkerCapacity, like the task clock and the budget round) for
// the adaptive add_intent cap, and lengthens the planner debounce while the
// pool is saturated.

const (
	// scaleDebounceFactor and scaleDebounceMax bound the lengthened debounce:
	// 800ms × 4 = 3.2s by default, never more than 4s.
	scaleDebounceFactor = 4
	scaleDebounceMax    = 4 * time.Second
)

// busyCounter returns the task's busy-worker counter, creating it.
func (e *Engine) busyCounter(taskID string) *atomic.Int64 {
	if v, ok := e.busyWorkers.Load(taskID); ok {
		return v.(*atomic.Int64)
	}
	v, _ := e.busyWorkers.LoadOrStore(taskID, new(atomic.Int64))
	return v.(*atomic.Int64)
}

// workerCapacity is the task's worker pool at this instant: the number of
// worker loops Run started, and how many of them are running an intent.
// Detached runs (runDetachedIntent) are not pool workers and do not count.
func (e *Engine) workerCapacity(taskID string) agent.WorkerCapacity {
	total, _ := e.poolSize.Load(taskID)
	n, _ := total.(int)
	return agent.WorkerCapacity{Total: n, Busy: int(e.busyCounter(taskID).Load())}
}

// deferrableTriggers reports whether a pending trigger set is a pure burst of
// worker results (done / finding), the only kind of edge round a saturated
// pool may delay. Any human or control signal (goal, goal edits, hint,
// cancelled, planning_recovery) and the bare Notify with no event (resume,
// kill, seed, budget settlement) keep the normal debounce.
func deferrableTriggers(evs []agent.TriggerEvent) bool {
	if len(evs) == 0 {
		return false
	}
	for _, ev := range evs {
		if ev.Kind != "done" && ev.Kind != "finding" {
			return false
		}
	}
	return true
}

// scaleDebounce is the planner debounce for one edge round. Pure: base unless
// the round only carries worker results (deferrable), every pool worker is
// busy and the open frontier already holds at least one intent per worker —
// a new plan could not be executed before a worker frees up anyway. Then
// base × scaleDebounceFactor, capped at scaleDebounceMax (never below base).
func scaleDebounce(base time.Duration, deferrable bool, c agent.WorkerCapacity, frontierOpen int) time.Duration {
	if !deferrable || c.Total <= 0 || c.Busy < c.Total || frontierOpen < c.Total {
		return base
	}
	return max(min(base*scaleDebounceFactor, scaleDebounceMax), base)
}

// roundDebounce is the debounce for one runRound call. With the flag off, or
// for a heartbeat / recovery round, it is the engine's base debounce. The
// frontier is only counted once the pool is known to be saturated.
func (e *Engine) roundDebounce(t *Task, src string) time.Duration {
	base := e.debounce
	if src != "edge" || !agent.ScalePlannerEnabled() || !deferrableTriggers(t.peekTriggers()) {
		return base
	}
	c := e.workerCapacity(t.ID)
	if c.Total <= 0 || c.Busy < c.Total {
		return base
	}
	open, err := t.Store.CountOpenIntents()
	if err != nil {
		return base
	}
	return scaleDebounce(base, true, c, open)
}

// peekTriggers returns a copy of the pending trigger events without draining them.
func (t *Task) peekTriggers() []agent.TriggerEvent {
	t.trigMu.Lock()
	defer t.trigMu.Unlock()
	return append([]agent.TriggerEvent(nil), t.pendingTriggers...)
}
