package agent

import (
	"context"
	"os"
	"strconv"
	"strings"
)

// Scale planner (phase 4, ARTEX_SCALE_PLANNER, off by default). On a large
// scope the planner sees fixed windows (recent facts, recent done intents,
// open intents) and dispatches at most 4 intents a round, so it loses track of
// which hosts were never touched and which keep failing, and it becomes the
// bottleneck while workers sit idle. With the flag on:
//
//   - graph_overview (planner only) gains a "surfaces" section: per host of
//     the task's coverage target set, whether it was tested, its intents and
//     dead ends and findings; rendered as global counters plus two bounded
//     windows (never-touched surfaces, surfaces with the most dead ends).
//   - the round input gains one code-owned line raising the add_intent batch
//     cap from 4 to 8 when the frontier is empty, workers are free and many
//     surfaces were never touched (plannerScaleBlock).
//   - the engine lengthens its planner debounce while every worker is busy and
//     the open frontier already covers them (server/engine.go).
//
// With the flag off none of this runs: no extra query, no extra overview key,
// no extra prompt text (TestPlannerInputFlagOffGolden).

// ScalePlannerEnv names the switch that turns the scale planner on.
const ScalePlannerEnv = "ARTEX_SCALE_PLANNER"

// ScalePlannerEnabled reports whether the scale planner is on: only an
// explicit truthy value (1, true, on, yes; case-insensitive) turns it on. Read
// on every call so a test or an operator restart flips it without wiring.
func ScalePlannerEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(ScalePlannerEnv))) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

const (
	// defaultIntentCap is the per-round add_intent batch cap stated by the
	// editable planner template (step 5, "at most 4"). add_intent itself does
	// not enforce any cap.
	defaultIntentCap = 4
	// scaleIntentCap is the raised cap.
	scaleIntentCap = 8
	// scaleUntouchedThreshold is the number of never-touched surfaces from
	// which breadth is worth a larger batch.
	scaleUntouchedThreshold = 10
	// surfaceWindow is the size of each surfaces window in the overview.
	surfaceWindow = 15
)

// WorkerCapacity is the engine's worker pool for the task at round time:
// Total pool workers, Busy of them running an intent.
type WorkerCapacity struct{ Total, Busy int }

// Free is the number of idle pool workers (never negative).
func (c WorkerCapacity) Free() int { return max(c.Total-c.Busy, 0) }

type workerCapacityKey struct{}

// WithWorkerCapacity attaches the worker pool state to a planner round's ctx.
func WithWorkerCapacity(ctx context.Context, c WorkerCapacity) context.Context {
	return context.WithValue(ctx, workerCapacityKey{}, c)
}

// workerCapacityFrom reads the worker pool state; ok is false without one.
func workerCapacityFrom(ctx context.Context) (WorkerCapacity, bool) {
	c, ok := ctx.Value(workerCapacityKey{}).(WorkerCapacity)
	return c, ok
}

// plannerIntentCap is the add_intent batch cap for one round: the default 4,
// raised to 8 when the flag is on, nothing is queued (frontierOpen == 0), at
// least one pool worker is free and at least scaleUntouchedThreshold surfaces
// were never touched. Pure.
func plannerIntentCap(on bool, capacity WorkerCapacity, known bool, frontierOpen, neverTouched int) int {
	if !on || !known || frontierOpen != 0 || capacity.Free() == 0 || neverTouched < scaleUntouchedThreshold {
		return defaultIntentCap
	}
	return scaleIntentCap
}

// plannerScaleBlock is the code-owned dispatch-cap line appended to the
// planner's round input (same pattern as plannerBudgetBlock). Empty with the
// flag off, and whenever the cap stays at the template's default.
func plannerScaleBlock(ctx context.Context, data map[string]any) string {
	if !ScalePlannerEnabled() {
		return ""
	}
	capacity, known := workerCapacityFrom(ctx)
	frontierOpen, ok := overviewInt(data["frontier_open"])
	if !ok {
		return ""
	}
	neverTouched := 0
	if s, ok := data["surfaces"].(map[string]any); ok {
		neverTouched, _ = overviewInt(s["never_touched"])
	}
	n := plannerIntentCap(true, capacity, known, frontierOpen, neverTouched)
	if n == defaultIntentCap {
		return ""
	}
	return "\n\n[Dispatch cap for this round (code-owned)]: the frontier is empty, " + strconv.Itoa(capacity.Free()) + " of " +
		strconv.Itoa(capacity.Total) + " workers are idle and " + strconv.Itoa(neverTouched) +
		" in-scope surfaces were never touched (surfaces in the overview): this round the add_intent batch may hold up to " +
		strconv.Itoa(n) + " intents instead of 4. Spend the extra slots on distinct never-touched surfaces (one surface per intent, pass its asset_ids); the dedup and no-padding rules still apply."
}

func overviewInt(v any) (int, bool) {
	switch x := v.(type) {
	case int:
		return x, true
	case int64:
		return int(x), true
	case float64:
		return int(x), true
	}
	return 0, false
}

// surfacesNote explains the section to the planner (code-owned).
const surfacesNote = "per-host view of the in-scope assets (same set as coverage; endpoints/services roll up into their host): touched = any fact, finding or intent anchored via asset_ids; tested = a fact anchored; dead_ends = blocked/exhausted intents or done intents that yielded no fact/finding. untouched_top lists never-touched surfaces (host-like types first), dead_ends_top the surfaces that keep failing — prefer fresh surfaces over re-looping on those unless you have materially new mechanics. More never-touched assets: list_untested_assets (paginated, by type)."

// overviewSurfaces adds the planner-only "surfaces" section (flag on, coverage
// on, task context). It depends on the asset graph (scope, assets) as well as
// the exploration graph, so it is a live section, never cached by graph
// version: an asset or scope write does not move the exploration graph
// version.
func (t *ToolSet) overviewSurfaces(out map[string]any, planning bool, tm *overviewTimer) {
	if !planning || !ScalePlannerEnabled() || t.as == nil || t.ts == nil || t.taskID <= 0 || t.coverageDisabled {
		return
	}
	sum, err := t.as.TaskSurfaceSummaryWithSources(t.taskID, surfaceWindow)
	tm.mark("surfaces")
	if err != nil {
		return
	}
	untouched := make([]map[string]any, 0, len(sum.Untouched))
	for _, s := range sum.Untouched {
		untouched = append(untouched, map[string]any{"asset_id": s.AssetID, "type": s.Type, "host": s.Host})
	}
	dead := make([]map[string]any, 0, len(sum.DeadEndTop))
	for _, s := range sum.DeadEndTop {
		dead = append(dead, map[string]any{
			"asset_id": s.AssetID, "type": s.Type, "host": s.Host, "tested": s.Tested,
			"open_intents": s.OpenIntents, "done_intents": s.DoneIntents, "dead_ends": s.DeadEnds, "findings": s.Findings,
		})
	}
	out["surfaces"] = map[string]any{
		"total":          sum.Total,
		"touched":        sum.Touched,
		"tested":         sum.Tested,
		"never_touched":  sum.NeverTouched,
		"with_findings":  sum.WithFindings,
		"with_dead_ends": sum.WithDeadEnds,
		"untouched_top":  untouched,
		"dead_ends_top":  dead,
		"note":           surfacesNote,
	}
}

// surfaceWindowKeys are the surfaces lists whose host labels come from the
// target; renderOverviewSections moves the labels into a data frame.
var surfaceWindowKeys = []string{"untouched_top", "dead_ends_top"}

// splitSurfaces returns the surfaces section without its host labels (plain
// JSON) and the labels keyed by window, joined on asset_id (framed). Pure: it
// copies, never modifies v.
func splitSurfaces(v any) (plain map[string]any, labels map[string]any) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, nil
	}
	plain = make(map[string]any, len(m))
	for k, x := range m {
		plain[k] = x
	}
	labels = map[string]any{}
	for _, k := range surfaceWindowKeys {
		entries, ok := m[k].([]map[string]any)
		if !ok {
			continue
		}
		stripped := make([]map[string]any, 0, len(entries))
		framed := make([]map[string]any, 0, len(entries))
		for _, e := range entries {
			c := make(map[string]any, len(e))
			for key, x := range e {
				c[key] = x
			}
			if h, ok := c["host"]; ok {
				framed = append(framed, map[string]any{"asset_id": c["asset_id"], "host": h})
				delete(c, "host")
			}
			stripped = append(stripped, c)
		}
		plain[k] = stripped
		if len(framed) > 0 {
			labels[k] = framed
		}
	}
	return plain, labels
}
