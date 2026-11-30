// Command plannermetrics computes the planner-quality metrics of finished
// tasks, to compare two runs of the same target (ARTEX_SCALE_PLANNER off vs
// on, see README.md "Scale planner A/B"). It only reads: it opens the database
// with database/sql directly (no schema bootstrap, no migration) and runs
// SELECTs.
//
//	go run ./scripts/benchmark/plannermetrics -dsn "$ARTEX_PG_DSN" 12 13
//
// Prints one JSON object per task and, for exactly two tasks, a side-by-side
// table.
package main

import (
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/Autumn-27/artex/db"
	_ "github.com/jackc/pgx/v5/stdlib"
)

type metrics struct {
	TaskID              int64                  `json:"task_id"`
	Name                string                 `json:"name"`
	Status              string                 `json:"status"`
	Models              []string               `json:"models"`
	WallHours           float64                `json:"wall_hours"`
	PlannerRounds       int                    `json:"planner_rounds"`
	Intents             int                    `json:"intents"`
	IntentsByState      map[string]int         `json:"intents_by_state"`
	IntentsPerRound     float64                `json:"intents_per_round"`
	DuplicateRate       float64                `json:"duplicate_rate"`             // 1 - distinct normalized directions / intents
	DuplicateTargetRate float64                `json:"duplicate_same_target_rate"` // same, keyed on direction + anchored assets
	Surfaces            *db.TaskSurfaceSummary `json:"surfaces"`
	SurfaceTouchedPct   float64                `json:"surface_touched_pct"`
	CoveragePct         float64                `json:"coverage_pct"`
	FindingsConfirmed   int                    `json:"findings_confirmed"`
	FindingsActionable  int                    `json:"findings_actionable"`
	FindingsBySeverity  map[string]int         `json:"findings_by_severity"`
	TokensIn            int64                  `json:"tokens_in"`
	TokensOut           int64                  `json:"tokens_out"`
	TokensCacheRead     int64                  `json:"tokens_cache_read"`
	TokensCacheWrite    int64                  `json:"tokens_cache_write"`
	PlannerTokens       int64                  `json:"planner_tokens"` // in + out, worker='planner'
	TokensPerHour       float64                `json:"tokens_per_hour"`
	FindingsPerMTokens  float64                `json:"findings_per_mtokens"`
}

// normalizeDirection mirrors agent.normalizeDirection (stagnation detection):
// case-folded, whitespace collapsed, every digit run collapsed to '#'.
func normalizeDirection(summary string) string {
	var b strings.Builder
	digit := false
	for _, r := range strings.ToLower(strings.Join(strings.Fields(summary), " ")) {
		if r >= '0' && r <= '9' {
			if !digit {
				b.WriteByte('#')
			}
			digit = true
			continue
		}
		digit = false
		b.WriteRune(r)
	}
	return b.String()
}

func main() {
	dsn := flag.String("dsn", os.Getenv("ARTEX_PG_DSN"), "PostgreSQL DSN of the ARTEX database (default $ARTEX_PG_DSN)")
	window := flag.Int("window", 15, "surfaces window size")
	flag.Parse()
	if *dsn == "" || flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: plannermetrics -dsn DSN TASK_ID [TASK_ID]")
		os.Exit(2)
	}
	sqlDB, err := sql.Open("pgx", *dsn)
	if err != nil {
		fail(err)
	}
	defer sqlDB.Close()
	d := &db.DB{DB: sqlDB}
	var all []*metrics
	for _, arg := range flag.Args() {
		id, err := strconv.ParseInt(arg, 10, 64)
		if err != nil {
			fail(fmt.Errorf("task id %q: %w", arg, err))
		}
		m, err := collect(d, id, *window)
		if err != nil {
			fail(fmt.Errorf("task %d: %w", id, err))
		}
		all = append(all, m)
		js, _ := json.MarshalIndent(m, "", "  ")
		fmt.Println(string(js))
	}
	if len(all) == 2 {
		compare(all[0], all[1])
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "plannermetrics:", err)
	os.Exit(1)
}

func collect(d *db.DB, taskID int64, window int) (*metrics, error) {
	m := &metrics{TaskID: taskID, IntentsByState: map[string]int{}, FindingsBySeverity: map[string]int{}}
	var expID int64
	if err := d.QueryRow(`SELECT exploration_id, COALESCE(name,''), status FROM tasks WHERE id=$1`, taskID).Scan(&expID, &m.Name, &m.Status); err != nil {
		return nil, err
	}
	// Intents: states, rounds, duplicates.
	rows, err := d.Query(`SELECT n.state, COALESCE(n.payload->>'summary',''),
       COALESCE((SELECT string_agg(ea.asset_id::text, ',' ORDER BY ea.asset_id) FROM exploration_anchors ea WHERE ea.node_id=n.id), '')
FROM exploration_nodes n WHERE n.exploration_id=$1 AND n.kind='intent' AND n.state <> 'deleted'`, expID)
	if err != nil {
		return nil, err
	}
	dirs, targets := map[string]bool{}, map[string]bool{}
	for rows.Next() {
		var state, summary, anchors string
		if err := rows.Scan(&state, &summary, &anchors); err != nil {
			rows.Close()
			return nil, err
		}
		m.Intents++
		m.IntentsByState[state]++
		norm := normalizeDirection(summary)
		dirs[norm] = true
		targets[norm+"|"+anchors] = true
	}
	rows.Close()
	if m.Intents > 0 {
		m.DuplicateRate = 1 - float64(len(dirs))/float64(m.Intents)
		m.DuplicateTargetRate = 1 - float64(len(targets))/float64(m.Intents)
	}
	if err := d.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND worker='planner' AND kind='round'`, expID).Scan(&m.PlannerRounds); err != nil {
		return nil, err
	}
	if m.PlannerRounds > 0 {
		m.IntentsPerRound = float64(m.Intents) / float64(m.PlannerRounds)
	}
	// Surfaces and coverage: the same queries the planner reads.
	as := d.Assets()
	if m.Surfaces, err = as.TaskSurfaceSummaryWithSources(taskID, window); err != nil {
		return nil, err
	}
	if m.Surfaces.Total > 0 {
		m.SurfaceTouchedPct = 100 * float64(m.Surfaces.Touched) / float64(m.Surfaces.Total)
	}
	if cov, err := as.TaskCoverageWithSources(taskID); err == nil && cov.Pct != nil {
		m.CoveragePct = 100 * *cov.Pct
	}
	// Findings.
	if m.FindingsActionable, err = d.Exploration(expID).CountActionableFindings(); err != nil {
		return nil, err
	}
	rows, err = d.Query(`SELECT lower(COALESCE(NULLIF(payload->>'severity',''),'unknown')), count(*)
FROM exploration_nodes WHERE exploration_id=$1 AND kind='finding' AND state='confirmed' GROUP BY 1`, expID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var sev string
		var n int
		if err := rows.Scan(&sev, &n); err != nil {
			rows.Close()
			return nil, err
		}
		m.FindingsBySeverity[sev] = n
		m.FindingsConfirmed += n
	}
	rows.Close()
	// Tokens (llm_usage keeps task_id as text) and wall time.
	key := strconv.FormatInt(taskID, 10)
	var hours sql.NullFloat64
	if err := d.QueryRow(`SELECT COALESCE(sum(input_tokens),0), COALESCE(sum(output_tokens),0),
       COALESCE(sum(cache_read),0), COALESCE(sum(cache_write),0),
       COALESCE(sum(input_tokens+output_tokens) FILTER (WHERE worker='planner'),0),
       EXTRACT(EPOCH FROM max(ts)-min(ts))/3600
FROM llm_usage WHERE task_id=$1`, key).Scan(&m.TokensIn, &m.TokensOut, &m.TokensCacheRead, &m.TokensCacheWrite, &m.PlannerTokens, &hours); err != nil {
		return nil, err
	}
	m.WallHours = hours.Float64
	if total := m.TokensIn + m.TokensOut; total > 0 {
		if m.WallHours > 0 {
			m.TokensPerHour = float64(total) / m.WallHours
		}
		m.FindingsPerMTokens = float64(m.FindingsActionable) / (float64(total) / 1e6)
	}
	rows, err = d.Query(`SELECT DISTINCT COALESCE(model,'') FROM llm_usage WHERE task_id=$1`, key)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var model string
		if err := rows.Scan(&model); err == nil && model != "" {
			m.Models = append(m.Models, model)
		}
	}
	rows.Close()
	sort.Strings(m.Models)
	return m, nil
}

func compare(a, b *metrics) {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "\nmetric\ttask %d\ttask %d\n", a.TaskID, b.TaskID)
	row := func(name string, x, y any) { fmt.Fprintf(w, "%s\t%v\t%v\n", name, x, y) }
	f := func(v float64) string { return strconv.FormatFloat(v, 'f', 3, 64) }
	row("status", a.Status, b.Status)
	row("wall_hours", f(a.WallHours), f(b.WallHours))
	row("planner_rounds", a.PlannerRounds, b.PlannerRounds)
	row("intents", a.Intents, b.Intents)
	row("intents_per_round", f(a.IntentsPerRound), f(b.IntentsPerRound))
	row("duplicate_rate", f(a.DuplicateRate), f(b.DuplicateRate))
	row("duplicate_same_target_rate", f(a.DuplicateTargetRate), f(b.DuplicateTargetRate))
	row("surfaces_total", a.Surfaces.Total, b.Surfaces.Total)
	row("surfaces_touched", a.Surfaces.Touched, b.Surfaces.Touched)
	row("surface_touched_pct", f(a.SurfaceTouchedPct), f(b.SurfaceTouchedPct))
	row("surfaces_with_dead_ends", a.Surfaces.WithDeadEnds, b.Surfaces.WithDeadEnds)
	row("coverage_pct", f(a.CoveragePct), f(b.CoveragePct))
	row("findings_actionable", a.FindingsActionable, b.FindingsActionable)
	row("findings_confirmed", a.FindingsConfirmed, b.FindingsConfirmed)
	row("tokens_total", a.TokensIn+a.TokensOut, b.TokensIn+b.TokensOut)
	row("planner_tokens", a.PlannerTokens, b.PlannerTokens)
	row("tokens_per_hour", f(a.TokensPerHour), f(b.TokensPerHour))
	row("findings_per_mtokens", f(a.FindingsPerMTokens), f(b.FindingsPerMTokens))
	_ = w.Flush()
}
