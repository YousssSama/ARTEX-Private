package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// overviewScaleGraph describes a synthetic exploration seeded straight into
// PostgreSQL (bulk INSERT, not AddNode) so graph_overview can be measured on
// large targets in seconds.
type overviewScaleGraph struct {
	db       *db.DB
	task     *db.Task
	store    *db.ExplorationStore
	intents  int
	nodes    int
	edges    int
	facts    int
	findings int
}

// seedOverviewScaleGraph builds a deterministic graph shaped like a long run:
// every intent derives from `parents` earlier facts (or the previous intent),
// yields three facts and, one time in five, a finding. Older intents are
// settled (done/blocked/exhausted), the newest few are open/running/paused.
// Facts mix in hypothesis/capability ledger rows; findings mix triage
// statuses (with case/space noise); `digests` active digests fold old
// settled intents and their facts.
func seedOverviewScaleGraph(tb testing.TB, intents, parents, digests int) *overviewScaleGraph {
	tb.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(tb, err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(tb, err)
	}
	tb.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("overview scale", "measure graph_overview on a large graph", db.TaskCreateOptions{})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	expID := task.ExplorationID
	rng := rand.New(rand.NewSource(42))

	type nodeRow struct {
		kind, state string
		payload     map[string]any
	}
	type edgeRow struct {
		from, to int // seq indexes
		rel      string
	}
	var nodes []nodeRow
	var edges []edgeRow
	var factSeqs []int
	add := func(kind, state string, p map[string]any) int {
		seq := len(nodes)
		p["seq"] = seq
		nodes = append(nodes, nodeRow{kind, state, p})
		return seq
	}
	statuses := []string{"", "", "confirmed", "false_positive", " Duplicate ", "IGNORED", "risk_accepted"}
	settled := []string{"done", "done", "done", "blocked", "exhausted"}
	live := []string{"open", "open", "running", "paused"}
	var intentSeqs []int
	for i := 0; i < intents; i++ {
		state := settled[rng.Intn(len(settled))]
		if i >= intents-intents/50-4 {
			state = live[rng.Intn(len(live))]
		}
		// Repeat a few directions so the stagnation detector has something to find.
		summary := fmt.Sprintf("probe endpoint %d for issue class %d", rng.Intn(1000), i%37)
		if i%97 == 0 {
			summary = "fuzz the login form for sqli"
		}
		in := add(db.KindIntent, state, map[string]any{"summary": summary, "asset_ids": []int{i % 50}})
		intentSeqs = append(intentSeqs, in)
		seen := map[int]bool{}
		for p := 0; p < parents; p++ {
			var from int
			if len(factSeqs) == 0 || (p == 0 && i > 0 && i%4 == 0) {
				if i == 0 {
					break
				}
				from = intentSeqs[i-1]
			} else {
				from = factSeqs[rng.Intn(len(factSeqs))]
			}
			if seen[from] {
				continue
			}
			seen[from] = true
			rel := db.RelDerivedFrom
			if p == 0 && i%11 == 0 {
				rel = db.RelSpawns
			}
			edges = append(edges, edgeRow{from, in, rel})
		}
		for f := 0; f < 3; f++ {
			p := map[string]any{"summary": fmt.Sprintf("fact %d.%d: endpoint answered %d", i, f, rng.Intn(600)), "confidence": "observed", "source": "tool_output"}
			switch rng.Intn(20) {
			case 0:
				p["subtype"] = db.FactSubtypeHypothesis
				p["status"] = "open"
				p["hypothesis"] = "maybe vulnerable"
			case 1:
				p["subtype"] = db.FactSubtypeCapability
				p["status"] = "held"
				p["holder"], p["verb"], p["object"] = "anon", "read", "profile"
			case 2:
				p["confidence"] = "inferred"
			}
			fs := add(db.KindFact, "confirmed", p)
			factSeqs = append(factSeqs, fs)
			edges = append(edges, edgeRow{in, fs, db.RelYields})
		}
		if i%5 == 0 {
			fs := add(db.KindFinding, "confirmed", map[string]any{"summary": fmt.Sprintf("finding from intent %d", i), "status": statuses[rng.Intn(len(statuses))], "severity": "medium"})
			edges = append(edges, edgeRow{in, fs, db.RelYields})
		}
	}
	// Digests fold the oldest settled intents together with their yielded facts.
	var covers []edgeRow
	per := 12
	for k := 0; k < digests; k++ {
		ds := add(db.KindDigest, db.StateDigestActive, map[string]any{"body": fmt.Sprintf("digest %d", k), "generation": 1, "signature": fmt.Sprintf("sig-%d", k)})
		for j := k * per; j < (k+1)*per && j < len(intentSeqs); j++ {
			covers = append(covers, edgeRow{ds, intentSeqs[j], db.RelCovers})
			for _, e := range edges {
				if e.from == intentSeqs[j] && e.rel == db.RelYields {
					covers = append(covers, edgeRow{ds, e.to, db.RelCovers})
				}
			}
		}
	}
	edges = append(edges, covers...)

	ctx := context.Background()
	const batch = 1000
	for start := 0; start < len(nodes); start += batch {
		end := min(start+batch, len(nodes))
		var sb strings.Builder
		args := []any{expID}
		sb.WriteString(`INSERT INTO exploration_nodes (exploration_id, kind, payload, state, origin) VALUES `)
		for i := start; i < end; i++ {
			raw, _ := json.Marshal(nodes[i].payload)
			if i > start {
				sb.WriteByte(',')
			}
			args = append(args, nodes[i].kind, string(raw), nodes[i].state)
			n := len(args)
			fmt.Fprintf(&sb, "($1,$%d,$%d::jsonb,$%d,'worker-1')", n-2, n-1, n)
		}
		if _, err := d.ExecContext(ctx, sb.String(), args...); err != nil {
			tb.Fatal(err)
		}
	}
	ids := make([]int64, len(nodes))
	rows, err := d.QueryContext(ctx, `SELECT id, (payload->>'seq')::int FROM exploration_nodes WHERE exploration_id=$1 AND payload ? 'seq'`, expID)
	if err != nil {
		tb.Fatal(err)
	}
	for rows.Next() {
		var id int64
		var seq int
		if err := rows.Scan(&id, &seq); err != nil {
			tb.Fatal(err)
		}
		ids[seq] = id
	}
	rows.Close()
	inserted := 0
	for start := 0; start < len(edges); start += batch {
		end := min(start+batch, len(edges))
		var sb strings.Builder
		args := []any{expID}
		sb.WriteString(`INSERT INTO exploration_edges (exploration_id, src_id, rel, dst_id) VALUES `)
		for i := start; i < end; i++ {
			if i > start {
				sb.WriteByte(',')
			}
			args = append(args, ids[edges[i].from], edges[i].rel, ids[edges[i].to])
			n := len(args)
			fmt.Fprintf(&sb, "($1,$%d,$%d,$%d)", n-2, n-1, n)
		}
		sb.WriteString(` ON CONFLICT DO NOTHING`)
		res, err := d.ExecContext(ctx, sb.String(), args...)
		if err != nil {
			tb.Fatal(err)
		}
		n, _ := res.RowsAffected()
		inserted += int(n)
	}
	if _, err := d.ExecContext(ctx, `ANALYZE exploration_nodes; ANALYZE exploration_edges`); err != nil {
		tb.Logf("analyze: %v", err)
	}
	g := &overviewScaleGraph{db: d, task: task, store: d.Exploration(expID), intents: intents, nodes: len(nodes), edges: inserted}
	for _, n := range nodes {
		switch n.kind {
		case db.KindFact:
			g.facts++
		case db.KindFinding:
			g.findings++
		}
	}
	return g
}

// overviewBenchIntents sizes the synthetic graph: ~4.2 nodes and ~7 edges per
// intent (5000 intents ≈ 21k nodes / 36k edges). ARTEX_OVERVIEW_BENCH_INTENTS
// overrides it; -short shrinks it.
func overviewBenchIntents() int {
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("ARTEX_OVERVIEW_BENCH_INTENTS"))); err == nil && v > 0 {
		return v
	}
	if testing.Short() {
		return 500
	}
	return 5000
}

// BenchmarkGraphOverviewScale measures one overview (graphOverviewDataFor)
// on a large synthetic graph: planner (planning=true) and worker, with the
// cache off, warm (repeated calls on an unchanged graph) and cold (one fact
// written between calls, write excluded from the timing), plus the hot set.
//
//	ARTEX_PG_DSN=... go test ./agent -run '^$' -bench GraphOverviewScale -benchtime 20x
func BenchmarkGraphOverviewScale(b *testing.B) {
	g := seedOverviewScaleGraph(b, overviewBenchIntents(), 4, 40)
	b.Logf("seeded nodes=%d edges=%d facts=%d findings=%d", g.nodes, g.edges, g.facts, g.findings)
	tsx := NewToolSet(g.store, "planner")
	ctx := context.Background()
	// One warm overview with debug logging on prints the per-section timings.
	b.Setenv(OverviewCacheEnv, "off")
	_ = tsx.graphOverviewDataFor(ctx, true)
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug})))
	_ = tsx.graphOverviewDataFor(ctx, true)
	slog.SetDefault(prev)
	for _, planning := range []bool{true, false} {
		name := "overview"
		if !planning {
			name = "overview_worker"
		}
		b.Run(name+"/nocache", func(b *testing.B) {
			b.Setenv(OverviewCacheEnv, "off")
			for i := 0; i < b.N; i++ {
				_ = tsx.graphOverviewDataFor(ctx, planning)
			}
		})
		b.Run(name+"/cached_warm", func(b *testing.B) {
			b.Setenv(OverviewCacheEnv, "on")
			_ = tsx.graphOverviewDataFor(ctx, planning)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_ = tsx.graphOverviewDataFor(ctx, planning)
			}
		})
		b.Run(name+"/cached_after_write", func(b *testing.B) {
			b.Setenv(OverviewCacheEnv, "on")
			for i := 0; i < b.N; i++ {
				b.StopTimer()
				if _, err := g.store.AddNode(db.KindFact, map[string]any{"summary": fmt.Sprintf("bench write %d", i)}, 0, "confirmed", "worker-1", nil); err != nil {
					b.Fatal(err)
				}
				b.StartTimer()
				_ = tsx.graphOverviewDataFor(ctx, planning)
			}
		})
	}
	b.Run("hot_set", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			cg, err := loadColdGraph(g.store)
			if err != nil {
				b.Fatal(err)
			}
			_ = cg.hotSet()
		}
	})
}

// BenchmarkGraphVersionTriggerWrites measures what the graph-version triggers
// add to writing 5000 facts, as one bulk transaction (5 INSERTs of 1000 rows)
// and as 5000 single-fact commits, with the triggers on and off (off through
// session_replication_role=replica on a dedicated connection, which needs a
// superuser; the off variants are skipped otherwise). Single commits run with
// synchronous_commit=off so the WAL flush does not drown the trigger cost.
//
//	ARTEX_PG_DSN=... go test ./agent -run '^$' -bench GraphVersionTriggerWrites -benchtime 5x
func BenchmarkGraphVersionTriggerWrites(b *testing.B) {
	g := seedOverviewScaleGraph(b, 10, 1, 0)
	d := g.store.Database()
	ctx := context.Background()
	const facts = 5000
	payload := `{"summary":"bench fact: endpoint answered 200","confidence":"observed","source":"tool_output"}`
	bulk := func(b *testing.B, conn *sql.Conn) {
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			b.Fatal(err)
		}
		for k := 0; k < facts/1000; k++ {
			if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_nodes (exploration_id, kind, payload, state, origin)
SELECT $1, 'fact', $2::jsonb, 'confirmed', 'worker-1' FROM generate_series(1,1000)`, g.store.ID(), payload); err != nil {
				b.Fatal(err)
			}
		}
		if err := tx.Commit(); err != nil {
			b.Fatal(err)
		}
	}
	single := func(b *testing.B, conn *sql.Conn) {
		for k := 0; k < facts; k++ {
			if _, err := conn.ExecContext(ctx, `INSERT INTO exploration_nodes (exploration_id, kind, payload, state, origin) VALUES ($1,'fact',$2::jsonb,'confirmed','worker-1')`, g.store.ID(), payload); err != nil {
				b.Fatal(err)
			}
		}
	}
	for _, mode := range []struct {
		name string
		role string
	}{{"triggers_on", "origin"}, {"triggers_off", "replica"}} {
		for _, shape := range []struct {
			name string
			fn   func(*testing.B, *sql.Conn)
		}{{"bulk_tx_5000", bulk}, {"single_commits_5000", single}} {
			b.Run(shape.name+"/"+mode.name, func(b *testing.B) {
				conn, err := d.Conn(ctx)
				if err != nil {
					b.Fatal(err)
				}
				defer conn.Close()
				if _, err := conn.ExecContext(ctx, `SET session_replication_role = `+mode.role); err != nil {
					b.Skipf("cannot set session_replication_role=%s: %v", mode.role, err)
				}
				defer func() { _, _ = conn.ExecContext(ctx, `RESET session_replication_role; RESET synchronous_commit`) }()
				if _, err := conn.ExecContext(ctx, `SET synchronous_commit = off`); err != nil {
					b.Fatal(err)
				}
				for i := 0; i < b.N; i++ {
					shape.fn(b, conn)
				}
			})
		}
	}
}
