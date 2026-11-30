package db

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
)

func graphVersionStore(t *testing.T) (*DB, *ExplorationStore) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	expID, err := d.CreateExploration("graph version", "exercise the graph version triggers")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	return d, d.Exploration(expID)
}

func mustGraphVersion(t *testing.T, s *ExplorationStore) int64 {
	t.Helper()
	v, err := s.GraphVersion(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// Every committed change the overview can read moves the version exactly once
// per transaction; heartbeat-only updates, no-op updates, rolled back
// transactions and writes to another exploration do not.
func TestGraphVersionTriggers(t *testing.T) {
	d, s := graphVersionStore(t)
	_, other := graphVersionStore(t)
	ctx := context.Background()
	if v := mustGraphVersion(t, s); v != 0 {
		t.Fatalf("fresh exploration version=%d, want 0", v)
	}
	step := func(name string, wantDelta int64, fn func()) {
		t.Helper()
		before := mustGraphVersion(t, s)
		otherBefore := mustGraphVersion(t, other)
		fn()
		if got := mustGraphVersion(t, s) - before; got != wantDelta {
			t.Fatalf("%s: version moved by %d, want %d", name, got, wantDelta)
		}
		if mustGraphVersion(t, other) != otherBefore {
			t.Fatalf("%s: another exploration's version moved", name)
		}
	}
	var intent, fact int64
	step("add intent", 1, func() {
		var err error
		if intent, err = s.AddNode(KindIntent, map[string]any{"summary": "probe"}, 0, "open", "planner", nil); err != nil {
			t.Fatal(err)
		}
	})
	step("add fact", 1, func() {
		var err error
		if fact, err = s.AddNode(KindFact, map[string]any{"summary": "answered"}, 0, "confirmed", "worker-1", nil); err != nil {
			t.Fatal(err)
		}
	})
	step("link", 1, func() {
		if err := s.Link(intent, RelYields, fact); err != nil {
			t.Fatal(err)
		}
	})
	var token string
	step("claim", 1, func() {
		var err error
		if token, err = s.ClaimIntentToken(intent, "worker-1"); err != nil || token == "" {
			t.Fatalf("claim: %q %v", token, err)
		}
	})
	step("heartbeat", 0, func() {
		if err := s.HeartbeatIntentClaim(intent, token); err != nil {
			t.Fatal(err)
		}
	})
	step("no-op update", 0, func() {
		if _, err := d.Exec(`UPDATE exploration_nodes SET state=state WHERE id=$1`, fact); err != nil {
			t.Fatal(err)
		}
	})
	step("payload update", 1, func() {
		if err := s.UpdateNodePayload(fact, json.RawMessage(`{"summary":"answered 200"}`)); err != nil {
			t.Fatal(err)
		}
	})
	step("state change", 1, func() {
		if err := s.SetNodeState(fact, "dismissed"); err != nil {
			t.Fatal(err)
		}
	})
	var assetID int64
	if err := d.QueryRow(`INSERT INTO assets(type,domain,root_domain,last_seen) VALUES ('subdomain','gv.example.test','example.test',now()) RETURNING id`).Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, assetID) })
	step("anchor insert", 1, func() {
		if _, err := d.Exec(`INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1,$2)`, fact, assetID); err != nil {
			t.Fatal(err)
		}
	})
	step("anchor delete", 1, func() {
		if _, err := d.Exec(`DELETE FROM exploration_anchors WHERE node_id=$1`, fact); err != nil {
			t.Fatal(err)
		}
	})
	step("rolled back", 0, func() {
		tx, err := d.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(`INSERT INTO exploration_nodes(exploration_id, kind, state) VALUES ($1,'fact','confirmed')`, s.ID()); err != nil {
			t.Fatal(err)
		}
		_ = tx.Rollback()
	})
	step("bulk transaction", 1, func() {
		tx, err := d.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(`INSERT INTO exploration_nodes(exploration_id, kind, state) SELECT $1,'fact','confirmed' FROM generate_series(1,200)`, s.ID()); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(`INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id)
SELECT $1, $2, 'yields', id FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND id<>$3`, s.ID(), intent, fact); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	})
	step("edge delete", 1, func() {
		if _, err := d.Exec(`DELETE FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2`, s.ID(), intent); err != nil {
			t.Fatal(err)
		}
	})
	step("node delete", 1, func() {
		if _, err := d.Exec(`DELETE FROM exploration_nodes WHERE id=$1`, fact); err != nil {
			t.Fatal(err)
		}
	})
	// Deleting the exploration cascades through the triggers without tripping
	// the counter's foreign key, and leaves no counter row behind.
	if _, err := d.Exec(`DELETE FROM explorations WHERE id=$1`, s.ID()); err != nil {
		t.Fatalf("delete exploration: %v", err)
	}
	var rows int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_graph_versions WHERE exploration_id=$1`, s.ID()).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("counter rows after delete=%d err=%v", rows, err)
	}
}

// Concurrent writers of one exploration all commit and each commit moves the
// version once: the counter row is locked only at commit, after every other
// lock the transaction takes.
func TestGraphVersionConcurrentWriters(t *testing.T) {
	_, s := graphVersionStore(t)
	const writers, each = 8, 10
	var wg sync.WaitGroup
	errs := make(chan error, writers*each)
	for range writers {
		wg.Go(func() {
			for range each {
				if _, err := s.AddNode(KindFact, map[string]any{"summary": "concurrent"}, 0, "confirmed", "worker", nil); err != nil {
					errs <- err
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if v := mustGraphVersion(t, s); v != writers*each {
		t.Fatalf("version=%d after %d single-fact commits", v, writers*each)
	}
}
