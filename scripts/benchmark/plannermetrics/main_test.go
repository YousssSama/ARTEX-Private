package main

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestNormalizeDirection(t *testing.T) {
	if a, b := normalizeDirection("Probe  /api/users/12 for IDOR"), normalizeDirection("probe /api/users/7 for idor"); a != b {
		t.Fatalf("%q != %q", a, b)
	}
}

func TestCollect(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("plannermetrics", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	s := d.Exploration(task.ExplorationID)
	for _, summary := range []string{"probe /a/1 for idor", "probe /a/2 for IDOR", "fuzz login"} {
		if _, err := s.AddIntent(map[string]any{"summary": summary}, 5, nil, "planner"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.AddNode(db.KindFinding, map[string]any{"summary": "xss", "severity": "High"}, 1, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}
	m, err := collect(d, task.ID, 15)
	if err != nil {
		t.Fatal(err)
	}
	if m.Intents != 3 || m.IntentsByState["open"] != 3 || m.FindingsConfirmed != 1 || m.FindingsBySeverity["high"] != 1 {
		t.Fatalf("metrics: %+v", m)
	}
	if got, want := m.DuplicateRate, 1-2.0/3.0; got < want-1e-9 || got > want+1e-9 {
		t.Fatalf("duplicate rate %v want %v", got, want)
	}
	if m.Surfaces == nil {
		t.Fatal("no surfaces")
	}
}
