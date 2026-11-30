package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// goldenOverviewData is a fixed graph_overview snapshot covering every
// rendering branch of renderOverviewSections: operator vs agent hints and
// credentials, intent summaries, every derived field, counters and coverage.
func goldenOverviewData() map[string]any {
	return map[string]any{
		"task":  map[string]any{"description": "Assess example.test", "goal": "find an account takeover"},
		"goals": []map[string]any{{"id": int64(2), "summary": "find an account takeover", "state": "open"}},
		"hints": []map[string]any{
			{"id": int64(9), "summary": "focus on the password reset", "origin": "human"},
			{"id": int64(10), "summary": "agent suggests /api/v2", "origin": "work#1"},
		},
		"open_intents": []map[string]any{
			{"id": int64(11), "summary": "[hunt-idor] probe /api/users/{id}", "priority": 5, "asset_ids": []int64{101}},
		},
		"running_intents": []map[string]any{
			{"id": int64(12), "summary": "crawl app.example.test", "priority": 5},
		},
		"recent_done_intents": []map[string]any{
			{"id": int64(13), "summary": "enumerate subdomains", "state": "done"},
			{"id": int64(14), "summary": "fuzz login", "state": "blocked", "source_task_id": int64(3), "inherited": true},
		},
		"paused_intents":     []map[string]any{},
		"frontier_open":      1,
		"frontier_ready":     1,
		"done_intents_total": 2,
		"open_intents_total": 1,
		"findings_total":     1,
		"facts":              4,
		"recent_facts":       []map[string]any{{"id": int64(20), "summary": "login returns 429 after 5 tries"}},
		"finding_list":       []map[string]any{{"id": int64(21), "summary": "reflected XSS on /search", "severity": "medium"}},
		"cold_digests":       []map[string]any{{"id": int64(22), "body": "early recon folded"}},
		"related_tasks":      []map[string]any{{"task_id": int64(3), "title": "previous run"}},
		"stagnation_warning": "3 near-identical intents on /login",
		"coverage":           map[string]any{"denominator": 40, "tested": 7, "host_count": 12},
		"task_credentials":   []map[string]any{{"username": "alice", "source": "user"}, {"username": "bot", "source": "agent"}},
		"mutation_leases":    []map[string]any{{"host": "app.example.test", "holder": "work#2"}},
		"planning_continuations": []map[string]any{
			{"id": int64(23), "summary": "wait for the mailbox"},
		},
	}
}

func goldenTriggers() []TriggerEvent {
	return []TriggerEvent{
		{Kind: "done", IntentID: 13},
		{Kind: "finding", IntentID: 12, Detail: "reflected XSS on /search"},
		{Kind: "hint", Hints: []string{"focus on the password reset"}, HintOrigin: "human"},
	}
}

func goldenLookup() triggerLookup {
	return triggerLookup{
		intentSummary: func(id int64) string { return "intent summary" },
		workerOutput:  func(id int64) string { return "worker output" },
		factIDs:       func(id int64) string { return "#20" },
	}
}

// goldenPlannerInput assembles the planner's user input the way Plan does,
// with a fixed nonce and no clock.
func goldenPlannerInput(ctx context.Context) string {
	env := dataEnvelope{nonce: "00000000000000000000000000000000"}
	data := goldenOverviewData()
	situational := plannerSituational(goldenTriggers(), goldenLookup(), data, env)
	situational += plannerBudgetBlock(ctx)
	situational += plannerScaleBlock(ctx, data)
	return plannerRoundInputWithClock("lead:", situational, "", "find an account takeover", "", TaskClock{})
}

// TestPlannerInputFlagOffGolden proves that with ARTEX_SCALE_PLANNER off the
// planner's round input is byte-identical to the input before the scale
// planner existed (testdata golden captured on the pre-change code).
func TestPlannerInputFlagOffGolden(t *testing.T) {
	path := filepath.Join("testdata", "planner_input_flag_off.golden")
	for _, v := range []string{"", "0", "off", "false", "nonsense"} {
		t.Setenv(ScalePlannerEnv, v)
		// Even with a worker capacity on ctx (the engine always attaches one).
		ctx := WithWorkerCapacity(context.Background(), WorkerCapacity{Total: 8, Busy: 0})
		got := goldenPlannerInput(ctx)
		if os.Getenv("ARTEX_UPDATE_GOLDEN") == "1" && v == "" {
			if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if got != string(want) {
			t.Fatalf("flag %q: planner input differs from the pre-change golden\n--- got ---\n%s\n--- want ---\n%s", v, got, want)
		}
	}
}
