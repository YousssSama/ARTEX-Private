package agent

import (
	"strings"
	"testing"
)

// The planner must advertise the hunt-sqli tag in its skill-tag class list so a
// SQL-injection direction gets prefixed "[hunt-sqli] …" and the worker loads the
// playbook before probing. A skill that ships but is never named by the planner
// is an orphaned skill (the exact failure the intent→skill wiring fixed).
func TestPlannerAdvertisesHuntSQLiTag(t *testing.T) {
	if !strings.Contains(plannerDefaultTmpl, "sqli") {
		t.Fatal("plannerDefaultTmpl does not advertise the sqli hunt-* tag; the hunt-sqli skill would be orphaned")
	}
}
