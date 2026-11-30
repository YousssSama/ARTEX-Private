package agent

import (
	"strings"
	"testing"
)

// The planner must advertise the hunt-idor tag in its skill-tag class list so an
// IDOR/BOLA direction gets prefixed "[hunt-idor] …" and the worker loads the
// playbook before probing. A skill that ships but is never named by the planner
// is an orphaned skill (the exact failure the intent→skill wiring fixed).
func TestPlannerAdvertisesHuntIDORTag(t *testing.T) {
	if !strings.Contains(plannerDefaultTmpl, "idor") {
		t.Fatal("plannerDefaultTmpl does not advertise the idor hunt-* tag; the hunt-idor skill would be orphaned")
	}
}
