package agent

import (
	"strings"
	"testing"
)

// The planner must advertise the hunt-ssrf tag in its skill-tag class list so an
// SSRF direction gets prefixed "[hunt-ssrf] …" and the worker loads the playbook
// before probing. A skill that ships but is never named by the planner is an
// orphaned skill (the exact failure the intent→skill wiring fixed).
func TestPlannerAdvertisesHuntSSRFTag(t *testing.T) {
	if !strings.Contains(plannerDefaultTmpl, "ssrf") {
		t.Fatal("plannerDefaultTmpl does not advertise the ssrf hunt-* tag; the hunt-ssrf skill would be orphaned")
	}
}
