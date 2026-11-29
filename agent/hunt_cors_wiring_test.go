package agent

import (
	"strings"
	"testing"
)

// hunt-api-misconfig hands CORS misconfiguration off to hunt-cors ("CORS
// misconfiguration ... is owned by hunt-cors"). The planner must advertise the
// tag so that hand-off lands on a real playbook.
func TestPlannerAdvertisesHuntCORSTag(t *testing.T) {
	if !strings.Contains(plannerDefaultTmpl, "cors,") && !strings.Contains(plannerDefaultTmpl, "cors ") {
		t.Fatal("plannerDefaultTmpl does not advertise the cors hunt-* tag; the hunt-api-misconfig hand-off would dead-end")
	}
}
