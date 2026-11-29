package agent

import (
	"strings"
	"testing"
)

// hunt-business-logic is the anti-duplicate class: logic flaws scanners can't
// template. The planner must advertise the tag so a business-logic direction
// loads the playbook instead of being treated as pure recon.
func TestPlannerAdvertisesHuntBusinessLogicTag(t *testing.T) {
	if !strings.Contains(plannerDefaultTmpl, "business-logic") {
		t.Fatal("plannerDefaultTmpl does not advertise the business-logic hunt-* tag")
	}
}
