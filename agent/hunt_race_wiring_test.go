package agent

import (
	"strings"
	"testing"
)

// hunt-race-condition is referenced by hunt-graphql, hunt-fintech-graphql and
// hunt-captcha-bypass as the owner of concurrency/TOCTOU testing. The planner
// must advertise the tag so a race direction loads the playbook instead of the
// chain dead-ending.
func TestPlannerAdvertisesHuntRaceTag(t *testing.T) {
	if !strings.Contains(plannerDefaultTmpl, "race-condition") {
		t.Fatal("plannerDefaultTmpl does not advertise the race-condition hunt-* tag; hunt-race-condition would be orphaned")
	}
}
