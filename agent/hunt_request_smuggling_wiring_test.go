package agent

import (
	"strings"
	"testing"
)

// hunt-request-smuggling covers HTTP desync, a top-impact class generic scanners
// mostly miss. The planner must advertise the tag so a smuggling direction loads
// the playbook before probing.
func TestPlannerAdvertisesHuntRequestSmugglingTag(t *testing.T) {
	if !strings.Contains(plannerDefaultTmpl, "request-smuggling") {
		t.Fatal("plannerDefaultTmpl does not advertise the request-smuggling hunt-* tag")
	}
}
