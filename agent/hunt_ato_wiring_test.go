package agent

import (
	"strings"
	"testing"
)

// hunt-ato is the convergence skill many other playbooks chain into (idor,
// oauth, jwt-crypto, forgot-password, xss, misc all reference it). The planner
// must advertise the tag so an account-takeover direction loads the playbook
// and those hand-off chains actually land somewhere.
func TestPlannerAdvertisesHuntATOTag(t *testing.T) {
	if !strings.Contains(plannerDefaultTmpl, "ato,") && !strings.Contains(plannerDefaultTmpl, "ato ") {
		t.Fatal("plannerDefaultTmpl does not advertise the ato hunt-* tag; hunt-ato chains would dead-end")
	}
}
