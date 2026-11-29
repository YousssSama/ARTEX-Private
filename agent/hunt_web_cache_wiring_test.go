package agent

import (
	"strings"
	"testing"
)

// hunt-web-cache covers cache deception and cache poisoning, keying-mismatch bugs
// generic scanners rarely model. The planner must advertise the tag.
func TestPlannerAdvertisesHuntWebCacheTag(t *testing.T) {
	if !strings.Contains(plannerDefaultTmpl, "web-cache") {
		t.Fatal("plannerDefaultTmpl does not advertise the web-cache hunt-* tag")
	}
}
