package agent

import (
	"strings"
	"testing"
)

// hunt-fresh-surface is a recon/prioritization lens (not a weakness class), so
// it is wired through the planner's discovery guidance rather than the bracket
// tag list. The planner must name it so recon ranks the freshly-changed surface
// first instead of re-probing the picked-clean old surface.
func TestPlannerReferencesFreshSurfaceSkill(t *testing.T) {
	if !strings.Contains(plannerDefaultTmpl, "hunt-fresh-surface") {
		t.Fatal("plannerDefaultTmpl does not reference hunt-fresh-surface; the recon freshness lens would be orphaned")
	}
}
