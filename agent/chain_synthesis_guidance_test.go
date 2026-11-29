package agent

import (
	"strings"
	"testing"
)

// The planner should actively compose already-proven low/medium primitives into
// a higher-severity chain rather than only hunting isolated primitives: a chain
// is both higher impact and far less likely to be a duplicate. Guard the
// guidance so it is not accidentally dropped from the editable template.
func TestPlannerHasChainSynthesisGuidance(t *testing.T) {
	for _, want := range []string{"Chain synthesis", "parent_ids"} {
		if !strings.Contains(plannerDefaultTmpl, want) {
			t.Fatalf("plannerDefaultTmpl missing chain-synthesis guidance marker %q", want)
		}
	}
}
