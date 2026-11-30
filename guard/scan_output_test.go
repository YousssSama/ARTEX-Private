package guard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// Only a guard that requires structured scanner output refuses a scanner run
// without its output file; the message names the flags and the ingest format.
func TestRequireStructuredScanOutput(t *testing.T) {
	run := func(g *Guard, cmd string) (bool, string) {
		input, _ := json.Marshal(map[string]string{"command": cmd})
		b, msg, _ := g.Hooks().PreToolUse(context.Background(), "Bash", input)
		return b, msg
	}
	raw := "nmap -sV 10.0.0.1"

	if b, _ := run(New(), raw); b {
		t.Fatal("a guard without the requirement blocked a scanner run")
	}
	if b, _ := run(NewTargetOnly(nil), raw); b {
		t.Fatal("the target-only guard blocked a scanner run")
	}

	g := New().RequireStructuredScanOutput()
	b, msg := run(g, raw)
	if !b {
		t.Fatal("unstructured nmap run not blocked")
	}
	for _, want := range []string{"-oX", "ingest_scan_output", "nmap-xml"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message %q lacks %q", msg, want)
		}
	}
	if a := g.Audit(); len(a) != 1 || a[0].Action != "block" {
		t.Errorf("audit = %+v, want one block", a)
	}
	if b, _ := run(g, "nmap -sV -oX scan.xml 10.0.0.1 >/dev/null"); b {
		t.Error("structured nmap run blocked")
	}
	if b, _ := run(g, "curl https://x.example/"); b {
		t.Error("non-scanner command blocked")
	}
}
