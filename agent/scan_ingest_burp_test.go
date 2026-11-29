package agent

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
)

const burpFixture = `<?xml version="1.0"?>
<issues burpVersion="2023.10.3">
  <issue>
    <name>Cross-site scripting (reflected)</name>
    <host ip="93.184.216.34">https://scan-ingest.example.com</host>
    <path>/search</path>
    <location>/search?q=test</location>
    <severity>High</severity>
    <confidence>Certain</confidence>
    <type>2097408</type>
  </issue>
  <issue>
    <name>TLS certificate</name>
    <host ip="93.184.216.34">https://scan-ingest.example.com</host>
    <path>/</path>
    <location>/</location>
    <severity>Information</severity>
    <confidence>Certain</confidence>
    <type>16777984</type>
  </issue>
</issues>`

func TestScanIngestBurpXML(t *testing.T) {
	s := parseScan(t, "burp-xml", burpFixture)
	got := fmt.Sprint([]int{s.Events, len(s.hosts), len(s.urls), s.Skipped, len(s.Facts), len(s.Assets)})
	if want := "[2 1 2 0 2 2]"; got != want || s.Truncated {
		t.Fatalf("burp events,hosts,urls,skipped,facts,assets = %s, want %s (truncated %v)", got, want, s.Truncated)
	}
	// The scanned host becomes the asset (service URL), never the matched path.
	if a := s.Assets; a[0].Type != "service" || a[0].URL != "https://scan-ingest.example.com" {
		t.Fatalf("burp asset[0] = %+v", a[0])
	}
	// The fact is an unverified scanner result carrying the issue metadata.
	if !strings.Contains(s.Facts[0].Summary, "unverified scanner result") ||
		!strings.Contains(s.Facts[0].Summary, "severity high") {
		t.Fatalf("burp fact summary: %s", s.Facts[0].Summary)
	}
	if d, _ := strconv.Unquote(s.Facts[0].Detail); !strings.Contains(d, "Cross-site scripting") {
		t.Fatalf("burp detail lost the issue name: %s", d)
	}
	checkScanFacts(t, s)
}

func TestScanIngestBurpSkipsAndErrors(t *testing.T) {
	// An issue with no host and one with no name are skipped, not ingested.
	frag := `<issues>
  <issue><name>No host</name><path>/x</path><severity>Low</severity></issue>
  <issue><host>https://scan-ingest.example.com</host><path>/y</path><severity>Low</severity></issue>
</issues>`
	s := parseScan(t, "burp-xml", frag)
	if s.Events != 0 || s.Skipped != 2 || len(s.Facts) != 0 {
		t.Fatalf("skip case: events=%d skipped=%d facts=%d", s.Events, s.Skipped, len(s.Facts))
	}
	// A document with no <issues> root is refused.
	if err := readBurpXML(strings.NewReader("<notburp/>"), newScanIngest()); err == nil {
		t.Fatal("a document without an issues element must be refused")
	}
}

func TestNormalizeBurpSeverity(t *testing.T) {
	for in, want := range map[string]string{
		"Information": "info", "info": "info", "Low": "low", "Medium": "medium",
		"High": "high", "Critical": "critical", "": "unknown", "weird": "unknown",
	} {
		if got := normalizeBurpSeverity(in); got != want {
			t.Errorf("normalizeBurpSeverity(%q) = %q, want %q", in, got, want)
		}
	}
}
