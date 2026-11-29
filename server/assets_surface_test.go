package server

import (
	"testing"
	"time"
)

func TestParseSurfaceSince(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

	// Empty → default span before now.
	got, err := parseSurfaceSince("", now)
	if err != nil {
		t.Fatal(err)
	}
	if want := now.Add(-defaultSurfaceDiffSpan); !got.Equal(want) {
		t.Fatalf("empty: got %v, want %v", got, want)
	}

	// Duration → now minus that (sign-insensitive).
	got, err = parseSurfaceSince("48h", now)
	if err != nil {
		t.Fatal(err)
	}
	if want := now.Add(-48 * time.Hour); !got.Equal(want) {
		t.Fatalf("duration: got %v, want %v", got, want)
	}
	gotNeg, _ := parseSurfaceSince("-48h", now)
	if !gotNeg.Equal(got) {
		t.Fatalf("negative duration should match positive: %v vs %v", gotNeg, got)
	}

	// RFC3339 timestamp → parsed as-is.
	got, err = parseSurfaceSince("2026-11-01T00:00:00Z", now)
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC); !got.Equal(want) {
		t.Fatalf("rfc3339: got %v, want %v", got, want)
	}

	// Garbage → error.
	if _, err := parseSurfaceSince("not-a-time", now); err == nil {
		t.Fatal("expected error for invalid since")
	}
}
