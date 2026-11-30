package db

import (
	"strings"
	"testing"
	"unicode"
)

// goSpaceChars must be exactly the runes strings.TrimSpace trims, so the SQL
// BTRIM in CountActionableFindings normalizes statuses like the Go helper.
func TestGoSpaceCharsMatchesTrimSpace(t *testing.T) {
	want := map[rune]bool{}
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if unicode.IsSpace(r) {
			want[r] = true
		}
	}
	got := map[rune]bool{}
	for _, r := range goSpaceChars {
		got[r] = true
		if strings.TrimSpace(string(r)) != "" {
			t.Errorf("rune %U is not trimmed by strings.TrimSpace", r)
		}
	}
	for r := range want {
		if !got[r] {
			t.Errorf("rune %U trimmed by strings.TrimSpace is missing", r)
		}
	}
}
