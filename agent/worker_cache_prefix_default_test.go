package agent

import "testing"

// The worker cache-prefix split is on by default (opt-out): leaving
// ARTEX_CACHE_PREFIX unset must enable it, so the large, repeated worker static
// prefix is cached across sibling workers and successive turns instead of being
// re-billed on every call. Only an explicit falsey value restores the unsplit
// layout.
func TestCachePrefixDefaultsOn(t *testing.T) {
	t.Setenv(CachePrefixEnv, "")
	if !cachePrefixEnabled() {
		t.Fatal("cache-prefix split should be ON when ARTEX_CACHE_PREFIX is unset/empty")
	}

	for _, off := range []string{"0", "false", "off", "no", "OFF", " No "} {
		t.Setenv(CachePrefixEnv, off)
		if cachePrefixEnabled() {
			t.Errorf("ARTEX_CACHE_PREFIX=%q should disable the split", off)
		}
	}

	for _, on := range []string{"1", "true", "on", "yes", "anything-else"} {
		t.Setenv(CachePrefixEnv, on)
		if !cachePrefixEnabled() {
			t.Errorf("ARTEX_CACHE_PREFIX=%q should keep the split on", on)
		}
	}
}
