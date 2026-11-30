package agent

import (
	"context"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestOverviewCacheEnabledEnv(t *testing.T) {
	for _, v := range []string{"", "1", "on", "true", "yes", "anything"} {
		t.Setenv(OverviewCacheEnv, v)
		if !overviewCacheEnabled() {
			t.Fatalf("%q should keep the cache on", v)
		}
	}
	for _, v := range []string{"0", "false", "off", "no", "OFF", " No "} {
		t.Setenv(OverviewCacheEnv, v)
		if overviewCacheEnabled() {
			t.Fatalf("%q should turn the cache off", v)
		}
	}
}

func sampleOverview() map[string]any {
	return map[string]any{
		"facts":                  3,
		"goals":                  []map[string]any{{"id": int64(1), "text": "g"}},
		"open_intents":           []map[string]any{{"id": int64(2), "parents": []int64{1}, "asset_ids": []any{float64(4), map[string]any{"k": "v"}}}},
		"cold_digests":           []map[string]any{{"id": int64(9), "body": "long body"}},
		"cold_digests_more":      []int64{10, 11},
		"planning_continuations": map[string]any{"candidates": []map[string]any{{"id": int64(5)}}, "total": 1},
		"tags":                   []string{"a"},
		"by_type":                map[string]int{"url": 1},
		"nested":                 map[string][]int{"x": {1, 2}},
	}
}

// Every map and slice of a deep copy is fresh: mutating the copy leaves the
// original untouched.
func TestDeepCopyOverviewIsolated(t *testing.T) {
	orig := sampleOverview()
	want := sampleOverview()
	cp := deepCopyOverview(orig)
	if !reflect.DeepEqual(cp, orig) {
		t.Fatalf("copy differs from original")
	}
	cp["facts"] = 99
	delete(cp, "tags")
	cp["goals"].([]map[string]any)[0]["text"] = "mutated"
	oi := cp["open_intents"].([]map[string]any)[0]
	oi["parents"].([]int64)[0] = 77
	oi["asset_ids"].([]any)[0] = "x"
	oi["asset_ids"].([]any)[1].(map[string]any)["k"] = "mutated"
	cp["cold_digests"].([]map[string]any)[0]["body"] = "short"
	cp["cold_digests_more"].([]int64)[0] = 0
	cp["planning_continuations"].(map[string]any)["candidates"].([]map[string]any)[0]["id"] = 0
	cp["by_type"].(map[string]int)["url"] = 42
	cp["nested"].(map[string][]int)["x"][0] = 42
	if !reflect.DeepEqual(orig, want) {
		t.Fatalf("mutating the copy changed the original:\n%#v", orig)
	}
}

func TestOverviewCacheHitTTLAndLRU(t *testing.T) {
	c := newOverviewCache(2, 30*time.Second)
	now := time.Unix(1000, 0)
	c.now = func() time.Time { return now }
	ctx := context.Background()
	compute := func(v int) func() (map[string]any, bool) {
		return func() (map[string]any, bool) { return map[string]any{"v": v}, true }
	}
	k1 := overviewCacheKey{exp: 1, version: 1}
	k2 := overviewCacheKey{exp: 2, version: 1}
	k3 := overviewCacheKey{exp: 3, version: 1}
	if v, hit := c.get(ctx, k1, compute(1)); hit || v["v"] != 1 {
		t.Fatalf("first get: %v hit=%v", v, hit)
	}
	if v, hit := c.get(ctx, k1, compute(2)); !hit || v["v"] != 1 {
		t.Fatalf("second get: %v hit=%v", v, hit)
	}
	// The returned map is a copy.
	v, _ := c.get(ctx, k1, compute(2))
	v["v"] = 100
	if v, _ := c.get(ctx, k1, compute(2)); v["v"] != 1 {
		t.Fatalf("caller mutation leaked into the cache: %v", v)
	}
	// TTL expiry recomputes.
	now = now.Add(31 * time.Second)
	if v, hit := c.get(ctx, k1, compute(3)); hit || v["v"] != 3 {
		t.Fatalf("after TTL: %v hit=%v", v, hit)
	}
	// LRU: k1 is most recent after k2, so k3 evicts k2.
	c.get(ctx, k2, compute(20))
	c.get(ctx, k1, compute(4))
	c.get(ctx, k3, compute(30))
	if c.len() != 2 {
		t.Fatalf("len=%d, want 2", c.len())
	}
	if _, hit := c.get(ctx, k2, compute(21)); hit {
		t.Fatal("k2 should have been evicted")
	}
	// An incomplete result is returned but not stored.
	k4 := overviewCacheKey{exp: 4, version: 1}
	if v, _ := c.get(ctx, k4, func() (map[string]any, bool) { return map[string]any{"v": "partial"}, false }); v["v"] != "partial" {
		t.Fatalf("incomplete result not returned: %v", v)
	}
	if v, hit := c.get(ctx, k4, compute(5)); hit || v["v"] != 5 {
		t.Fatalf("incomplete result was cached: %v hit=%v", v, hit)
	}
}

// N callers asking for the same key at once run one computation.
func TestOverviewCacheSingleFlight(t *testing.T) {
	c := newOverviewCache(8, 30*time.Second)
	key := overviewCacheKey{exp: 7, version: 3}
	release := make(chan struct{})
	var calls atomic.Int32
	compute := func() (map[string]any, bool) {
		calls.Add(1)
		<-release
		return map[string]any{"list": []map[string]any{{"id": int64(1)}}}, true
	}
	const callers = 16
	var started, wg sync.WaitGroup
	results := make([]map[string]any, callers)
	started.Add(callers)
	for i := range callers {
		wg.Go(func() {
			started.Done()
			results[i], _ = c.get(context.Background(), key, compute)
		})
	}
	started.Wait()
	// Let every goroutine reach the in-flight wait before releasing the leader.
	deadline := time.Now().Add(2 * time.Second)
	for calls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()
	if n := calls.Load(); n != 1 {
		t.Fatalf("compute ran %d times, want 1", n)
	}
	for i, r := range results {
		if len(r["list"].([]map[string]any)) != 1 {
			t.Fatalf("caller %d got %v", i, r)
		}
		r["list"].([]map[string]any)[0]["id"] = int64(i) // each copy is private
	}
	if v, _ := c.get(context.Background(), key, compute); v["list"].([]map[string]any)[0]["id"] != int64(1) {
		t.Fatalf("a caller's mutation reached the cache: %v", v)
	}
}

// A waiter whose context ends stops waiting and computes on its own; a leader
// panic releases the waiters, which then compute themselves.
func TestOverviewCacheWaiterFallbacks(t *testing.T) {
	c := newOverviewCache(8, 30*time.Second)
	key := overviewCacheKey{exp: 8, version: 1}
	release := make(chan struct{})
	leaderIn := make(chan struct{})
	go func() {
		defer func() { _ = recover() }()
		c.get(context.Background(), key, func() (map[string]any, bool) {
			close(leaderIn)
			<-release
			panic("boom")
		})
	}()
	<-leaderIn
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if v, hit := c.get(ctx, key, func() (map[string]any, bool) { return map[string]any{"own": true}, true }); hit || v["own"] != true {
		t.Fatalf("cancelled waiter: %v hit=%v", v, hit)
	}
	done := make(chan map[string]any)
	go func() {
		v, _ := c.get(context.Background(), key, func() (map[string]any, bool) { return map[string]any{"after_panic": true}, true })
		done <- v
	}()
	time.Sleep(20 * time.Millisecond)
	close(release)
	select {
	case v := <-done:
		if v["after_panic"] != true {
			t.Fatalf("waiter after leader panic got %v", v)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("waiter not released after the leader panicked")
	}
}
