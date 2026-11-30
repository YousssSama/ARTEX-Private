package agent

import (
	"container/list"
	"context"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/db"
)

// graph_overview runs every planner round and at every worker intent start, so
// N workers starting together, or a planner round right after a worker start,
// recompute the same overview of an unchanged graph. The sections that depend
// only on the exploration graph are cached here, keyed by the exploration's
// graph version (db migration 0025): any committed change to the exploration's
// nodes, edges or anchors moves the version, so an entry is never served for a
// graph it was not computed from.
//
// Cached (graph-only, graphOverviewGraphSections): goals, planning goal counts
// and planning_continuations (planning only), hints, open/running/paused/
// recent_done intents and their totals, finding_list, findings_total, facts,
// recent_facts, stagnation_warning, cold_digests, the capability/gate-constant/
// hypothesis ledgers. hints carry traffic_refs only when finding traffic
// binding is on, so that flag is part of the key; planning vs worker is too.
//
// Not cached (computed on every call, graphOverviewDataFor): frontier_ready
// (depends on the clock through not_before), task (the exploration root row is
// not covered by the graph version), related_tasks (other explorations),
// coverage and host_count (asset graph), mutation_leases (in-memory stateful
// guard), task_credentials (task row).
//
// ARTEX_OVERVIEW_CACHE=0|false|off|no disables the cache.

// OverviewCacheEnv names the switch that disables the graph_overview cache.
const OverviewCacheEnv = "ARTEX_OVERVIEW_CACHE"

const (
	overviewCacheTTL     = 30 * time.Second
	overviewCacheEntries = 64
)

// overviewCacheEnabled reports whether the graph_overview cache is on. Default
// true; only an explicit falsy value (0, false, off, no; case-insensitive)
// turns it off. Read on every call, so a test (or an operator restart) flips it
// without other wiring.
func overviewCacheEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(OverviewCacheEnv))) {
	case "0", "false", "off", "no":
		return false
	}
	return true
}

// overviewCacheKey identifies one cached overview. db is the handle's identity
// so two databases (tests recreate them) never share an entry for the same
// exploration id.
type overviewCacheKey struct {
	db          *db.DB
	exp         int64
	planning    bool
	version     int64
	trafficRefs bool
}

type overviewCacheEntry struct {
	key overviewCacheKey
	val map[string]any
	at  time.Time
}

// overviewCall is one in-flight computation; callers asking for the same key
// meanwhile wait for it instead of computing again (single-flight).
type overviewCall struct {
	done chan struct{}
	val  map[string]any
}

// overviewCache is a TTL + LRU bounded, single-flight cache of overview
// sections. Stored maps are never handed out: every caller receives a deep
// copy, because callers mutate the overview they get (the worker renderer
// deletes keys and truncates digest bodies in place).
type overviewCache struct {
	mu       sync.Mutex
	ttl      time.Duration
	max      int
	now      func() time.Time
	lru      *list.List // front = most recently used; values are *overviewCacheEntry
	items    map[overviewCacheKey]*list.Element
	inflight map[overviewCacheKey]*overviewCall
	computes atomic.Int64 // number of compute calls, for tests
}

func newOverviewCache(maxEntries int, ttl time.Duration) *overviewCache {
	return &overviewCache{
		ttl:      ttl,
		max:      maxEntries,
		now:      time.Now,
		lru:      list.New(),
		items:    map[overviewCacheKey]*list.Element{},
		inflight: map[overviewCacheKey]*overviewCall{},
	}
}

// graphOverviewCache is shared by every ToolSet of the process.
var graphOverviewCache = newOverviewCache(overviewCacheEntries, overviewCacheTTL)

// get returns a private copy of the cached value for key, computing it with
// compute on a miss. compute reports whether its result is complete (no read
// failed); an incomplete result is returned to the callers waiting on it but
// never stored. hit reports whether the value came from the cache or from a
// concurrent caller's computation.
func (c *overviewCache) get(ctx context.Context, key overviewCacheKey, compute func() (map[string]any, bool)) (out map[string]any, hit bool) {
	c.mu.Lock()
	if el, ok := c.items[key]; ok {
		e := el.Value.(*overviewCacheEntry)
		if c.now().Sub(e.at) < c.ttl {
			c.lru.MoveToFront(el)
			c.mu.Unlock()
			return deepCopyOverview(e.val), true
		}
		c.lru.Remove(el)
		delete(c.items, key)
	}
	if call, ok := c.inflight[key]; ok {
		c.mu.Unlock()
		select {
		case <-call.done:
			if call.val != nil {
				return deepCopyOverview(call.val), true
			}
		case <-ctx.Done():
		}
		// The computation panicked or this caller gave up waiting: compute
		// uncached rather than fail.
		c.computes.Add(1)
		v, _ := compute()
		return v, false
	}
	call := &overviewCall{done: make(chan struct{})}
	c.inflight[key] = call
	c.mu.Unlock()

	var v map[string]any
	var complete bool
	defer func() {
		c.mu.Lock()
		delete(c.inflight, key)
		if complete && v != nil {
			c.storeLocked(key, v)
		}
		call.val = v
		c.mu.Unlock()
		close(call.done)
	}()
	c.computes.Add(1)
	v, complete = compute()
	return deepCopyOverview(v), false
}

func (c *overviewCache) storeLocked(key overviewCacheKey, v map[string]any) {
	if el, ok := c.items[key]; ok {
		c.lru.Remove(el)
	}
	c.items[key] = c.lru.PushFront(&overviewCacheEntry{key: key, val: v, at: c.now()})
	for c.lru.Len() > c.max {
		last := c.lru.Back()
		c.lru.Remove(last)
		delete(c.items, last.Value.(*overviewCacheEntry).key)
	}
}

// len reports the number of stored entries (tests).
func (c *overviewCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lru.Len()
}

// deepCopyOverview copies an overview map so the copy shares no map or slice
// with the original. The common JSON-shaped types are copied directly; any
// other map, slice, array or pointer goes through reflection.
func deepCopyOverview(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = deepCopyValue(v)
	}
	return out
}

func deepCopyValue(v any) any {
	switch x := v.(type) {
	case nil:
		return nil
	case string, bool, int, int32, int64, float32, float64:
		return x
	case map[string]any:
		return deepCopyOverview(x)
	case []map[string]any:
		if x == nil {
			return x
		}
		out := make([]map[string]any, len(x))
		for i, m := range x {
			out[i] = deepCopyOverview(m)
		}
		return out
	case []any:
		if x == nil {
			return x
		}
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = deepCopyValue(e)
		}
		return out
	case []int64:
		if x == nil {
			return x
		}
		return append([]int64(nil), x...)
	case []string:
		if x == nil {
			return x
		}
		return append([]string(nil), x...)
	}
	return deepCopyReflect(reflect.ValueOf(v)).Interface()
}

func deepCopyReflect(v reflect.Value) reflect.Value {
	switch v.Kind() {
	case reflect.Map:
		if v.IsNil() {
			return v
		}
		out := reflect.MakeMapWithSize(v.Type(), v.Len())
		iter := v.MapRange()
		for iter.Next() {
			out.SetMapIndex(iter.Key(), deepCopyReflectElem(iter.Value(), v.Type().Elem()))
		}
		return out
	case reflect.Slice:
		if v.IsNil() {
			return v
		}
		out := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		for i := 0; i < v.Len(); i++ {
			out.Index(i).Set(deepCopyReflectElem(v.Index(i), v.Type().Elem()))
		}
		return out
	case reflect.Array:
		out := reflect.New(v.Type()).Elem()
		for i := 0; i < v.Len(); i++ {
			out.Index(i).Set(deepCopyReflectElem(v.Index(i), v.Type().Elem()))
		}
		return out
	case reflect.Pointer:
		if v.IsNil() {
			return v
		}
		out := reflect.New(v.Type().Elem())
		out.Elem().Set(deepCopyReflect(v.Elem()))
		return out
	case reflect.Interface:
		if v.IsNil() {
			return v
		}
		return deepCopyReflect(v.Elem())
	}
	// Scalars and structs are copied by value (the overview holds no struct
	// with reference fields).
	return v
}

// deepCopyReflectElem copies one element and converts it back to the
// container's element type (an interface element holds a concrete value).
func deepCopyReflectElem(v reflect.Value, elem reflect.Type) reflect.Value {
	if v.Kind() == reflect.Interface {
		if v.IsNil() {
			return reflect.Zero(elem)
		}
		c := reflect.ValueOf(deepCopyValue(v.Interface()))
		out := reflect.New(elem).Elem()
		out.Set(c)
		return out
	}
	return deepCopyReflect(v)
}
