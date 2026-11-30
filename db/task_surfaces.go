package db

import (
	"encoding/json"
	"strings"
)

// TaskSurface is one attack surface of a task: a host (or, for an asset with
// no host, the asset itself) of the coverage target set, with what the
// exploration graph of the task and its direct sources did on it. Host is a
// value taken from the target's assets: it is target data, not an instruction.
type TaskSurface struct {
	AssetID     int64  `json:"asset_id"` // representative asset (most host-like type, then lowest id)
	Type        string `json:"type"`     // that asset's type
	Host        string `json:"host"`
	Tested      bool   `json:"tested"`       // a fact is anchored on one of its assets
	OpenIntents int    `json:"open_intents"` // open / running / paused
	DoneIntents int    `json:"done_intents"` // done / blocked / exhausted
	DeadEnds    int    `json:"dead_ends"`    // blocked / exhausted, or done with no yielded fact/finding
	Findings    int    `json:"findings"`     // confirmed findings anchored on its assets
}

// TaskSurfaceSummary is the per-surface view of a task's coverage target set:
// global counters plus two bounded, deterministic windows.
type TaskSurfaceSummary struct {
	Total        int           `json:"total"`
	Touched      int           `json:"touched"` // any fact, finding or intent (not deleted) anchored
	Tested       int           `json:"tested"`
	NeverTouched int           `json:"never_touched"`
	WithFindings int           `json:"with_findings"`
	WithDeadEnds int           `json:"with_dead_ends"`
	Untouched    []TaskSurface `json:"untouched_top"` // never touched, by type rank then asset id
	DeadEndTop   []TaskSurface `json:"dead_ends_top"` // most dead ends first, then asset id
}

// surfaceTypeRank orders asset types from host-like to leaf; it picks a
// host's representative asset and orders the never-touched window.
func surfaceTypeRank(col string) string {
	return `CASE ` + col + ` WHEN 'root_domain' THEN 0 WHEN 'subdomain' THEN 1 WHEN 'ip' THEN 2 WHEN 'service' THEN 3 WHEN 'app' THEN 4 ELSE 5 END`
}

// surfaceHostExpr is the host of asset alias: the lower-cased domain, else
// ip, else app name / root domain, else the asset itself. Endpoints and
// services carry their host in domain/ip, so they roll up into their site.
func surfaceHostExpr(alias string) string {
	return `lower(COALESCE(NULLIF(` + alias + `.domain,''), NULLIF(` + alias + `.ip,''), NULLIF(` + alias + `.app_name,''), NULLIF(` + alias + `.root_domain,''), '#' || ` + alias + `.id::text))`
}

// surfaceRepKey packs (type rank, id) as rank<<40 | id: min() over it picks a
// host's representative asset (most host-like type, then lowest id) in a hash
// aggregate, and ordering by it is ordering by (rank, id).
func surfaceRepKey(alias string) string {
	return `((` + surfaceTypeRank(alias+`.type`) + `)::bigint << 40 | ` + alias + `.id)`
}

// surfaceIDMask extracts the asset id from a surfaceRepKey.
const surfaceIDMask = `1099511627775`

// taskSurfaceQuery groups the coverage target set by host. The target set is
// the one coverage and list_untested_assets count (contextCoverageCTE): the
// assets of the declared scope of the task and its direct sources plus the
// assets a fact of those explorations is anchored on. The scope side reuses
// the index-driven branches of scopeAssetsCTE (same membership rules), but
// selects (host, rep_key) with UNION ALL: the host aggregate absorbs duplicate
// assets, so neither the id de-duplication nor a join back to assets is
// needed, and no wide label row is built. Endpoint rows of the scope are
// skipped: an endpoint is not a host, its site is (the subdomain / service /
// ip asset carrying the same host), and endpoints are the bulk of a large
// scope. An endpoint still counts through its host when a node is anchored on
// it, and a fact-anchored endpoint whose host has no other asset still makes
// that host a surface.
//
// The exploration side reads the context explorations' fact/finding/intent
// nodes, their anchors (primary key), the anchored assets (primary key) and
// the yields edges of done intents (idx_expedges_src, one probe per done
// intent). A node counts on a surface when it is anchored on any asset whose
// host is that surface (the LEFT JOIN from the surfaces drops hosts outside
// the target set). surf is referenced three times and therefore
// materialized once; the windows join back to assets for at most $2 rows each.
// $1 task id, $2 window size.
var taskSurfaceQuery = `WITH ` + directTaskContextCTE + `,` +
	scopeRowsCTE(contextScopeFrom, declaredScopeFilter) + `,
ctx_anchor AS (
  SELECT en.id AS node_id, en.kind, en.state, ea.asset_id
  FROM exploration_nodes en
  JOIN context_tasks ctx ON ctx.exploration_id=en.exploration_id
  JOIN exploration_anchors ea ON ea.node_id=en.id
  WHERE en.kind IN ('fact','finding','intent') AND en.state <> 'deleted'
),
anchor_host AS (
  SELECT c.node_id, c.kind, c.state, ` + surfaceHostExpr("a") + ` AS host, ` + surfaceRepKey("a") + ` AS rep_key
  FROM ctx_anchor c
  JOIN assets a ON a.id=c.asset_id
),
surf_asset AS (` + strings.ReplaceAll(scopeAssetBranches(false, surfaceHostExpr("a")+` AS host, `+surfaceRepKey("a")+` AS rep_key`, `UNION ALL`), `
  WHERE `, `
  WHERE a.type <> 'endpoint' AND `) + `
  UNION ALL
  SELECT host, rep_key FROM anchor_host WHERE kind='fact'
),
host_rep AS (
  SELECT host, min(rep_key) AS rep_key FROM surf_asset GROUP BY host
),
node_host AS (
  SELECT DISTINCT ah.host, ah.node_id, ah.kind, ah.state
  FROM anchor_host ah
),
done_intent AS (
  SELECT n.node_id,
         EXISTS (SELECT 1 FROM exploration_edges e
                 JOIN exploration_nodes d ON d.id=e.dst_id AND d.kind IN ('fact','finding')
                 WHERE e.src_id=n.node_id AND e.rel='yields') AS yielded
  FROM (SELECT DISTINCT node_id FROM node_host WHERE kind='intent' AND state='done') n
),
host_stats AS (
  SELECT nh.host,
         bool_or(nh.kind='fact') AS tested,
         count(*) FILTER (WHERE nh.kind='intent' AND nh.state IN ('open','running','paused')) AS open_i,
         count(*) FILTER (WHERE nh.kind='intent' AND nh.state IN ('done','blocked','exhausted')) AS done_i,
         count(*) FILTER (WHERE nh.kind='intent' AND (nh.state IN ('blocked','exhausted')
                             OR (nh.state='done' AND NOT di.yielded))) AS dead,
         count(*) FILTER (WHERE nh.kind='finding' AND nh.state='confirmed') AS findings
  FROM node_host nh
  LEFT JOIN done_intent di ON di.node_id=nh.node_id
  GROUP BY nh.host
),
surf AS (
  SELECT r.host, r.rep_key,
         s.host IS NOT NULL AS touched,
         COALESCE(s.tested, false) AS tested,
         COALESCE(s.open_i, 0) AS open_i, COALESCE(s.done_i, 0) AS done_i,
         COALESCE(s.dead, 0) AS dead, COALESCE(s.findings, 0) AS findings
  FROM host_rep r
  LEFT JOIN host_stats s ON s.host=r.host
)
SELECT count(*),
       count(*) FILTER (WHERE touched),
       count(*) FILTER (WHERE tested),
       count(*) FILTER (WHERE findings > 0),
       count(*) FILTER (WHERE dead > 0),
       COALESCE((SELECT jsonb_agg(jsonb_build_object('asset_id', a.id, 'type', a.type, 'host', u.host) ORDER BY u.rep_key)
                 FROM (SELECT * FROM surf WHERE NOT touched ORDER BY rep_key LIMIT $2) u
                 JOIN assets a ON a.id = u.rep_key & ` + surfaceIDMask + `), '[]'::jsonb),
       COALESCE((SELECT jsonb_agg(jsonb_build_object('asset_id', a.id, 'type', a.type, 'host', x.host, 'tested', x.tested,
                                  'open_intents', x.open_i, 'done_intents', x.done_i, 'dead_ends', x.dead, 'findings', x.findings)
                                  ORDER BY x.dead DESC, a.id)
                 FROM (SELECT * FROM surf WHERE dead > 0 ORDER BY dead DESC, rep_key & ` + surfaceIDMask + ` LIMIT $2) x
                 JOIN assets a ON a.id = x.rep_key & ` + surfaceIDMask + `), '[]'::jsonb)
FROM surf`

// TaskSurfaceSummaryWithSources computes the per-surface summary of a task
// (and its direct sources) in one bounded query; each window holds at most
// limit surfaces.
func (s *AssetStore) TaskSurfaceSummaryWithSources(taskID int64, limit int) (*TaskSurfaceSummary, error) {
	if limit <= 0 {
		limit = 15
	}
	out := &TaskSurfaceSummary{}
	var untouched, dead []byte
	// The scope CTE's row estimates are pessimistic (default selectivities on
	// the array probes), which lifts the plan cost past jit_above_cost: JIT
	// compilation then costs far more than the execution. The query runs in a
	// read-only transaction with JIT off for it alone.
	// Inside a caller's transaction the setting is left alone.
	tx := s.tx
	if tx == nil {
		own, err := s.db.Begin()
		if err != nil {
			return nil, err
		}
		defer func() { _ = own.Rollback() }()
		if _, err := own.Exec(`SET LOCAL jit = off`); err != nil {
			return nil, err
		}
		tx = own
	}
	if err := tx.QueryRow(taskSurfaceQuery, taskID, limit).Scan(
		&out.Total, &out.Touched, &out.Tested, &out.WithFindings, &out.WithDeadEnds, &untouched, &dead); err != nil {
		return nil, err
	}
	out.NeverTouched = out.Total - out.Touched
	if err := json.Unmarshal(untouched, &out.Untouched); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(dead, &out.DeadEndTop); err != nil {
		return nil, err
	}
	return out, nil
}

// TaskSurfaceSummaryQuery returns the SQL behind TaskSurfaceSummaryWithSources
// ($1 task id, $2 window), for EXPLAIN in scale measurements.
func TaskSurfaceSummaryQuery() string { return taskSurfaceQuery }
