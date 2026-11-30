package db

import (
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// directTaskContextCTE is the current task plus exactly its explicitly related
// source tasks. It is deliberately non-recursive.
const directTaskContextCTE = `
context_tasks AS (
  SELECT t.id AS task_id, t.exploration_id
  FROM tasks t
  WHERE t.id=$1 AND t.deleted_at IS NULL
  UNION ALL
  SELECT source.id, source.exploration_id
  FROM task_relations relation
  JOIN tasks source ON source.id=relation.source_task_id AND source.deleted_at IS NULL
  WHERE relation.task_id=$1
)`

// scopeAssetsCTE builds the shared "scope_rows" and "scope_assets" CTEs; the
// latter holds the ids of every asset a task_scope row matches. It is the single
// definition of the task_scope→assets membership rules (company, root_domain,
// subdomain, ip/cidr, icp/app_icp).
//
// It used to be written as one JOIN on a big OR of per-kind predicates, which
// PostgreSQL could only run as a scan of the whole shared assets table. Each
// kind is now its own UNION branch of the form
//
//	SELECT a.id FROM assets a WHERE <asset expr> <op> ANY(ARRAY(<scope values of that kind>))
//
// scope_rows (the task's scope rows that pass scopeWhere, filtered once) feeds
// every branch through an uncorrelated sub-select (one InitPlan per branch), and
// the asset side is an indexed column or expression: idx_av2_company,
// idx_av2_root_domain, idx_av2_domain, idx_av2_try_inet_ip /
// idx_av2_try_inet_domain (GiST on try_inet(...)) and idx_av2_icp_norm /
// idx_av2_app_icp_norm. Each branch is therefore one index scan whatever the
// number of scope rows. The array form is deliberate: a per-scope-row join
// gets row estimates from default operator selectivities (0.5% of assets per
// ip/cidr probe), which inflates the plan cost past the JIT thresholds and
// costs far more in JIT compilation than in execution.
//
// "x op ANY(values)" is "EXISTS a scope row v with x op v": NULL values never
// match, exactly as in the join. ts.net >>= try_inet(a.ip) is written
// try_inet(a.ip) <<= net (its commutator) with net cast to inet, the type the
// operator already compared it as. UNION de-duplicates the ids, so the set is
// exactly the set the OR join produced.
//
// scopeFrom is the FROM clause that yields the candidate scope rows aliased ts
// (it may join context_tasks), scopeWhere an extra predicate on them ("TRUE" for
// none). ipLiteralDomains adds the "IP-literal domain inside an ip/cidr net"
// branch used by scopeTargetCTE.
func scopeAssetsCTE(scopeFrom, scopeWhere string, ipLiteralDomains bool) string {
	return scopeRowsCTE(scopeFrom, scopeWhere) + `,
scope_assets AS (` + scopeAssetBranches(ipLiteralDomains, `a.id`, `UNION`) + `
)`
}

// scopeRowsCTE is the "scope_rows" CTE of scopeAssetsCTE alone.
func scopeRowsCTE(scopeFrom, scopeWhere string) string {
	return `
scope_rows AS (
  SELECT ts.kind, ts.company_id, ts.domain, ts.net, ts.value
  FROM ` + scopeFrom + `
  WHERE ` + scopeWhere + `
)`
}

// scopeAssetBranches is the body of scope_assets: one index-driven branch per
// scope kind, each selecting cols from assets a, joined with setOp. "a.id" and
// UNION give the de-duplicated id set; a caller that aggregates its rows
// anyway (the surfaces summary) can select more columns with UNION ALL and
// skip the de-duplication.
func scopeAssetBranches(ipLiteralDomains bool, cols, setOp string) string {
	branch := func(assetExpr, op, scopeValue, kind string) string {
		return `
  SELECT ` + cols + ` FROM assets a
  WHERE ` + assetExpr + ` ` + op + ` ANY(ARRAY(SELECT ` + scopeValue + ` FROM scope_rows WHERE ` + kind + `))`
	}
	const ipKinds = `kind IN ('ip','cidr')`
	branches := []string{
		branch(`a.company_id`, `=`, `company_id`, `kind='company'`),
		branch(`a.root_domain`, `=`, `domain`, `kind='root_domain'`),
		branch(`a.domain`, `=`, `domain`, `kind='subdomain'`),
		branch(`try_inet(a.ip)`, `<<=`, `net::inet`, ipKinds),
	}
	if ipLiteralDomains {
		branches = append(branches, branch(`try_inet(a.domain)`, `<<=`, `net::inet`, ipKinds))
	}
	branches = append(branches,
		branch(`lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g'))`, `=`, `value`, `kind='icp'`),
		branch(`lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g'))`, `=`, `value`, `kind='icp'`),
	)
	return strings.Join(branches, `
  `+setOp)
}

// contextScopeFrom is the scope rows of the current task and its direct sources.
const contextScopeFrom = `task_scope ts JOIN context_tasks ctx ON ctx.task_id=ts.task_id`

var contextCoverageCTE = directTaskContextCTE + `,` +
	scopeAssetsCTE(contextScopeFrom, declaredScopeFilter, false) + `,
target AS (
  SELECT a.id, a.type,
         COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label
  FROM assets a
  WHERE a.id IN (SELECT id FROM scope_assets)
  UNION
  SELECT a.id, a.type,
         COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label
  FROM assets a
  JOIN exploration_anchors ea ON ea.asset_id=a.id
  JOIN exploration_nodes en ON en.id=ea.node_id AND en.kind='fact'
  JOIN context_tasks ctx ON ctx.exploration_id=en.exploration_id
),
tested AS (
  SELECT DISTINCT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id=ea.node_id AND en.kind='fact'
  JOIN context_tasks ctx ON ctx.exploration_id=en.exploration_id
)`

// scopeTargetCTE selects every asset that BELONGS to the current task's (and its
// direct source tasks') declared scope — membership, not literal value: a
// root_domain scope pulls in every subdomain / service / endpoint whose own
// root_domain column equals it; an ip/cidr scope pulls in assets whose ip OR
// IP-literal host falls inside the net. $1 is the task id. Unlike contextCoverageCTE
// it carries neither the fact-anchor union nor the tested set — it is pure "in
// declared scope", independent of what has already been touched. Used by the
// agent's list_assets so a query returns the task's relevant assets, not the
// whole shared store.
var scopeTargetCTE = `
context_tasks AS (
  SELECT t.id AS task_id
  FROM tasks t
  WHERE t.id=$1 AND t.deleted_at IS NULL
  UNION ALL
  SELECT source.id
  FROM task_relations relation
  JOIN tasks source ON source.id=relation.source_task_id AND source.deleted_at IS NULL
  WHERE relation.task_id=$1
),` + scopeAssetsCTE(contextScopeFrom, `TRUE`, true) + `,
target AS (
  SELECT id FROM scope_assets
)`

// ListTaskScopeWithSources returns the current task's scope followed by the
// scopes of its direct source tasks. TaskScope.TaskID preserves provenance.
func (s *AssetStore) ListTaskScopeWithSources(taskID int64) ([]TaskScope, error) {
	rows, err := s.db.Query(`WITH `+directTaskContextCTE+`
SELECT ts.id, ts.task_id, ts.kind, COALESCE(ts.company_id,0), COALESCE(c.name,''), COALESCE(ts.domain,''),
       COALESCE(ts.net::text,''), COALESCE(ts.value,''), ts.source, COALESCE(ts.reason,'')
FROM task_scope ts
JOIN context_tasks ctx ON ctx.task_id=ts.task_id
LEFT JOIN companies c ON c.id=ts.company_id
ORDER BY CASE WHEN ts.task_id=$1 THEN 0 ELSE 1 END, ts.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskScope{}
	for rows.Next() {
		var scope TaskScope
		var companyID int64
		if err := rows.Scan(&scope.ID, &scope.TaskID, &scope.Kind, &companyID, &scope.CompanyName, &scope.Domain, &scope.Net, &scope.Value, &scope.Source, &scope.Reason); err != nil {
			return nil, err
		}
		if companyID > 0 {
			scope.CompanyID = &companyID
		}
		out = append(out, scope)
	}
	return out, rows.Err()
}

// TaskCoverageWithSources computes one coverage view over the union of the
// current task and its direct sources: source scopes and fact-anchored assets
// extend the denominator, while fact anchors count as tested. Auto scope rows
// count only under a declared domain or IP root (declaredScopeFilter), and an intent anchor
// alone (insert_assets, asset_ids) no longer adds an asset. No row is copied.
func (s *AssetStore) TaskCoverageWithSources(taskID int64) (*Coverage, error) {
	cov := &Coverage{ByType: []CoverageByType{}}
	_ = s.db.QueryRow(`WITH `+directTaskContextCTE+`
SELECT count(*) FROM task_scope ts JOIN context_tasks ctx ON ctx.task_id=ts.task_id`, taskID).Scan(&cov.ScopeRows)
	rows, err := s.db.Query(`WITH `+contextCoverageCTE+`
SELECT target.type, count(*) AS total,
       count(*) FILTER (WHERE target.id IN (SELECT asset_id FROM tested)) AS tested
FROM target GROUP BY target.type ORDER BY target.type`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var byType CoverageByType
		if err := rows.Scan(&byType.Type, &byType.Total, &byType.Tested); err != nil {
			return nil, err
		}
		cov.ByType = append(cov.ByType, byType)
		cov.Denominator += byType.Total
		cov.Tested += byType.Tested
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if cov.Denominator > 0 {
		pct := float64(cov.Tested) / float64(cov.Denominator)
		cov.Pct = &pct
	}
	return cov, nil
}

// ListUntestedAssetsWithSources is the direct-source-aware backlog query used
// by inherited tasks. Source fact anchors remove assets from the backlog.
func (s *AssetStore) ListUntestedAssetsWithSources(taskID int64, typ string, limit, offset int) ([]CoverageAsset, int, error) {
	if limit <= 0 {
		limit = 10
	}
	if offset < 0 {
		offset = 0
	}
	typeFilter := ""
	args := []any{taskID}
	if typ != "" {
		typeFilter = " AND target.type = $2"
		args = append(args, typ)
	}
	var total int
	if err := s.db.QueryRow(`WITH `+contextCoverageCTE+`
SELECT count(*) FROM target WHERE target.id NOT IN (SELECT asset_id FROM tested)`+typeFilter, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	pageArgs := append(append([]any{}, args...), limit, offset)
	limitPosition := strconv.Itoa(len(args) + 1)
	offsetPosition := strconv.Itoa(len(args) + 2)
	rows, err := s.db.Query(`WITH `+contextCoverageCTE+`
SELECT target.id, target.type, target.label FROM target
WHERE target.id NOT IN (SELECT asset_id FROM tested)`+typeFilter+`
ORDER BY target.id LIMIT $`+limitPosition+` OFFSET $`+offsetPosition, pageArgs...)
	if err != nil {
		return nil, total, err
	}
	defer rows.Close()
	out := []CoverageAsset{}
	for rows.Next() {
		var asset CoverageAsset
		if err := rows.Scan(&asset.ID, &asset.Type, &asset.Label); err != nil {
			return nil, total, err
		}
		out = append(out, asset)
	}
	return out, total, rows.Err()
}

// hostCandidatesQuery lists the distinct raw host candidates of the assets that
// are attached to (assets.task_ids), anchored by (any node kind), or in scope for
// the current task or a direct source. is_url marks a url column value, whose
// host is extracted in Go (url.Parse(...).Hostname()); domain and ip values are
// hosts as-is. NULL and empty values are dropped here because they normalize to nothing.
// De-duplicating the raw strings in SQL is exact: normalization is a pure
// function of the raw value. $1 is the task id.
var hostCandidatesQuery = `WITH ` + directTaskContextCTE + `,` +
	scopeAssetsCTE(contextScopeFrom, `TRUE`, false) + `,
context_assets AS (
  SELECT a.id
  FROM assets a
  WHERE a.task_ids && ARRAY(SELECT task_id FROM context_tasks)
  UNION
  SELECT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id=ea.node_id
  JOIN context_tasks ctx ON ctx.exploration_id=en.exploration_id
  UNION
  SELECT id FROM scope_assets
)
SELECT DISTINCT v.is_url, v.val
FROM assets a
JOIN context_assets ctx ON ctx.id=a.id
CROSS JOIN LATERAL (VALUES (false, a.domain), (false, a.ip), (true, a.url)) AS v(is_url, val)
WHERE v.val IS NOT NULL AND v.val <> ''`

// taskHostSet resolves the normalized host set behind HostsByTaskWithSources
// and HostCountByTaskWithSources: trimmed, lower-cased domain and ip values plus
// the hostname of every parseable url.
func (s *AssetStore) taskHostSet(taskID int64) (map[string]struct{}, error) {
	rows, err := s.db.Query(hostCandidatesQuery, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	hosts := map[string]struct{}{}
	add := func(host string) {
		host = strings.TrimSpace(strings.ToLower(host))
		if host != "" {
			hosts[host] = struct{}{}
		}
	}
	for rows.Next() {
		var isURL bool
		var value string
		if err := rows.Scan(&isURL, &value); err != nil {
			return nil, err
		}
		if !isURL {
			add(value)
		} else if parsed, err := url.Parse(value); err == nil {
			add(parsed.Hostname())
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return hosts, nil
}

// HostsByTaskWithSources resolves exact HTTP host candidates from assets that
// are attached to, anchored by, or in scope for the current task or a direct
// source. Traffic remains global and is not copied. This read helper must not be
// used for destructive task cleanup; HostsByTask intentionally retains that
// narrower, task-owned behavior.
func (s *AssetStore) HostsByTaskWithSources(taskID int64) ([]string, error) {
	hosts, err := s.taskHostSet(taskID)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(hosts))
	for host := range hosts {
		out = append(out, host)
	}
	sort.Strings(out)
	return out, nil
}

// HostCountByTaskWithSources is len(HostsByTaskWithSources(taskID)) without
// building and sorting the list, for callers that only report the count.
func (s *AssetStore) HostCountByTaskWithSources(taskID int64) (int, error) {
	hosts, err := s.taskHostSet(taskID)
	if err != nil {
		return 0, err
	}
	return len(hosts), nil
}
