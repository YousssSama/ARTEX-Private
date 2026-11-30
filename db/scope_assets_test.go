package db

import (
	"fmt"
	"math/rand"
	"net/url"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

// Reference copies of the task_scope→assets queries as they were before the
// per-kind UNION rewrite (one big OR join that PostgreSQL can only evaluate by
// scanning the shared assets table). They are frozen here so the equivalence
// tests below compare the rewritten queries against the original semantics.
const refDirectTaskContextCTE = `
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

const refDeclaredScopeFilter = `(ts.source <> 'auto' OR EXISTS (
    SELECT 1 FROM task_scope d
    WHERE d.task_id = ts.task_id AND d.source <> 'auto' AND (
         (d.kind IN ('root_domain','subdomain') AND ts.domain IS NOT NULL
          AND (ts.domain = d.domain OR right(ts.domain, length(d.domain)+1) = '.' || d.domain))
      OR (d.kind IN ('ip','cidr') AND ts.net IS NOT NULL AND ts.net <<= d.net)
    )
  ))`

const refContextCoverageCTE = refDirectTaskContextCTE + `,
target AS (
  SELECT DISTINCT a.id, a.type,
         COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label
  FROM assets a
  JOIN task_scope ts ON (
       (ts.kind='company'     AND a.company_id = ts.company_id)
    OR (ts.kind='root_domain' AND a.root_domain = ts.domain)
    OR (ts.kind='subdomain'   AND a.domain = ts.domain)
    OR (ts.kind IN ('ip','cidr') AND ts.net >>= try_inet(a.ip))
    OR (ts.kind='icp' AND (
         lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g')) = ts.value
         OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g')) = ts.value
       ))
  )
  JOIN context_tasks ctx ON ctx.task_id=ts.task_id
  WHERE ` + refDeclaredScopeFilter + `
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

const refScopeTargetCTE = `
context_tasks AS (
  SELECT t.id AS task_id
  FROM tasks t
  WHERE t.id=$1 AND t.deleted_at IS NULL
  UNION ALL
  SELECT source.id
  FROM task_relations relation
  JOIN tasks source ON source.id=relation.source_task_id AND source.deleted_at IS NULL
  WHERE relation.task_id=$1
),
target AS (
  SELECT DISTINCT a.id
  FROM assets a
  JOIN task_scope ts ON (
       (ts.kind='company'     AND a.company_id = ts.company_id)
    OR (ts.kind='root_domain' AND a.root_domain = ts.domain)
    OR (ts.kind='subdomain'   AND a.domain = ts.domain)
    OR (ts.kind IN ('ip','cidr') AND (ts.net >>= try_inet(a.ip) OR ts.net >>= try_inet(a.domain)))
    OR (ts.kind='icp' AND (
         lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g')) = ts.value
         OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g')) = ts.value
       ))
  )
  JOIN context_tasks ctx ON ctx.task_id=ts.task_id
)`

const refCovTargetCTE = `
target AS (
  SELECT DISTINCT a.id, a.type,
         COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label
  FROM assets a
  JOIN task_scope ts ON ts.task_id = $1 AND (
       (ts.kind='company'     AND a.company_id = ts.company_id)
    OR (ts.kind='root_domain' AND a.root_domain = ts.domain)
    OR (ts.kind='subdomain'   AND a.domain = ts.domain)
    OR (ts.kind IN ('ip','cidr') AND ts.net >>= try_inet(a.ip))
    OR (ts.kind='icp' AND (
         lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g')) = ts.value
         OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g')) = ts.value
       ))
  ) AND ` + refDeclaredScopeFilter + `
),
tested AS (
  SELECT DISTINCT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id = ea.node_id
  WHERE en.exploration_id = $2 AND en.kind = 'fact'
)`

const refHostsQuery = `WITH ` + refDirectTaskContextCTE + `,
context_assets AS (
  SELECT DISTINCT a.id
  FROM assets a
  WHERE EXISTS (SELECT 1 FROM context_tasks ctx WHERE ctx.task_id=ANY(a.task_ids))
  UNION
  SELECT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id=ea.node_id
  JOIN context_tasks ctx ON ctx.exploration_id=en.exploration_id
  UNION
  SELECT DISTINCT a.id
  FROM assets a
  JOIN task_scope ts ON (
       (ts.kind='company'     AND a.company_id=ts.company_id)
    OR (ts.kind='root_domain' AND a.root_domain=ts.domain)
    OR (ts.kind='subdomain'   AND a.domain=ts.domain)
    OR (ts.kind IN ('ip','cidr') AND ts.net >>= try_inet(a.ip))
    OR (ts.kind='icp' AND (
         lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g')) = ts.value
         OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g')) = ts.value
       ))
  )
  JOIN context_tasks ctx ON ctx.task_id=ts.task_id
)
SELECT COALESCE(a.domain,''), COALESCE(a.ip,''), COALESCE(a.url,'')
FROM assets a JOIN context_assets ctx ON ctx.id=a.id`

const (
	refCoverageQuery = `WITH ` + refContextCoverageCTE + `
SELECT target.type, count(*) AS total,
       count(*) FILTER (WHERE target.id IN (SELECT asset_id FROM tested)) AS tested
FROM target GROUP BY target.type ORDER BY target.type`
	refUntestedQuery = `WITH ` + refContextCoverageCTE + `
SELECT target.id, target.type, target.label FROM target
WHERE target.id NOT IN (SELECT asset_id FROM tested) ORDER BY target.id`
	refScopeTargetQuery    = `WITH ` + refScopeTargetCTE + ` SELECT id FROM target ORDER BY id`
	refLegacyCoverageQuery = `WITH ` + refCovTargetCTE + `
SELECT t.type, count(*) AS total,
       count(*) FILTER (WHERE t.id IN (SELECT asset_id FROM tested)) AS tested
FROM target t GROUP BY t.type ORDER BY t.type`
	refLegacyUntestedQuery = `WITH ` + refCovTargetCTE + `
SELECT t.id, t.type, t.label FROM target t
WHERE t.id NOT IN (SELECT asset_id FROM tested) ORDER BY t.id`
)

// Current (rewritten) query texts, for EXPLAIN and timing side by side.
func newCoverageQuery() string {
	return `WITH ` + contextCoverageCTE + `
SELECT target.type, count(*) AS total,
       count(*) FILTER (WHERE target.id IN (SELECT asset_id FROM tested)) AS tested
FROM target GROUP BY target.type ORDER BY target.type`
}

func newScopeTargetQuery() string {
	return `WITH ` + scopeTargetCTE + ` SELECT id FROM target ORDER BY id`
}

type scopeFixture struct {
	current, source, grand *Task
	others                 []*Task
}

func (f scopeFixture) tasks() []*Task {
	return append([]*Task{f.current, f.source, f.grand}, f.others...)
}

// seedScopeFixture fills a scratch database with n assets spread over companies,
// root domains, subdomains, IPs (v4, v6, invalid), IP-literal domains, ICP
// strings with whitespace/case noise and URLs in every shape the host
// normalization has to cope with, plus task_scope rows of every kind and source
// (perKind rows per kind for each of current/source, the same as noise on other
// tasks) and fact/intent anchors. spread scales the company / root domain / ICP
// pools: 1 makes the scope cover a large share of a small store (dense overlap
// for equivalence checks), 10 a production-like small share of a large shared
// store. Deterministic for a given seed.
func seedScopeFixture(t *testing.T, d *DB, n, perKind, spread int, seed int64) scopeFixture {
	t.Helper()
	rng := rand.New(rand.NewSource(seed))
	const null = "<null>"
	var fx scopeFixture
	var err error
	if fx.grand, err = d.CreateTask("scope grand", "g", nil, 0, 0); err != nil {
		t.Fatal(err)
	}
	if fx.source, err = d.CreateTaskWithOptions("scope source", "g", TaskCreateOptions{SourceTaskIDs: []int64{fx.grand.ID}}); err != nil {
		t.Fatal(err)
	}
	if fx.current, err = d.CreateTaskWithOptions("scope current", "g", TaskCreateOptions{SourceTaskIDs: []int64{fx.source.ID}}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		other, err := d.CreateTask(fmt.Sprintf("scope other %d", i), "g", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		fx.others = append(fx.others, other)
	}

	companies := make([]int64, 20*spread)
	for i := range companies {
		if err := d.QueryRow(`INSERT INTO companies(name, nkey) VALUES ($1,$1) RETURNING id`,
			fmt.Sprintf("scopefx-%d-%d", seed, i)).Scan(&companies[i]); err != nil {
			t.Fatal(err)
		}
	}
	roots := make([]string, 300*spread)
	for i := range roots {
		roots[i] = fmt.Sprintf("r%03d.example", i)
	}
	roots = append(roots, "R007.Example", "r1.r002.example")
	icps := make([]string, 60*spread*spread/2+60)
	for i := range icps {
		icps[i] = fmt.Sprintf("ICP-%04d", i)
	}
	icpVariant := func() string {
		switch rng.Intn(10) {
		case 0, 1, 2, 3, 4:
			return null
		case 5:
			return ""
		case 6:
			return "  " + strings.ToLower(icps[rng.Intn(len(icps))]) + "\t"
		case 7:
			s := icps[rng.Intn(len(icps))]
			return s[:3] + " \n " + s[3:]
		default:
			return icps[rng.Intn(len(icps))]
		}
	}
	usedIP := map[string]bool{}
	randV4 := func() string {
		for {
			ip := fmt.Sprintf("10.%d.%d.%d", rng.Intn(64), rng.Intn(256), rng.Intn(256))
			if !usedIP[ip] {
				usedIP[ip] = true
				return ip
			}
		}
	}
	var poolIPs []string
	pickIP := func() string {
		if len(poolIPs) == 0 || rng.Intn(4) == 0 {
			ip := randV4()
			poolIPs = append(poolIPs, ip)
			return ip
		}
		return poolIPs[rng.Intn(len(poolIPs))]
	}
	var subdomains []string
	randCase := func(s string) string {
		if rng.Intn(8) == 0 {
			return strings.ToUpper(s[:1]) + s[1:]
		}
		return s
	}
	host := func() string {
		switch rng.Intn(6) {
		case 0:
			return pickIP()
		case 1:
			return roots[rng.Intn(len(roots))]
		default:
			if len(subdomains) == 0 {
				return roots[0]
			}
			return randCase(subdomains[rng.Intn(len(subdomains))])
		}
	}
	urlFor := func(i int) string {
		h := host()
		switch rng.Intn(12) {
		case 0:
			return fmt.Sprintf("http://%s:8080/p%d", h, i)
		case 1:
			return fmt.Sprintf("http://user:pw@%s/p%d", h, i)
		case 2:
			return fmt.Sprintf("%s/p%d", h, i) // no scheme → empty Hostname
		case 3:
			return fmt.Sprintf("//%s:81/p%d", h, i)
		case 4:
			return fmt.Sprintf("http://[2001:db8::%x]:443/p%d", rng.Intn(50), i)
		case 5:
			return fmt.Sprintf("HTTPS://%s/p%d", strings.ToUpper(h), i)
		case 6:
			return fmt.Sprintf(" https://%s/p%d", h, i) // parse error
		case 7:
			return fmt.Sprintf("https://%s:bad/p%d", h, i) // invalid port → parse error
		default:
			return fmt.Sprintf("https://%s/p%d", h, i)
		}
	}

	cols := make([][]string, 11)
	var companyCol []int64
	rootUsed := map[string]bool{}
	for i := 0; i < n; i++ {
		typ, domain, root, ip, icp, appICP, appName, rawURL, svcType, method := "", null, null, null, icpVariant(), null, null, null, null, null
		r := roots[rng.Intn(len(roots))]
		switch p := rng.Intn(100); {
		case p < 5:
			typ = "root_domain"
			domain = fmt.Sprintf("rd%d.example", i)
			if !rootUsed[r] {
				rootUsed[r] = true
				domain = r
			}
			root = domain
		case p < 40:
			typ = "subdomain"
			domain = fmt.Sprintf("s%d.%s", i, r)
			subdomains = append(subdomains, domain)
			if rng.Intn(20) > 0 {
				root = r
			}
			if rng.Intn(3) == 0 {
				ip = pickIP()
			}
		case p < 55:
			typ = "ip"
			switch rng.Intn(20) {
			case 0:
				ip = fmt.Sprintf("2001:db8::%x", i)
			case 1:
				ip = fmt.Sprintf("bad-ip-%d", i)
			case 2:
				ip = fmt.Sprintf("10.250.%d.%d:80", i/256%256, i%256)
			default:
				ip = randV4()
			}
		case p < 80:
			typ = "service"
			svcType = "http"
			rawURL = urlFor(i)
			switch rng.Intn(4) {
			case 0:
				domain = pickIP() // IP-literal domain
			case 1:
				domain = host()
			}
			if rng.Intn(2) == 0 {
				ip = pickIP()
			}
			if rng.Intn(2) == 0 {
				root = r
			}
		case p < 95:
			typ = "endpoint"
			rawURL = urlFor(i)
			method = "GET"
			if rng.Intn(2) == 0 {
				root = r
			}
		default:
			typ = "app"
			appName = fmt.Sprintf("app-%d", i)
			appICP = icpVariant()
			icp = null
		}
		var company int64
		if rng.Intn(10) < 7 {
			company = companies[rng.Intn(len(companies))]
		}
		var taskIDs []string
		for _, task := range fx.tasks() {
			if rng.Intn(40) == 0 {
				taskIDs = append(taskIDs, fmt.Sprint(task.ID))
			}
		}
		companyCol = append(companyCol, company)
		for c, v := range []string{typ, "{" + strings.Join(taskIDs, ",") + "}", domain, root, ip, icp, appICP, appName, rawURL, svcType, method} {
			cols[c] = append(cols[c], v)
		}
	}
	for start := 0; start < n; start += 10000 {
		end := min(start+10000, n)
		args := []any{companyCol[start:end]}
		for _, c := range cols {
			args = append(args, c[start:end])
		}
		if _, err := d.Exec(`
INSERT INTO assets(type, company_id, task_ids, domain, root_domain, ip, icp, app_icp, app_name, url, service_type, method)
SELECT t, NULLIF(c,0), tids::bigint[], NULLIF(dm,'<null>'), NULLIF(rd,'<null>'), NULLIF(ip,'<null>'),
       NULLIF(icp,'<null>'), NULLIF(aicp,'<null>'), NULLIF(an,'<null>'), NULLIF(u,'<null>'),
       NULLIF(st,'<null>'), NULLIF(m,'<null>')
FROM unnest($1::bigint[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::text[], $11::text[], $12::text[])
     AS u(c, t, tids, dm, rd, ip, icp, aicp, an, u, st, m)`, args...); err != nil {
			t.Fatal(err)
		}
	}

	sources := []string{"auto", "agent", "manual"}
	addScope := func(taskID int64, kind string, companyID any, domain, net, value any) {
		if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, company_id, domain, net, value, source)
VALUES ($1,$2,$3,$4,$5::cidr,$6,$7) ON CONFLICT DO NOTHING`,
			taskID, kind, companyID, domain, net, value, sources[rng.Intn(len(sources))]); err != nil {
			t.Fatal(err)
		}
	}
	for _, task := range fx.tasks() {
		k := perKind
		if task == fx.grand {
			k = perKind / 4
		}
		for i := 0; i < k; i++ {
			if i < 3 { // a company scope covers a lot: keep it to a few per task
				addScope(task.ID, "company", companies[rng.Intn(len(companies))], nil, nil, nil)
			}
			addScope(task.ID, "root_domain", nil, roots[rng.Intn(len(roots))], nil, nil)
			sub := fmt.Sprintf("missing%d.example", i)
			if len(subdomains) > 0 && rng.Intn(5) > 0 {
				sub = subdomains[rng.Intn(len(subdomains))]
			}
			addScope(task.ID, "subdomain", nil, sub, nil, nil)
			ip := pickIP() + "/32"
			if rng.Intn(10) == 0 {
				ip = fmt.Sprintf("2001:db8::%x/128", rng.Intn(64))
			}
			addScope(task.ID, "ip", nil, nil, ip, nil)
			cidr := fmt.Sprintf("10.%d.%d.0/24", rng.Intn(64), rng.Intn(256))
			if rng.Intn(25) == 0 {
				cidr = fmt.Sprintf("10.%d.0.0/16", rng.Intn(64))
			}
			addScope(task.ID, "cidr", nil, nil, cidr, nil)
			icp := strings.ToLower(icps[rng.Intn(len(icps))])
			if rng.Intn(10) == 0 {
				icp = icps[rng.Intn(len(icps))] // not normalized: never matches
			}
			addScope(task.ID, "icp", nil, nil, nil, icp)
			addScope(task.ID, "keyword", nil, nil, nil, fmt.Sprintf("kw%d", rng.Intn(1000)))
		}
		// Auto rows under (and outside) declared roots exercise declaredScopeFilter.
		for i := 0; i < perKind/10+1; i++ {
			r := roots[rng.Intn(len(roots))]
			if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, domain, source) VALUES ($1,'root_domain',$2,'manual'),($1,'subdomain',$3,'auto') ON CONFLICT DO NOTHING`,
				task.ID, r, fmt.Sprintf("s%d.%s", rng.Intn(n+1), r)); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Anchors: fact nodes (count as tested and extend the coverage target) and
	// intent nodes (only HostsByTaskWithSources looks at them).
	var minID, maxID int64
	if err := d.QueryRow(`SELECT min(id), max(id) FROM assets`).Scan(&minID, &maxID); err != nil {
		t.Fatal(err)
	}
	for _, task := range fx.tasks() {
		for _, kind := range [][2]string{{"fact", "confirmed"}, {"fact", "dismissed"}, {"intent", "done"}} {
			var node int64
			if err := d.QueryRow(`INSERT INTO exploration_nodes(exploration_id, kind, state) VALUES ($1,$2,$3) RETURNING id`,
				task.ExplorationID, kind[0], kind[1]).Scan(&node); err != nil {
				t.Fatal(err)
			}
			ids := make([]int64, 0, n/100+1)
			for i := 0; i < n/100+1; i++ {
				ids = append(ids, minID+rng.Int63n(maxID-minID+1))
			}
			if _, err := d.Exec(`INSERT INTO exploration_anchors(node_id, asset_id) SELECT $1, unnest($2::bigint[]) ON CONFLICT DO NOTHING`, node, ids); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := d.Exec(`ANALYZE`); err != nil {
		t.Fatal(err)
	}
	return fx
}

func scanCoverageRows(t *testing.T, d *DB, q string, args ...any) []CoverageByType {
	t.Helper()
	rows, err := d.Query(q, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := []CoverageByType{}
	for rows.Next() {
		var bt CoverageByType
		if err := rows.Scan(&bt.Type, &bt.Total, &bt.Tested); err != nil {
			t.Fatal(err)
		}
		out = append(out, bt)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func scanCoverageAssets(t *testing.T, d *DB, q string, args ...any) []CoverageAsset {
	t.Helper()
	rows, err := d.Query(q, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := []CoverageAsset{}
	for rows.Next() {
		var a CoverageAsset
		if err := rows.Scan(&a.ID, &a.Type, &a.Label); err != nil {
			t.Fatal(err)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func scanIDs(t *testing.T, d *DB, q string, args ...any) []int64 {
	t.Helper()
	rows, err := d.Query(q, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		out = append(out, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// refHosts is the original HostsByTaskWithSources: reference query + the Go
// normalization exactly as it was written.
func refHosts(t *testing.T, d *DB, taskID int64) []string {
	t.Helper()
	rows, err := d.Query(refHostsQuery, taskID)
	if err != nil {
		t.Fatal(err)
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
		var domain, ip, rawURL string
		if err := rows.Scan(&domain, &ip, &rawURL); err != nil {
			t.Fatal(err)
		}
		add(domain)
		add(ip)
		if parsed, err := url.Parse(rawURL); err == nil {
			add(parsed.Hostname())
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, len(hosts))
	for host := range hosts {
		out = append(out, host)
	}
	sort.Strings(out)
	return out
}

func assertScopeQueriesEquivalent(t *testing.T, d *DB, tasks []*Task) {
	t.Helper()
	assets := d.Assets()
	for _, task := range tasks {
		label := fmt.Sprintf("task %d", task.ID)

		wantByType := scanCoverageRows(t, d, refCoverageQuery, task.ID)
		cov, err := assets.TaskCoverageWithSources(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(cov.ByType, wantByType) {
			t.Fatalf("%s coverage by type: got %+v want %+v", label, cov.ByType, wantByType)
		}

		wantUntested := scanCoverageAssets(t, d, refUntestedQuery, task.ID)
		gotUntested, total, err := assets.ListUntestedAssetsWithSources(task.ID, "", 1<<30, 0)
		if err != nil {
			t.Fatal(err)
		}
		if total != len(wantUntested) || !reflect.DeepEqual(gotUntested, wantUntested) {
			t.Fatalf("%s untested: got %d/%d rows, want %d", label, len(gotUntested), total, len(wantUntested))
		}
		page, _, err := assets.ListUntestedAssetsWithSources(task.ID, "", 7, 3)
		if err != nil {
			t.Fatal(err)
		}
		if want := wantUntested[min(3, len(wantUntested)):min(10, len(wantUntested))]; !reflect.DeepEqual(page, want) {
			t.Fatalf("%s untested page: got %+v want %+v", label, page, want)
		}
		for _, typ := range []string{"subdomain", "service", "app"} {
			var want []CoverageAsset
			for _, a := range wantUntested {
				if a.Type == typ {
					want = append(want, a)
				}
			}
			got, total, err := assets.ListUntestedAssetsWithSources(task.ID, typ, 1<<30, 0)
			if err != nil {
				t.Fatal(err)
			}
			if total != len(want) || len(got) != len(want) || (len(want) > 0 && !reflect.DeepEqual(got, want)) {
				t.Fatalf("%s untested %s: got %d/%d want %d", label, typ, len(got), total, len(want))
			}
		}

		wantHosts := refHosts(t, d, task.ID)
		gotHosts, err := assets.HostsByTaskWithSources(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(gotHosts, wantHosts) {
			t.Fatalf("%s hosts: got %d want %d", label, len(gotHosts), len(wantHosts))
		}
		hostCount, err := assets.HostCountByTaskWithSources(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		if hostCount != len(wantHosts) {
			t.Fatalf("%s host count: got %d want %d", label, hostCount, len(wantHosts))
		}

		wantTarget := scanIDs(t, d, refScopeTargetQuery, task.ID)
		if got := scanIDs(t, d, newScopeTargetQuery(), task.ID); !reflect.DeepEqual(got, wantTarget) {
			t.Fatalf("%s scope target: got %d ids want %d", label, len(got), len(wantTarget))
		}

		wantLegacy := scanCoverageRows(t, d, refLegacyCoverageQuery, task.ID, task.ExplorationID)
		legacy, err := assets.TaskCoverage(task.ID, task.ExplorationID)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(legacy.ByType, wantLegacy) {
			t.Fatalf("%s legacy coverage: got %+v want %+v", label, legacy.ByType, wantLegacy)
		}
		wantLegacyUntested := scanCoverageAssets(t, d, refLegacyUntestedQuery, task.ID, task.ExplorationID)
		gotLegacyUntested, legacyTotal, err := assets.ListUntestedAssets(task.ID, task.ExplorationID, "", 1<<30, 0)
		if err != nil {
			t.Fatal(err)
		}
		if legacyTotal != len(wantLegacyUntested) || !reflect.DeepEqual(gotLegacyUntested, wantLegacyUntested) {
			t.Fatalf("%s legacy untested: got %d/%d want %d", label, len(gotLegacyUntested), legacyTotal, len(wantLegacyUntested))
		}
		t.Logf("%s: denominator=%d tested=%d untested=%d hosts=%d scope_target=%d legacy_denominator=%d",
			label, cov.Denominator, cov.Tested, total, hostCount, len(wantTarget), legacy.Denominator)
	}
}

// TestScopeAssetQueriesEquivalence compares the rewritten (per-kind UNION)
// task_scope→assets queries with frozen copies of the original OR-join queries
// on randomized data covering every scope kind and source.
func TestScopeAssetQueriesEquivalence(t *testing.T) {
	for _, seed := range []int64{1, 2, 3} {
		t.Run(fmt.Sprint("seed", seed), func(t *testing.T) {
			d, err := Open(scratchDSN(t, fmt.Sprint("scope_eq", seed)))
			if err != nil {
				SkipPGUnavailable(t, err)
			}
			t.Cleanup(func() { d.Close() })
			fx := seedScopeFixture(t, d, 3000, 40, 1, seed)
			assertScopeQueriesEquivalent(t, d, append(fx.tasks(), &Task{ID: -1}))
		})
	}
}

func medianDuration(runs int, f func()) time.Duration {
	ds := make([]time.Duration, runs)
	for i := range ds {
		start := time.Now()
		f()
		ds[i] = time.Since(start)
	}
	sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
	return ds[runs/2]
}

func explainPlan(t *testing.T, d *DB, q string, args ...any) string {
	t.Helper()
	rows, err := d.Query(`EXPLAIN (ANALYZE, BUFFERS) `+q, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var b strings.Builder
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

// TestScopeAssetQueriesPerf seeds a production-shaped store (50k assets, ~200
// task_scope rows per kind across the task and its source) and times the
// planner-hot queries against the frozen original SQL, checking equivalence on
// the same data, three ways: the original SQL on the pre-0024 schema
// (baseline), the original SQL with the 0024 indexes, and the rewritten
// queries. EXPLAIN (ANALYZE, BUFFERS) of each is logged with -v when
// ARTEX_SCOPE_EXPLAIN=1. The production-shaped 50k store runs with
// ARTEX_SCOPE_PERF=1; by default it is 5k assets, and 2k with -short.
func TestScopeAssetQueriesPerf(t *testing.T) {
	// The full 50k-asset store takes minutes (the baseline OR join is the slow
	// part), so it is opt-in; the default run keeps the same shape at 5k assets.
	n, perKind := 5000, 30
	switch {
	case os.Getenv("ARTEX_SCOPE_PERF") == "1":
		n, perKind = 50000, 100
	case testing.Short():
		n, perKind = 2000, 20
	}
	d, err := Open(scratchDSN(t, "scope_perf"))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	fx := seedScopeFixture(t, d, n, perKind, 10, 42)
	assets := d.Assets()
	id := fx.current.ID
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	const runs = 3
	exp := fx.current.ExplorationID
	type bench struct {
		name     string
		old, now func()
	}
	benches := []bench{
		{"TaskCoverageWithSources",
			func() { scanCoverageRows(t, d, refCoverageQuery, id) },
			func() { _, err := assets.TaskCoverageWithSources(id); must(err) }},
		{"ListUntestedAssetsWithSources (count + page 10)",
			func() {
				scanIDs(t, d, `WITH `+refContextCoverageCTE+` SELECT count(*) FROM target WHERE target.id NOT IN (SELECT asset_id FROM tested)`, id)
				scanCoverageAssets(t, d, refUntestedQuery+` LIMIT 10`, id)
			},
			func() { _, _, err := assets.ListUntestedAssetsWithSources(id, "", 10, 0); must(err) }},
		{"HostsByTaskWithSources",
			func() { refHosts(t, d, id) },
			func() { _, err := assets.HostsByTaskWithSources(id); must(err) }},
		{"HostCountByTaskWithSources (old: len(hosts))",
			func() { _ = len(refHosts(t, d, id)) },
			func() { _, err := assets.HostCountByTaskWithSources(id); must(err) }},
		{"scopeTargetCTE (SELECT id FROM target)",
			func() { scanIDs(t, d, refScopeTargetQuery, id) },
			func() { scanIDs(t, d, newScopeTargetQuery(), id) }},
		{"TaskCoverage (legacy covTargetCTE)",
			func() { scanCoverageRows(t, d, refLegacyCoverageQuery, id, exp) },
			func() { _, err := assets.TaskCoverage(id, exp); must(err) }},
	}
	explain := os.Getenv("ARTEX_SCOPE_EXPLAIN") == "1"
	explainAll := func(label string, coverage, hosts, target string) {
		if !explain {
			return
		}
		t.Logf("EXPLAIN coverage %s:\n%s", label, explainPlan(t, d, coverage, id))
		t.Logf("EXPLAIN hosts %s:\n%s", label, explainPlan(t, d, hosts, id))
		t.Logf("EXPLAIN scopeTarget %s:\n%s", label, explainPlan(t, d, target, id))
	}
	withIdx := make([][2]time.Duration, len(benches))
	for i, b := range benches {
		withIdx[i] = [2]time.Duration{medianDuration(runs, b.old), medianDuration(runs, b.now)}
	}
	explainAll("NEW", newCoverageQuery(), hostCandidatesQuery, newScopeTargetQuery())
	explainAll("OLD SQL + 0024 indexes", refCoverageQuery, refHostsQuery, refScopeTargetQuery)

	// Baseline: the original SQL on the schema before migration 0024.
	if _, err := d.Exec(`DROP INDEX idx_av2_icp_norm, idx_av2_app_icp_norm, idx_av2_try_inet_ip, idx_av2_try_inet_domain`); err != nil {
		t.Fatal(err)
	}
	baseline := make([]time.Duration, len(benches))
	for i, b := range benches {
		baseline[i] = medianDuration(runs, b.old)
	}
	explainAll("BASELINE (old SQL, no 0024 indexes)", refCoverageQuery, refHostsQuery, refScopeTargetQuery)

	t.Logf("%d assets, task_scope rows=%d, median of %d runs", n, scanIDs(t, d, `SELECT count(*) FROM task_scope`)[0], runs)
	t.Logf("%-50s %-12s %-12s %-12s %s", "query", "baseline", "old+0024", "new", "baseline/new")
	for i, b := range benches {
		t.Logf("%-50s %-12v %-12v %-12v x%.1f", b.name, baseline[i].Round(time.Microsecond*100), withIdx[i][0].Round(time.Microsecond*100),
			withIdx[i][1].Round(time.Microsecond*100), float64(baseline[i])/float64(withIdx[i][1]))
	}
	assertScopeQueriesEquivalent(t, d, []*Task{fx.current})
}
