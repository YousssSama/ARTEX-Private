-- Indexes for the per-kind task_scope→assets match (scopeAssetsCTE in
-- db/task_assets_context.go). The coverage / host / list_assets queries used to
-- join assets to task_scope on one OR of per-kind predicates, which PostgreSQL
-- can only run as a scan of the whole shared assets table on every planner
-- round. They are now a UNION of one branch per scope kind, each starting from
-- the task's few scope rows and probing assets through an index:
--   company     -> idx_av2_company / idx_av2_company_type (existing)
--   root_domain -> idx_av2_root_domain (existing)
--   subdomain   -> idx_av2_domain (existing)
--   ip / cidr   -> idx_av2_try_inet_ip, idx_av2_try_inet_domain (GiST, inet_ops:
--                  "ts.net >>= try_inet(a.ip)" becomes an index probe; try_inet
--                  is IMMUTABLE STRICT, so it is usable in an index expression)
--   icp         -> idx_av2_icp_norm, idx_av2_app_icp_norm (the exact normalized
--                  expression the match compares with task_scope.value)
-- The icp expression indexes are not partial: the match compares
-- COALESCE(icp,'') so a NULL icp is a candidate for an empty value and a
-- predicate such as "icp IS NOT NULL" would not be implied by the query.
--
-- Plain CREATE INDEX: migrations run in a transaction at startup, before the
-- HTTP server listens. Very large installs can pre-build them online with
-- CREATE INDEX CONCURRENTLY IF NOT EXISTS before upgrading. schema.sql carries
-- the same idempotent definitions.

CREATE INDEX IF NOT EXISTS idx_av2_icp_norm
    ON assets ((lower(regexp_replace(COALESCE(icp,''), '[[:space:]]+', '', 'g'))));

CREATE INDEX IF NOT EXISTS idx_av2_app_icp_norm
    ON assets ((lower(regexp_replace(COALESCE(app_icp,''), '[[:space:]]+', '', 'g'))));

CREATE INDEX IF NOT EXISTS idx_av2_try_inet_ip
    ON assets USING GIST ((try_inet(ip)) inet_ops) WHERE ip IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_av2_try_inet_domain
    ON assets USING GIST ((try_inet(domain)) inet_ops) WHERE domain IS NOT NULL;
