---
name: hunt-fresh-surface
description: "Target the freshly-changed attack surface to avoid the duplicate pile — bugs in new code are rarely already-reported. Finds and prioritizes what changed recently: new/changed JS bundles (hash/chunk diff, new source-map routes), newly added API endpoints and GraphQL schema fields, beta/feature-flagged functionality, recently registered subdomains and new hosts, changed robots/sitemap/openapi, fresh CSP/header rollouts, and version bumps that introduce new code paths. Not a vuln class — a recon/prioritization lens that feeds the other hunt-* skills a target list sorted by novelty instead of by what every scanner already crawled. Use at the start of a hunt and whenever recon surfaces a timestamp, changelog, release, or version signal. Pairs with [[hunt-source-leak]] (source maps / build artifacts) and [[bb-methodology]]."
sources: curated_methodology
report_count: 0
---

# HUNT-FRESH-SURFACE — Hunt What Just Changed

The duplicate problem restated: a public bug-bounty target has been crawled by
hundreds of researchers and every scanner on the market. The *old* surface is
picked clean and anything obvious there is already in the program's queue. The
edge you have is **time** — code shipped in the last days/weeks has had the fewest
eyes on it. This skill finds that fresh surface and hands it to the vuln-class
playbooks first. Authorized testing only; recon only touches in-scope assets.

## Operating principle
Sort every candidate target by **recency**, not by convenience. A new GraphQL
field added last week outranks the login form everyone already tested. Spend the
first probes of each class on the freshest surface.

## Freshness Signals (how to find what changed)

### 1. JavaScript bundles & source maps
- Diff bundle filenames/hashes against a prior crawl: `main.<hash>.js`,
  `app.<chunk>.js` — a changed hash means redeployed code. New chunk names mean
  new lazy-loaded features.
- Pull `.js.map` and look for **new** modules/routes/components vs last time
  (see [[hunt-source-leak]] for extraction). New React routes / API clients =
  new endpoints.
- `asset-manifest.json`, `build-info`, `__NEXT_DATA__`, webpack `runtime` chunk:
  route tables and build timestamps.

### 2. New API endpoints & GraphQL fields
- Compare the OpenAPI/Swagger doc, `/api` index, or GraphQL introspection against
  a prior snapshot — flag **added** paths, params, enum values, and types.
- GraphQL: diff the schema; a newly added mutation/field often ships before its
  authorization is hardened. (Deep testing → [[hunt-graphql]] / [[hunt-fintech-graphql]].)
- New query params on an existing endpoint (seen in the fresh JS) = untested input.

### 3. Beta / feature-flagged functionality
- Feature flags in JS (`flags`, `experiments`, `isEnabled('…')`), `?beta=1`,
  `/v2/`, `/next/`, `/preview/` paths, `X-Feature` headers. Flip/enable them and
  test the code behind the flag — it's newest and least-reviewed.

### 4. New hosts & subdomains
- Re-run passive sources (CT logs / crt.sh, DNS) and flag subdomains that appear
  **newly** vs a prior enumeration. New `staging`, `api-v2`, `new`, dated hosts.
- A newly-resolving host, or one whose tech/headers changed, is fresh surface.
  (Dangling/unclaimed → subdomain takeover; in-scope only.)

### 5. Config & policy changes
- Diff `robots.txt`, `sitemap.xml`, `security.txt`, `.well-known/*`, CSP and
  CORS headers, cookie flags. A newly-added disallow often names a new path; a
  loosened CORS/CSP is a fresh regression.

### 6. Version & changelog signals
- Build-identity banners, `/health`, release notes, changelog, dependency bumps,
  `Server`/`X-Powered-By` version changes. A version bump introduces new code
  paths and sometimes a freshly-introduced (n-day) bug before the fleet patches.

## Methodology
1. **Snapshot** the current surface (bundles+hashes, endpoint/GraphQL inventory,
   subdomains, headers) and, where available, compare against a prior record
   (ARTEX asset graph, or your own last crawl).
2. **Rank** candidates by recency: newest bundle/route/field/host first.
3. **Route** each fresh item to the matching hunt-* class and probe it before
   re-testing old surface.
4. **Note the freshness** in any finding ("endpoint added in the current build,
   not present in the prior deploy") — recency is itself an argument against a
   duplicate triage.

## Why this reduces duplicates
A finding on surface that didn't exist a week ago cannot have been reported a year
ago. Freshness won't guarantee uniqueness, but it systematically moves your probes
away from the picked-clean surface everyone else tested. Feed the ranked list into
[[bb-methodology]] and the per-class playbooks.
