---
name: hunt-web-cache
description: "Hunt Web Cache attacks — Web Cache Deception (trick a cache into storing a victim's authenticated response under a URL the attacker can fetch → steal PII/CSRF tokens/session data) and Web Cache Poisoning (get a harmful response cached under a normal URL via unkeyed inputs → mass stored-XSS/redirect/DoS to every user). Covers cache-key vs cache-rules mismatch, path-confusion/delimiter tricks (.css/.js suffix, %2F, ;, path params), unkeyed headers (X-Forwarded-Host/-Scheme/-Proto, X-Original-URL), unkeyed query params, fat-GET, cache-parameter cloaking, and framework/CDN internal caches (e.g. the 2025 Next.js cache chains). Co-owns smuggled-response caching with [[hunt-request-smuggling]] and host-header-driven poisoning with [[hunt-host-header]]. Use when responses show Cache-Control/Age/X-Cache/CF-Cache-Status or a CDN sits in front. High/Critical when it leaks authenticated data or poisons a shared resource."
sources: portswigger_research
report_count: 0
---

# HUNT-WEB-CACHE — Cache Deception & Poisoning

Two distinct bugs that share one root cause: the **cache key** (what the cache
uses to decide "same response") does not match what actually determines the
response. **Authorized testing only**: poisoning affects every user of a cached
resource, so test with your own markers on your own paths, keep the blast radius
minimal, and record any entry you poison so it can be purged.

> Sources: PortSwigger Research — *Web Cache Deception* and *Practical Web Cache
> Poisoning* (James Kettle) and the Web Security Academy cache topics; the *Top 10
> Web Hacking Techniques* 2024–2025 cache entries (incl. the 2025 Next.js
> internal-cache chain). Cited so the agent follows the maintained technique set.

## Why it beats scanners / duplicates
Both bugs depend on a *keying mismatch specific to this deployment's cache rules*,
which generic scanners rarely model, and a proven cache effect (a stored victim
response, or a poisoned shared entry) is concrete and hard to triage as a dup.

## Surface signals
```
Response headers: Cache-Control, Age, X-Cache[: HIT|MISS], CF-Cache-Status, X-Served-By, Vary
A CDN/edge in front (Cloudflare, Akamai, Fastly, CloudFront, Varnish, Next.js)
Static-looking extensions served by dynamic routes; path params; URL rewriting
```

---

## A. Web Cache Deception (WCD) — steal authenticated data
Goal: make the cache store a **victim's authenticated** response under a URL the
**attacker** can later fetch unauthenticated.

Probes (as an authenticated test user you own, then fetch the same URL logged-out
or from another session to see if your private data is served):
- **Static-suffix confusion**: request `/account`, then `/account/nonexistent.css`,
  `/account.css`, `/account.js`, `/account/foo.jpg` — if the origin maps it to the
  dynamic page but the cache keys/caches by extension, the private response gets
  cached. Confirm by fetching the exact URL without the session.
- **Delimiter / path confusion**: `;`, `%2F`, `%00`, `..%2F`, `/` vs `%2f`,
  trailing `/`, matrix params (`/account;x.css`) — the cache and origin split the
  path at different points.
- **Normalization mismatch**: `/Account`, `//account`, `/./account`,
  encoded segments the cache normalizes but the origin doesn't (or vice-versa).

**Proof bar**: a request *you make with no/other credentials* returns the victim
test account's private data from cache (`Age`/`X-Cache: HIT`). A single
`X-Cache: HIT` with no private data is not WCD.

---

## B. Web Cache Poisoning — attack every user
Goal: get a **harmful** response cached under a normal URL, served to all users.

Find an **unkeyed input** that still changes the response, then make the poisoned
response cacheable:
- **Unkeyed headers**: `X-Forwarded-Host`, `X-Forwarded-Scheme`/`-Proto`,
  `X-Host`, `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Server` — if one is
  reflected (into an absolute URL, a script src, a redirect) but excluded from the
  cache key, you can poison. (Host-driven variants → [[hunt-host-header]].)
- **Unkeyed query params / fat-GET**: a param excluded from the key that still
  reflects; a GET that also reads a body.
- **Cache-key cloaking / parameter cloaking**: exploit how the cache normalizes
  `?`/`&`/`;` and duplicate params to smuggle an unkeyed value.
- **Internal/framework caches**: the 2025 Next.js chain shows an *internal* cache
  (not just the CDN) can be poisoned via source-visible keying bugs — review
  framework cache behavior, not only the edge.
- **Smuggled-response caching**: pair with [[hunt-request-smuggling]] to force a
  poisoned entry.

**Proof bar**: an attacker-chosen payload (a canary redirect/host/`<script>` with a
unique marker) is served from cache to a **separate** request that did not send
the malicious input (`X-Cache: HIT`, `Age>0`). Prove persistence across a fresh
request, then stop and flag the entry for purge.

---

## Harm minimization
Poison only your own test paths / a benign canary; never ship a working XSS to a
widely-cached resource — a redirect/host canary with a unique id proves impact
without harming users. Note every poisoned URL in the report so the team purges it.

## Severity & reporting
- **Critical/High**: WCD leaking session tokens / PII, or poisoning that lands
  stored XSS/redirect on a widely-cached resource.
- **Medium**: a keying mismatch proven but only low-value data or a narrowly
  cached resource reached.
- Lead with the **cache key vs response-determinant mismatch** and the cached
  effect, with the exact URL/headers and the `X-Cache`/`Age` evidence — that
  specificity defeats a "duplicate" triage.

Hand-offs: poisoned XSS payload mechanics → [[hunt-xss]]; host-header reflection →
[[hunt-host-header]]; smuggled caching → [[hunt-request-smuggling]]; stolen
session → [[hunt-ato]].
