---
name: hunt-request-smuggling
description: "Hunt HTTP Request Smuggling / desync — front-end and back-end disagree on where one request ends, so an attacker prefixes bytes onto the next user's request. Covers classic CL.TE / TE.CL / TE.TE (Content-Length vs Transfer-Encoding disagreement), CL.0 and the 2025 0.CL variant, client-side desync (CSD), HTTP/2 downgrade smuggling and H2.CL/H2.TE, and the connection-level attacks behind the 2025 'HTTP/1.1 must die' research. Impact: request hijacking, credential/session theft from other users, cache poisoning, bypassing front-end auth/WAF, and mass-ATO. Co-owns cache effects with [[hunt-web-cache]]. Use when traffic traverses a proxy/CDN/load-balancer chain (almost always true on real targets) and especially on HTTP/1.1 upstream hops. Critical when it steals other users' requests or poisons a shared cache."
sources: portswigger_research
report_count: 0
---

# HUNT-REQUEST-SMUGGLING — HTTP Desync

A front-end (CDN/proxy/LB) and a back-end server parse the boundary of an HTTP
request differently. The attacker smuggles trailing bytes that the back-end
treats as the start of the **next** connection's request — often another user's.
This is one of the highest-impact web classes and generic scanners catch only the
textbook cases. **Authorized testing only**: desync affects other users' traffic,
so test with your own markers, keep probes minimal, and never run it at volume on
a shared production path without explicit permission.

> Sources: PortSwigger Research — *HTTP Desync Attacks* and *HTTP/1.1 must die*
> (James Kettle), the *Top 10 Web Hacking Techniques* 2024–2025 desync entries,
> and Burp Suite's HTTP Request Smuggler methodology. Cited so the agent can
> follow the current, maintained technique set rather than a stale recipe.

## Why it beats scanners / duplicates
The vulnerable condition is a *parser disagreement between two hops*, not a
payload in one request — so a single-request scanner mostly misses it, and a
proven desync (with a captured cross-request effect) is rarely a duplicate.

## Preconditions / surface signals
```
Any request path through a CDN / reverse proxy / load balancer / API gateway
HTTP/1.1 on an upstream hop (even if the edge speaks HTTP/2 — downgrade matters)
Connection reuse / keep-alive to the back-end
Headers hinting a chain: Via, X-Forwarded-*, CF-RAY, X-Cache, Server mismatch edge vs origin
```

## Detection discipline (timing-based, non-destructive first)
Use the **timing technique** to find the disagreement without poisoning other
users, then confirm with a self-contained differential. Re-run every positive
twice — a one-off delay is noise, not a desync.

- **CL.TE / TE.CL**: send both `Content-Length` and `Transfer-Encoding: chunked`
  with a body crafted so one hop waits for more bytes → a measurable, repeatable
  delay gated on the disagreement (Burp's "timeout" probe). A 0-delay control
  first.
- **TE.TE** (obfuscated TE): the two hops disagree on whether a *malformed*
  `Transfer-Encoding` header counts. Obfuscations: `Transfer-Encoding : chunked`,
  `Transfer-Encoding: xchunked`, tab/space/`\x0b` before the value, duplicated TE
  headers, `Transfer-Encoding\n: chunked`.
- **CL.0 / 0.CL**: the back-end (CL.0) or the front-end (0.CL, surfaced in 2025)
  ignores the body entirely on certain endpoints (often static or redirecting),
  so a second request smuggled in the body is parsed standalone.
- **HTTP/2 downgrade / H2.CL / H2.TE**: the edge speaks HTTP/2 but rewrites to
  HTTP/1.1 upstream, re-introducing CL/TE ambiguity; inject via H2 pseudo-headers
  or an embedded `\r\n` in a header value that survives downgrade.
- **Client-side desync (CSD)**: the browser itself can be made to poison its own
  connection to a vulnerable server (no front-end needed) → a 0-click same-site
  attack delivered from attacker.com.

## Confirmation (the proof bar)
A desync is proven only with a **captured cross-request effect**, demonstrated on
infrastructure you control or your own second session:
1. Smuggle a prefix that makes *your own* next request receive an attacker-chosen
   response (self-contained), or
2. Capture another request's bytes into a benign reflector you control (store +
   retrieve your own smuggled marker), or
3. Poison a cache entry you then fetch (chain [[hunt-web-cache]]).

A timing delay alone is a *lead*, not a finding. Do not report "the server timed
out on a dual-TE request" without a confirmed effect.

## Exploitation (only with explicit scope — affects other users)
- **Capture other users' requests** → steal session cookies / bearer tokens →
  mass account takeover (chain [[hunt-ato]]). Use a benign capture endpoint and
  stop as soon as one marker proves the capture.
- **Bypass front-end controls**: reach an internal/admin path the edge blocks by
  smuggling it past the front-end's routing/auth.
- **Web cache poisoning** via smuggled response → persistent XSS/redirect to all
  users of a cached resource ([[hunt-web-cache]]).
- **Response queue poisoning / desync-induced XSS**.

## Minimize harm
- Prefer the timing and self-capture methods; avoid blind response-queue attacks
  on shared paths.
- Use unique, non-malicious markers; never capture real users' data beyond the
  single marker needed to prove it; note any poisoned cache entry so it can be
  purged.

## Severity & reporting
- **Critical**: cross-user request capture (session/token theft), cache poisoning
  affecting all users, or front-end auth bypass to a sensitive function.
- **High**: reliable desync proven by self-capture with a clear path to the above.
- Lead the report with the *two hops and their parsing disagreement* plus the
  captured effect, and give the exact bytes — that specificity is what makes a
  desync report land and not read as a scanner duplicate.

Hand-offs: cache effects → [[hunt-web-cache]]; stolen session/token → [[hunt-ato]].
