# Finding Chaining

ARTEX records vulnerabilities as individual **findings**. Reviewed one at a time,
several of them read as "medium": an open redirect, a leaked object id, a
permissive CORS policy, an SSRF that only reaches an internal host. The real
impact is in the **combination** — an SSRF that reaches the cloud metadata
endpoint is a cloud-account takeover; a leaked id that feeds an IDOR is bulk data
extraction. Looking at findings piece by piece is exactly how those critical
chains get missed.

The chaining engine (`report/chains.go`) is a deterministic, side-effect-free
pass over the findings a task already holds. It recognises a small catalogue of
well-understood chain patterns and, whenever a set of **related** findings
satisfies one, emits a **chain** whose combined severity and impact exceed the sum
of its parts.

It is the post-hoc, machine-side complement to the planner's *chain synthesis*
guidance (`agent/planner.go`, which asks the LLM to compose primitives via
`parent_ids` while it hunts): the planner composes while hunting, this surfaces the
compositions already proved so none is left isolated in the report.

Like `FindingNovelty` (see `report/novelty.go`), it reads only metadata ARTEX
already stores — the vulnerability class, the finding's name/summary text, which
assets it anchors, its proof-of-exploitation level and verification state. **No
network, no model call**, so the same findings always yield the same chains.

## How detection works

1. **Active findings only.** Findings marked `false_positive`, `ignored` or
   `duplicate` are excluded, so a retracted primitive never anchors a chain.
2. **Relation gate.** Two findings are chainable only when they belong to the same
   surface: they **share an anchored asset**, or they **originate from the same
   task**. This keeps a rule from stitching together unrelated bugs on different
   targets.
3. **Rule matching.** Each rule is an ordered list of *links*. A chain fires when
   each link is satisfied by a **distinct** finding and every finding after the
   first is related to one already chosen, so the matched set forms a connected
   chain rather than an arbitrary cross-product. A link is satisfied when the
   finding's normalized vulnerability class contains one of the link's class
   tokens, **or** its name/summary text contains one of the link's keywords (the
   keyword fallback catches signals the class field misses, e.g. an `ssrf` finding
   whose summary mentions `169.254.169.254`).
4. **De-duplication & ordering.** Identical matched sets under the same rule are
   reported once. Chains are returned most-severe first, then by score, then by the
   lowest contributing finding id (stable, deterministic).

## Scoring

Each rule has a **base confidence** (how reliably the pattern is a genuine,
exploitable chain). It is then adjusted for how far the contributing findings were
actually proven, mirroring `FindingNovelty`'s additive, clamped style:

| Adjustment | Δ |
| --- | --- |
| Max proof-of-exploitation level among members ≥ 3 | **+10** |
| All members have PoE level 0 (nothing exploited) | **−10** |
| All members `verified` | **+5** |

The result is clamped to `0..100`. The chain's **combined severity** is the rule's
declared severity, which is by construction at least as high as — and usually
higher than — any individual member.

## The rule catalogue

Defined in `chainRules` in `report/chains.go`:

| Rule id | Pattern | Combined severity | Base |
| --- | --- | --- | --- |
| `ssrf-cloud-metadata` | SSRF/XXE primitive → cloud metadata (IMDS) → IAM credential theft | critical | 85 |
| `idor-sensitive-id-leak` | Leaked/guessable identifier → IDOR/BOLA → bulk data extraction | critical | 80 |
| `open-redirect-oauth-takeover` | Open redirect on an OAuth-trusted host → token theft → account takeover | critical | 80 |
| `lfi-log-poisoning-rce` | Path traversal/LFI → log or file poisoning → RCE | critical | 82 |
| `cors-csrf-state-change` | Permissive CORS → token/session read → forged state change | high | 65 |

## Where chains surface

- **API:** `GET /api/exploration/findings/chains` returns the detected chains as
  JSON (`ChainDTO`), honouring the same `company`/filter query params as the
  Findings list (`findingFilterFromQuery`), so the dashboard can scope chains to
  the active company. Read-only.
- **Reports:** `FindingsMarkdown` renders an **Exploitation Chains** section before
  the per-finding details, so the reader sees the composed critical before the
  primitives it is built from.

## Adding a rule

Chaining a new pattern is a one-entry change:

1. Append a `chainRule` to `chainRules` in `report/chains.go`. Give it a stable
   `ID`, the combined `Severity`, a one-line `Impact`, a `Base` score, and the
   ordered `Links`. For each link, list the vulnerability-class tokens in `Class`
   (matched as substrings of the normalized class) and any text signals in
   `Keywords` (matched as substrings of the finding's name/summary/class).
2. Add a case to `report/chains_test.go` proving the rule fires on the intended
   findings — and, where precision is a concern, that it does **not** fire on
   unrelated or look-alike findings.
3. Keep links precise. The relation gate already bounds false positives to a single
   surface; the tokens/keywords should be specific enough that the pattern is a
   real chain, not any two bugs that happen to co-occur.
