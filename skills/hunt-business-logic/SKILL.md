---
name: hunt-business-logic
description: "Hunt business-logic flaws — the bugs scanners cannot template and other researchers rarely duplicate because they live in an application's own rules, not in a payload. Covers price/quantity/amount tampering (negative, zero, overflow, decimal/rounding, currency swap), workflow/state-machine bypass (skip a step, replay a completed step, out-of-order), quota/entitlement/limit abuse (free-tier escalation, trial reset, feature unlock), coupon/discount/referral stacking, quantity-vs-price desync, and trust-boundary assumptions (client-enforced checks, hidden fields, parameter pollution of business params). Distinct from injection/auth classes: the request is well-formed and authorized — the *logic* is wrong. Co-owns money-movement races with [[hunt-race-condition]] and ledger/GraphQL money bugs with [[hunt-fintech-graphql]]. Use on checkout, billing, subscription, points/rewards, transfer, booking, and any multi-step flow. High/Critical by impact; almost never a duplicate."
sources: curated_methodology
report_count: 0
---

# HUNT-BUSINESS-LOGIC — Application Logic Flaws

The anti-duplicate skill. Scanners fire payloads; they cannot reason about what an
application is *supposed* to allow. Business-logic bugs are therefore the findings
least likely to be already-reported — they're specific to this app's rules, and
two researchers rarely model the same flow the same way. Authorized testing only:
use accounts and funds you own, and prefer the smallest value that proves the flaw
(a 1-cent negative, not a real purchase).

## Why this beats the duplicate pile
A reflected XSS on a common parameter is found by everyone's scanner → usually a
duplicate. A workflow that lets you ship an order you never paid for is found by
whoever actually modeled the checkout state machine → usually unique. Spend turns
here when the target has money, entitlements, or multi-step flows.

## Attack Surface Signals
```
/checkout /cart /order /pay /refund /invoice        price & quantity logic
/subscribe /plan /upgrade /downgrade /trial          entitlement & billing
/points /rewards /referral /coupon /promo /credit     grant & stacking logic
/transfer /withdraw /convert /topup                   amount & direction logic
/apply /approve /submit /confirm /cancel  (multi-step)  state machine
hidden form fields, client-side price/role/flag, *_id you don't own
```

## Flaw Classes & Probes

### 1. Price / quantity / amount tampering
- **Negative / zero**: `quantity=-1`, `price=0`, `amount=-100` → refund-to-self,
  free item, inverted transfer. Check the *final* ledger/total, not just the 200.
- **Decimal & rounding**: `1.001`, `0.005`, many line items that each round down →
  cumulative free value. Currency with more decimal places than the UI shows.
- **Overflow / type**: huge values, scientific notation `1e10`, string `"10"` vs
  int, array where a scalar is expected.
- **Client-trusted price**: the price/discount is sent by the client and the
  server trusts it → set your own. (Hidden field, JSON body, mobile API.)
- **Quantity vs price desync**: change quantity after price is locked, or vice
  versa; add an item post-authorization.

### 2. Workflow / state-machine bypass
- **Skip a step**: request the post-payment confirmation endpoint directly;
  reach step 4 without steps 2–3. Does the server re-check prior state?
- **Replay a completed step**: re-submit a consumed token/step (also see the
  concurrency angle → [[hunt-race-condition]]).
- **Out-of-order / backward**: cancel-then-fulfil, refund-then-ship,
  approve-then-edit the thing that was approved.
- **Cross-state IDOR**: act on an object in a state your role shouldn't reach.

### 3. Quota / entitlement / limit abuse
- **Free-tier escalation**: reach a paid feature by calling its endpoint directly,
  flipping a `plan`/`tier`/`is_pro` field (mass-assignment → [[hunt-api-misconfig]]),
  or via a URL the UI only shows paid users.
- **Trial / limit reset**: new-trial by changing email/device id; reset a
  "once per account" action by re-pointing the identifier.
- **Usage-limit bypass**: the cap is enforced in one path but not another
  (web vs API vs mobile vs GraphQL).

### 4. Coupon / discount / referral logic
- **Stacking**: apply the same coupon N times, combine mutually-exclusive codes,
  reapply after partial refund.
- **Self-referral**: refer yourself; collect both sides of a referral bonus.
- **Negative discount / value extraction**: a discount that exceeds the cart
  total credits the balance.

### 5. Trust-boundary / assumption flaws
- Server trusts a client-computed total, role, or flag; a header/cookie that
  flips privilege; parameter pollution of a business field
  (`amount=1&amount=1000000`); a webhook/callback accepted without verifying it
  came from the payment provider.

## Methodology
1. **Model the intended flow** first — map every step, every field, and the
   invariant each step is supposed to protect (you pay before you ship; a coupon
   is used once; a balance never goes negative).
2. **Pick one invariant and try to break it** with a well-formed, authorized
   request — the request should look legitimate; only the logic is off.
3. **Prove the effect on durable state** — the order ships unpaid, the balance
   went up, the paid feature responds. A 200 without a state change is not a bug.
4. **Quantify impact** in the report (money extracted, entitlement gained) — this
   is what makes a logic bug Critical and non-duplicate.
5. **Reset** any test-account state you moved; note it.

## Severity & anti-duplicate reporting
- **Critical/High**: money extraction, free paid access at scale, balance/ledger
  corruption, order-without-payment.
- Lead the report with the **invariant broken** and the **concrete impact**, not a
  payload — that framing is what separates a unique logic finding from the
  scanner-class duplicates and is hard for a triager to mark "already reported."

Hand-offs: concurrency on a logic check → [[hunt-race-condition]]; money-movement
GraphQL → [[hunt-fintech-graphql]]; privilege field flip → [[hunt-api-misconfig]];
reaching another user's object → [[hunt-idor]] / [[hunt-ato]].
