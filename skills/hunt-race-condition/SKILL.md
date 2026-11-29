---
name: hunt-race-condition
description: "Hunt Race Conditions / TOCTOU — limit-overrun (redeem a coupon/gift-card/invite N times, withdraw or transfer a balance twice), state-machine races (confirm after re-pointing, approve-then-edit), and multi-endpoint collisions. Covers the single-packet attack (HTTP/2) and last-byte-sync (HTTP/1.1 pipelining) to land many requests inside the same sub-millisecond window, plus how to prove a race (N successes where exactly 1 is allowed) versus mere retries. In fintech/GraphQL money-movement contexts co-own with [[hunt-fintech-graphql]]; OTP/token brute within a concurrency window is [[hunt-brute-force]] / [[hunt-captcha-bypass]]. Use when a check and an action are not atomic — balances, quotas, one-time tokens, idempotency keys, vote/like/follow counters, stock/inventory, invite/referral credits. Severity tracks what overruns (double-spend/withdraw = Critical)."
sources: curated_methodology
report_count: 0
---

# HUNT-RACE — Race Conditions & TOCTOU

A race exists when a **check** (do you have balance / is this coupon unused / is
this your turn) and the **action** it guards are not atomic, so parallel requests
all pass the check before any of them commits. Authorized testing only: races
mutate state — use accounts and balances you own, and prefer the smallest value
that proves the overrun.

## Crown Jewel Targets
- **Money double-spend** — withdraw/transfer/redeem a balance twice; cash out a
  gift-card or store credit more times than its value. Critical. (Fintech money
  movement → co-own with [[hunt-fintech-graphql]].)
- **Limit overrun** — redeem a single-use coupon / invite / referral credit N
  times; apply a discount repeatedly; exceed a per-user cap.
- **State-machine race** — confirm/approve an action after its target was
  re-pointed (e.g. confirm an email-change token after swapping the address →
  chain [[hunt-ato]]); approve-then-edit.
- **Idempotency-key bypass** — same key accepted concurrently before the first
  write lands → duplicate order/charge.
- **Resource exhaustion / uniqueness break** — two rows that should be unique
  (same username, same seat, same inventory unit).

---

## The Proof Bar (read first)
A race is proven when a **constrained operation succeeds more times than the
constraint allows, in a single concurrent burst** — e.g. a 1-use coupon returns
success on 4 of 20 simultaneous requests, or a balance of 100 yields two
successful 100 withdrawals. Show:
1. The baseline: the operation succeeds **once**, then is correctly refused on a
   sequential retry.
2. The burst: K>1 successes when the requests are fired concurrently.
3. The state effect: the ledger/quota actually reflects the overrun (two debits,
   two redemptions) — not just two 200s.

Two 200s without a durable double-effect may be idempotent retries, **not** a
race. Do not report those.

---

## Attack Surface Signals
```
/redeem /coupon /gift-card /voucher /promo        single-use credits
/withdraw /transfer /payout /cashout /convert     balance debits
/vote /like /follow /rsvp /claim                   per-user counters
/invite /referral /credit                          capped grants
/checkout /order  (+ Idempotency-Key header)       duplicate charge
/confirm /approve /verify (token-gated)            state-machine
any "you already did this" / "limit reached" guard a concurrent hit may beat
```

---

## Delivery Techniques (land requests in one window)

Network jitter is the enemy; the goal is to make the server *process* the
requests simultaneously even if they arrive slightly apart.

- **Single-packet attack (HTTP/2)** — withhold the final frame of 20–30 streams,
  then release them together in one TCP packet. Removes network jitter almost
  entirely; the preferred method on an HTTP/2 target. (Burp Repeater "send group
  in parallel", or Turbo Intruder `engine=Engine.BURP2`/single-packet.)
- **Last-byte sync (HTTP/1.1)** — pipeline many requests on one connection,
  send all but the last byte of each, then release the last bytes together.
- **Keep it small** — 10–50 parallel requests is usually enough; more just adds
  noise. Warm the connection first (one throwaway request) so TLS/round-trip
  cost is already paid.
- **Multi-endpoint race** — when the collision is between *different* operations
  (e.g. "apply credit" and "check balance"), fire the two groups together.

Respect the target noise governor and scope: a burst is a spike — size it to
prove the bug, not to stress the target.

---

## Methodology
1. **Model the invariant.** What is supposed to happen exactly once / be
   bounded? (one redemption, balance ≥ 0, one confirm.)
2. **Confirm the sequential baseline** — do it once (success), retry (refused).
3. **Build the burst** — identical requests (fresh, valid auth/CSRF per request
   if required); choose single-packet on HTTP/2, last-byte-sync on HTTP/1.1.
4. **Fire and measure** — count successes; read the durable state (balance,
   redemption count, row count).
5. **Repeat** to show reliability (a one-in-a-thousand flake is weak evidence;
   a reproducible K>1 is strong).
6. **Reset / refund** any test-account state you moved and note it.

## Common Root Causes
- Read-check-write without a transaction or row lock (`SELECT ... then UPDATE`).
- Application-level "already used?" flag set *after* the privileged action.
- Idempotency key checked in cache before the write commits (TOCTOU on the key).
- Distributed state (two app servers, cache vs DB) with no atomic compare-and-set.

## Severity
- **Critical**: double-spend/withdraw, monetary gift-card/credit overrun, or
  breaking a security-relevant uniqueness (two owners of one resource).
- **High**: limit overrun with clear business/monetary impact (bulk coupon
  abuse, referral-credit farming).
- **Medium**: counter/quota overrun with limited impact and no money path.

Bind the burst evidence (the K successes and the durable state diff) to the
finding. Hand off: money movement → [[hunt-fintech-graphql]]; confirm-step race
reaching another account → [[hunt-ato]].
