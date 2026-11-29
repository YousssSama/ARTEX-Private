---
name: hunt-ato
description: "Hunt Account Takeover (ATO) — the convergence skill that turns a primitive into a proven takeover of another user's account. Owns the ATO chain itself: password-reset abuse (token leak/replay/no-binding/host-header poisoning), email/phone-change takeover, OAuth/SSO account-linking hijack, session fixation and cookie/JWT forgery reaching another identity, pre-account-hijack (register-before-victim), and MFA-reset/recovery bypass. Primitives are proven in their own skills and chained here: IDOR→[[hunt-idor]], JWT forgery→[[hunt-jwt-crypto]], SAML/SSO→[[hunt-auth-bypass]], recovery-flow flaws→[[hunt-forgot-password]], reset-email host poisoning→[[hunt-host-header]], rate-limit/OTP brute→[[hunt-brute-force]]. Use when a bug could let you control, read, or act as a *different* user — the proof is a stable authenticated session as the victim, not a single lucky response. Critical by definition when takeover is demonstrated."
sources: curated_methodology
report_count: 0
---

# HUNT-ATO — Account Takeover

ATO is the **destination** for most high-value chains. Other `hunt-*` skills prove
a *primitive* (an IDOR read, a forgeable token, an unthrottled OTP); this skill
turns that primitive into a demonstrated takeover of a **different** account.
Authorized testing only: use **accounts you own or are explicitly provisioned**
(two test accounts — attacker + victim — never a real user's account).

## The Proof Bar (read first)

A takeover is proven only when you hold a **stable, authenticated session as the
victim**, reproducible from a clean browser/client. Any of these is sufficient
proof, in decreasing strength:
1. Log in as the victim and read a victim-only field you could not see before
   (email, order, a per-user secret) — captured request/response bound.
2. Perform a victim-only action (change their email, read their messages).
3. Obtain a valid victim session token / reset link and show it authenticates.

A single reflected value, a 200 on a crafted request, or "the token looked
guessable" is **not** an ATO. Do not submit a takeover you did not complete.

---

## Attack Surface Signals
```
/reset /forgot-password /recover            recovery flows
/account/email /settings/email  (+confirm)  email-change takeover
/oauth/callback /auth/link /connect/*       account-linking hijack
/login (Set-Cookie), JWT in response        session / token forgery
/register /signup                           pre-account-hijack
/mfa /2fa /verify /otp                       MFA-reset bypass
```

---

## ATO Paths

### 1. Password-reset takeover
Trace the **entire** flow request→token→use before concluding (primitive
discovery lives in [[hunt-forgot-password]]; prove the *takeover* here):
- **Token in response body / redirect / Location header** → read victim's token,
  set their password. Critical.
- **Token not invalidated after use / on new request** → replay to reset again.
- **No identity binding** — reset link issued for attacker works when the
  account param is swapped to the victim (IDOR in the reset, see [[hunt-idor]]).
- **Host-header / X-Forwarded-Host poisoning** sends the reset link to an
  attacker domain → victim clicks, token leaks (owned by [[hunt-host-header]];
  chain the resulting token here).
- **Weak/predictable token** (sequential, timestamp-seeded, short) + no
  rate-limit → brute (chain [[hunt-brute-force]]).

### 2. Email / phone-change takeover
- Change-email endpoint that **doesn't require the current password or a
  confirmation to the old address** → set victim's email to attacker's, then
  reset.
- **Confirmation-token IDOR** — the confirm step accepts another user's pending
  change id.
- **Race on the confirm step** (chain [[hunt-race]]) — confirm an old pending
  token after re-pointing the address.
- **Unverified email reuse / case & unicode normalization** — register
  `Victim@x.com`, `victim@x.com`, `victim@x.com` with a trailing dot, or an
  IDN homoglyph that collapses to the victim's address server-side.

### 3. OAuth / SSO account-linking hijack
(Primitive discovery and token flaws → [[hunt-oauth]] / [[hunt-auth-bypass]];
takeover proof here.)
- **Link-without-reauth / CSRF on the link endpoint** → attach your OAuth
  identity to the victim's account (or vice-versa) and log in.
- **Email-trusted auto-link** — IdP returns an email the app trusts without
  verifying `email_verified`; sign in with an attacker IdP account carrying the
  victim's email.
- **`state`/`nonce` fixation** → inject your authorization code into the
  victim's linking session.
- **Pre-account-hijack** (register-before-victim): create an unverified account
  with the victim's email; when they later sign up via SSO the accounts merge
  and your credentials still work.

### 4. Session / token forgery
- **JWT forgery** (alg:none, key confusion, `kid`/`jku`) → mint a victim/admin
  token: forgery is owned by [[hunt-jwt-crypto]]; prove the *session* here.
- **Session fixation** — a session id set before login survives authentication,
  so a planted id becomes the victim's session.
- **Predictable / non-rotated session id**, or a session not invalidated on
  password change / logout → hijack a captured id.
- **Cookie-scope / `__Host-` confusion, subdomain cookie injection** → set a
  cookie a sibling subdomain trusts as the victim.

### 5. MFA / recovery bypass → ATO
- MFA enrollment/reset that doesn't reverify identity, backup-code endpoint
  without rate-limit (chain [[hunt-brute-force]]), or an MFA step you can skip by
  requesting the post-MFA endpoint directly (broken flow).

---

## Methodology
1. **Provision two accounts** you control (attacker A, victim V). Record V's
   baseline: a value only V can see, V's email, V's session cookie.
2. **Pick the primitive** from the surface signals; prove it in its own skill if
   not already proven.
3. **Execute the chain** against V using A's position — never a real third party.
4. **Prove**: from a clean client, reach V's authenticated state or a V-only
   field/action. Capture every request/response in the chain.
5. **Reset state** where you changed V's password/email during testing, and note
   it in the report.

## Severity
- **Critical**: full takeover of an arbitrary user's account demonstrated
  (session held, V-only data read or V-only action performed).
- **High**: a complete, reliable takeover primitive proven but final session not
  held for an environmental reason (e.g. OOB email you cannot receive) — state
  the gap honestly.
- Downgrade and hand back to the primitive skill if a trust boundary is never
  actually crossed.

Bind the full chain of requests to the finding; the capstone evidence is the
authenticated-as-victim response.
