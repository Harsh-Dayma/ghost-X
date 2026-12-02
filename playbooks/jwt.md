# JSON Web Token (JWT) — testing playbook

> Built for authorized testing only, from publicly disclosed HackerOne reports. Every claim traces to a report ID; open it for the full original write-up.
> **Stats:** 16 reports in `classified/jwt/` | 16 read (68.8% on-topic; 11 on-topic) | **Top variants (1 report each):** internal proxy JWT exposure bypass, integration claim JWT privilege leak, client-side SSO JWT generation, JWT encoder uninitialized buffer allocation, missing JWT audience claim validation | **Top surfaces:** integration/app-linking endpoints, OIDC/SSO callbacks, WebSocket/web terminal sessions, internal proxy/state APIs, JOSE/JWT libraries.

## 1. What this test is trying to learn

Whether the application's JWT/JOSE issuance, validation, or session-lifecycle handling allows an attacker to forge, reuse, or hijack tokens. You are testing for bypassed signature, expiration, audience, or user-ID checks, unprivileged token generation, or weak cryptographic/header handling. The end state you are ruling in or out: unauthorized access, privilege escalation, or persistent session access via a mishandled JWT.

## 2. When to run it

Worth concentrated effort when the target uses JWTs or JWEs for API or web authentication, OIDC/SSO sign-in flows, or third-party app-linking claims. Also prioritize it for WebSocket or web terminal sessions, and internal service-to-service or proxy authentication. Skip deep JWT testing on endpoints that only use opaque random session cookies with no JWT/JOSE token exchange.

When JWT flaws overlap with broader session or authorization boundaries, pair this chapter with [auth-bypass.md](auth-bypass.md) (SSO/session validation), [access-control.md](access-control.md) (privileged token-issuing endpoints), and [idor.md](idor.md) (user-ID claim tampering).

## 3. What you need already

An intercepting proxy (Burp Suite) with at least two account tiers: a low-privileged/basic user and, if scope allows, a second account or admin role. You also need a JWT decoder/inspector, plus a WebSocket client or browser DevTools for testing long-lived or real-time token-authenticated sessions.

## 4. Where to look — surfaces ranked by how often the corpus supports them

| # | Surface | What you inspect | Report(s) that prove it |
|---|---|---|---|
| — | *No variant in `classified/jwt/` reached the >= 3 on-topic report threshold.* | All 11 distinct variants in the corpus appeared once each; see Section 9 for the full breakdown. | — |

### How hunters actually found these

Recurring discovery behaviors from the on-topic reports in `classified/jwt/`:

- **Testing integration and app-linking flows with low-privileged accounts:** Using a basic user role to probe issue-tracker or integration setup endpoints for missing admin permission checks before JWT issuance (`1103582`).
- **Inspecting internal proxy and OIDC validation logic:** Reviewing state upload APIs, enterprise replication controllers (`1040786`), and OIDC authentication handlers (`1889161`) to trace how JWT claims, identity headers, and `aud` checks are enforced.
- **Monitoring long-lived WebSocket sessions past token expiry:** Opening a web terminal session and waiting for the underlying web authentication session to expire to verify whether the WebSocket re-checks token expiration (`2123094`).
- **Auditing JOSE/JWT library implementations and specs:** Analyzing base64url encoding helpers for unsafe numeric/buffer handling (`321704`) and testing JWE key-agreement flows for invalid elliptic curve point validation (`213437`).

## 5. Procedure

**Step 1 — Inventory every JWT/JOSE token and issuance flow.** Capture all `Authorization: Bearer` headers, cookies, query/body tokens, SSO callbacks, and integration-linking endpoints. Decode each token's header and payload to record its algorithm, claims (`aud`, `exp`, `sub`/user ID), and generation point (server vs. client). Stop when every token-bearing flow in scope is mapped.

**Step 2 — Test role and privilege boundaries on token issuance.** Visit integration setup, app-linking, and internal state/upload endpoints with a low-privileged account to check if they issue or expose privileged JWTs without verifying admin permissions (`1103582`, `1040786`). Also verify whether SSO tokens are generated client-side rather than on a trusted server (`638635`). Stop when every token-issuing and SSO callback endpoint has been tested across role boundaries.

**Step 3 — Test claim, signature, and expiration validation.** Submit tokens with modified or missing `aud` (audience) claims (`1889161`), altered user IDs (`853145`), expired `exp` claims, or invalid signatures (`1760403`). Verify that the backend rejects every tampered or expired token rather than trusting claims after partial checks. Stop when every token-accepting endpoint has been tested against modified claims, invalid signatures, and expired tokens.

**Step 4 — Test session-lifecycle and revocation enforcement.** Open real-time or long-lived sessions (such as WebSocket web terminals) and wait for the underlying web session token to expire. Continue sending messages to see if expiration is re-checked (`2123094`), and verify whether SSO-issued JWTs are long-lived without an effective revocation mechanism (`1593413`). Stop when all long-lived or WebSocket session endpoints and SSO revocation paths are verified.

**Step 5 — Inspect custom headers, debug controls, and JOSE library behavior.** Check for custom JWT header parameters or debug mode controls that expose sensitive verification data (`1080901`). For JWE or custom JOSE implementations, review library versions and key-agreement handling for elliptic curve point validation issues (`213437`) or unsafe buffer/encoding handling (`321704`). Stop when custom headers, debug flags, and JOSE/JWE library versions are checked.

## 6. How to prove it

The smallest evidence set that holds up in a report: the HTTP request or WebSocket message showing the accepted or exposed JWT, plus the decoded token header/claims with secrets redacted. Pair this with a minimal demonstration of the unauthorized action (such as accessing a restricted endpoint, linking an integration as a basic user, or sending a WebSocket message after session expiration). Do not perform bulk data extraction or impact beyond proving the boundary failure.

## 7. False positives and dead ends

- **Client-side JWT decoding without trust** — inspecting or decoding a JWT in browser JavaScript is normal; it is only a vulnerability if the client *generates* trusted tokens (`638635`) or the server trusts unverified client-supplied claims.
- **Short-lived tokens without revocation** — a short-lived stateless JWT that cannot be revoked immediately is often accepted risk unless it is paired with long-lived irrevocable SSO issuance (`1593413`) or unexpiring WebSocket sessions (`2123094`).
- **Generic auth/access-control bugs** — 5 of 16 reports in `classified/jwt/` were off-topic (`improper-authentication`, `info-disclosure`, `access-control`, `crypto`, `logic-flaw`) where JWT was incidental rather than the root cause.

## 8. What the read reports teach, in one line each

| Report ID | Severity | Variant | One-line lesson |
|---|---|---|---|
| 1103582 | medium | integration claim JWT privilege leak | The integration plugin did not verify administrator permissions before issuing the application-claiming JWT to the user. |
| 2123094 | medium | WebSocket session missing token expiration check | Open WebSocket terminal sessions did not enforce or re-check authentication token expiration after initial establishment. |

Full originals: https://hackerone.com/reports/<id> for each ID above.

## 9. Gaps and honesty

All 16 reports in `classified/jwt/` were read (0 smaller reports unread). Of the 16, 11 were on-topic (68.8%) and 5 were off-topic (`improper-authentication`: 1, `info-disclosure`: 1, `access-control`: 1, `crypto`: 1, `logic-flaw`: 1). All 11 distinct on-topic variants had fewer than 3 reports (1 each):
- internal proxy JWT exposure bypass (1040786)
- integration claim JWT privilege leak (1103582)
- client-side SSO JWT generation (638635)
- JWT encoder uninitialized buffer allocation (321704)
- missing JWT audience claim validation (1889161)
- JWE elliptic curve point validation bypass (213437)
- WebSocket session missing token expiration check (2123094)
- JWT header parameter debug mode exposure (1080901)
- irrevocable long-lived SSO JWT issuance (1593413)
- JWT signature and expiration validation bypass (1760403)
- JWT user ID validation bypass (853145)
