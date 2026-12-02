# OAuth & OpenID Connect (oauth) — testing playbook

> Built for authorized testing only, from publicly disclosed HackerOne reports. Every claim traces to a report ID; open it for the full original write-up.
> **Stats:** 62 reports in `classified/oauth/` | 62 read (41 on-topic, 66.1%) | **Top variants:** image injection OAuth token theft (6), connection pool bearer token reuse (2), referer leakage OAuth code theft (2), token issuance race condition (1), relative callback URL path traversal (1) | **Top surface:** image injection in OAuth-connected surfaces.

## 1. What this test is trying to learn

Whether an application's OAuth 2.0 or OpenID Connect (OIDC) authorization, callback, token-exchange, or account-linking flow leaks authorization codes, access tokens, or ID tokens to an untrusted origin, accepts unverified or mismatched identities, or allows unauthorized consent/session binding. The end state you are ruling in or out: an attacker obtaining victim OAuth credentials or hijacking a victim's account via OAuth/OIDC flow manipulation.

## 2. When to run it

Worth concentrated effort whenever the target implements social sign-in ("Sign in with Google/Apple/GitHub"), acts as an OAuth/OIDC provider for third-party apps, uses OAuth2 bearer tokens for API or desktop/mobile client authentication, or integrates third-party apps via OAuth callbacks. Skip if the application uses only local username/password authentication with no federated identity, OAuth2 endpoints, or external app integrations.

When OAuth flows overlap with session, redirect, or privilege-boundary checks, pair this chapter with [auth-bypass.md](auth-bypass.md) (authentication and account-linking bypasses), [open-redirect.md](open-redirect.md) (redirect URI and callback chains), and [access-control.md](access-control.md) (token-scoped authorization checks).

## 3. What you need already

An intercepting proxy (Burp Suite) to capture authorization requests, redirects, and token exchanges; at least two test accounts (attacker and victim, with unverified and verified email states if testing account linking); a browser with developer tools open to inspect `postMessage` and referrer behavior; and an attacker-controlled callback/logging endpoint within authorized scope.

## 4. Where to look — surfaces ranked by how often the corpus supports them

| # | Surface | What you inspect | Report(s) that prove it |
|---|---|---|---|
| 1 | Image injection in OAuth-connected surfaces | Whether user-supplied image references or markdown/HTML image tags in OAuth-connected flows can trigger outbound requests that leak OAuth tokens | 497655, 655288, 491654, 659784, 510388, 498358 |

### How hunters actually found these

Recurring discovery behaviors from the on-topic reports in `classified/oauth/`:

- **Probing redirect URI and callback validation rules:** Testing allowlisted callback domains for arbitrary paths (`166942`), subdomains (`292825`), extra prefix characters (`405100`), character normalization (`108113`), and path traversal (`110293`).
- **Comparing client-side and server-side parser/origin handling:** Inspecting popup query parsing (`126522`), `postMessage` listeners (`314814`), and `Referer` or `host` parameter checks (`168116`, `114169`) for delimiter mismatches, empty headers, or parameter pollution.
- **Testing email verification and account-merge boundaries:** Initiating OAuth sign-in with unverified provider emails (`922456`) and comparing standard email registration against third-party OAuth account linking (`1074047`, `1212374`).
- **Extracting embedded client credentials and inspecting token lifecycle:** Reverse-engineering desktop or mobile apps for hardcoded client secrets (`210779`, `110293`) and testing code expiration (`1784162`) or concurrent token-issuance race conditions (`55140`).
- **Auditing OIDC validation and cross-domain trust policies:** Reviewing OIDC login controllers against specification checks (`2021684`) and chaining permissive Flash cross-domain policies with vulnerable whitelisted subdomains (`176308`).

## 5. Procedure

**Step 1 — Map the OAuth/OIDC endpoints and parameters.** Initiate a normal login or app-authorization flow and record the authorization endpoint, `client_id`, `redirect_uri`, `response_type`, `response_mode`, `scope`, `state`, and callback/token-exchange endpoints. Stop when you have the full request sequence from initiation to session establishment.

**Step 2 — Test image injection and outbound resource loading in OAuth contexts.** Where OAuth-connected pages, consent screens, or viewer surfaces render user-supplied content, test whether external image references trigger outbound requests carrying OAuth tokens or codes in headers or URLs (497655, 655288, 491654, 659784, 510388, 498358). Confirm whether tokens appear in your controlled logging endpoint. Stop if external image rendering is stripped or isolated from token-bearing contexts.

**Step 3 — Test redirect URI, host, and callback path validation.** Probe `redirect_uri` and callback parameters for loose matching: arbitrary paths on an allowlisted host, subdomain wildcards, prefix-matching without delimiters, path traversal, character normalization, or duplicate host parameters. Confirm whether authorization codes or tokens reach the modified destination or leak via `Referer` headers on outbound links. Stop after testing each bypass pattern and confirming whether any code or token leaks.

**Step 4 — Inspect cross-window messaging (`postMessage`) and iframe bridges.** Check whether the OAuth callback or login bridge uses `postMessage` or `Referer` checks to pass credentials to a parent or opener window. Test with a missing or suppressed `Referer` header and verify whether `targetOrigin` is strictly enforced rather than wildcarded, expecting no credentials delivered to an untrusted origin. Stop once every cross-window bridge's origin and `Referer` checks are verified.

**Step 5 — Test email verification and account-linking logic.** Seed an account with a victim's email address, then initiate OAuth login with an unverified provider account or an account-linking flow. Check whether the server enforces email verification and ownership before merging or authenticating, and whether replaying the authorization POST bypasses UI-level blocks. Stop when you confirm whether unverified or unowned OAuth grants can log into or merge with the seeded account.

**Step 6 — Check token lifecycle, client secrets, and OIDC claims.** Inspect desktop or mobile clients for hardcoded OAuth client secrets and test whether token invalidation endpoints can be abused. Verify that authorization codes are single-use and short-lived, and that OIDC ID token validation enforces the expected `iss` (issuer) claim. Stop after checking client binaries, code reuse/expiry, and OIDC claim validation.

## 6. How to prove it

Provide the exact HTTP request/response pair showing the manipulated OAuth parameter, bypassed validation, or unverified email grant; a screenshot or proxy trace demonstrating the resulting token/code leakage to an attacker-controlled origin or unauthorized account access; and a clear explanation of the impact (e.g., account takeover or service-wide token revocation). Use only test accounts you own.

## 7. False positives and dead ends

- **Leaked `client_id` alone** — `client_id` is public by design in OAuth 2.0; it is only a finding if paired with a hardcoded `client_secret` that enables privileged actions like shared token invalidation (210779).
- **Redirect to an allowlisted domain without token/code leakage** — an open redirect on the callback domain is only an OAuth finding if the authorization code or token is actually present in the URL/fragment/Referer at the destination.
- **Unverified email on the provider side that the relying party blocks server-side** — if the UI blocks it and replaying the authorization POST also fails server-side, the control holds.

## 8. What the read reports teach, in one line each

| Report ID | Severity | Variant | One-line lesson |
|---|---|---|---|
| 922456 | high | OAuth unverified email grant bypass | OAuth authorization endpoint failed to enforce email verification server-side before issuing an authorization code. |
| 176308 | medium | OAuth cross-domain policy bypass | Overly permissive Flash cross-domain policy on the OAuth authorization subdomain trusted whitelisted subdomains vulnerable to cross-site flashing. |
| 168116 | n/a | OAuth bridge empty referer bypass | OAuth iframe bridge accepted an empty `Referer` header and lacked a strict `targetOrigin` in cross-window messaging. |
| 166942 | n/a | OAuth callback path referrer leak | Loose callback URL validation allowed arbitrary host paths rather than restricting redirects to a dedicated OAuth callback endpoint. |
| 114169 | n/a | OAuth host validation parameter pollution | Parser mismatch where origin validation checked the first host parameter while credential transfer logic consumed the last occurrence. |
| 210779 | n/a | hardcoded OAuth client secret invalidation | Hardcoded client credentials combined with unrestricted token invalidation allowed revoking the shared production bearer token for a service-wide DoS. |

Full originals: https://hackerone.com/reports/<id> for each ID above.

## 9. Gaps and honesty

This chapter read all 62 of 62 reports in `classified/oauth/` (0 smaller reports unread). Of the 62 read, 41 (66.1%) were on-topic and 21 were off-topic (`access-control`: 4, `auth-bypass`: 3, `info-disclosure`: 2, `ldap-injection`: 2, `insecure-storage`: 2, `dos`: 1, `tls`: 1, `domain-takeover`: 1, `race-condition`: 1, `crlf-injection`: 1, `content-spoofing`: 1, `xss`: 1, `rate-limiting`: 1).

Only 1 variant met the `>= 3` threshold for the main surface table (`image injection oauth token theft`: 6 reports). The remaining 33 on-topic variants had `< 3` reports each and are listed here rather than the main table:
- `connection pool bearer token reuse` (2: 1552110, 1526328)
- `referer leakage oauth code theft` (2: 482743, 342709)
- `token issuance race condition` (1: 55140)
- `relative callback URL path traversal` (1: 110293)
- `post-validation character normalization redirect bypass` (1: 108113)
- `unrestricted postMessage authorization code disclosure` (1: 314814)
- `redirect path manipulation Referer code leak` (1: 292783)
- `redirect URI prefix validation bypass` (1: 405100)
- `client-server query delimiter parsing differential` (1: 126522)
- `OAuth unverified email grant bypass` (1: 922456)
- `OAuth redirect URI path traversal` (1: 1861974)
- `hardcoded OAuth client secret invalidation` (1: 210779)
- `OAuth host validation parameter pollution` (1: 114169)
- `OAuth bridge empty referer bypass` (1: 168116)
- `OAuth pre-account takeover email merge` (1: 1074047)
- `OAuth redirect URI homograph bypass` (1: 861940)
- `OAuth account linking authentication bypass` (1: 1212374)
- `OAuth consent scope UI mismatch` (1: 434763)
- `OAuth cross-domain policy bypass` (1: 176308)
- `OAuth callback path referrer leak` (1: 166942)
- `permissive redirect URI subdomain matching` (1: 292825)
- `OAuth email-based account takeover` (1: 1815463)
- `unvalidated OAuth redirect URI token leak` (1: 665651)
- `non-expiring OAuth authorization code` (1: 1784162)
- `missing OIDC token issuer validation` (1: 2021684)
- `referer leakage oauth token theft` (1: 787160)
- `media viewer oauth code theft` (1: 488269)
- `oauth2 token and password flaw` (1: 343111)
- `chained oauth token leakage` (1: 202781)
- `insecure oauth redirection validation` (1: 770548)
- `admin panel oauth bypass` (1: 294911)
- `OAuth registration flow logic bypass` (1: 64946)
- `OAuth app integration misconfiguration` (1: 740989)
