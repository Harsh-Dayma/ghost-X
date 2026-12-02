# Clickjacking (clickjacking) — testing playbook

> Built for authorized testing only, from publicly disclosed HackerOne reports. Every claim traces to a report ID; open it for the full original write-up.
>
> **Stats**: 100 reports in folder | 100 read | 87 on-topic (87.0%) | Top variants: missing frame protection header (11), missing framing protection headers (8), missing frame restriction header (6), missing framing protection on form (2), undisclosed UI redressing surface (2) | Top surfaces: sensitive authenticated UIs, main domains/portals/auth hosts, secondary/utility subdomains (demo instances, log viewers, download portals).

## 1. What this test is trying to learn

Whether an attacker-controlled page can embed an in-scope application route inside an `<iframe>` and trick an authenticated user into interacting with disguised or obscured UI controls. The end state you are ruling in or out: missing or bypassable framing restrictions (`X-Frame-Options` or `Content-Security-Policy: frame-ancestors`) on a page that performs a meaningful state-changing or sensitive user action.

## 2. When to run it

Run this test when the target has authenticated state-changing workflows—account settings, profile/photo deletion, OAuth/SSO authorization prompts, payment or donation flows, admin panels, or interactive consoles—where a click triggers an irreversible action. Skip static marketing pages, public documentation, or unauthenticated homepages with no state-changing actions, as programs routinely close these as informational.

Related chapters: pair with [csrf.md](csrf.md) when testing state-changing forms (CSRF tokens do not stop clickjacking), [oauth.md](oauth.md) for framing OAuth/SSO consent prompts, and [access-control.md](access-control.md) for sensitive administrative or account-management UIs.

## 3. What you need already

A crawled site map of authenticated and unauthenticated routes from Burp Suite, an active authenticated session on the target application, a local HTML test harness containing an `<iframe>`, and a modern browser with developer tools open (plus a legacy browser if testing `X-Frame-Options` fallback behavior).

## 4. Where to look — surfaces ranked by how often the corpus supports them

| # | Surface | What you inspect | Report(s) that prove it |
|---|---|---|---|
| 1 | Missing frame protection header on web applications and sensitive UI surfaces | HTTP response headers for `X-Frame-Options` (`DENY` / `SAMEORIGIN`) and `Content-Security-Policy: frame-ancestors`; test whether the route loads in a cross-origin `<iframe>` | 1418857, 1584034, 294334, 234713 |
| 2 | Missing framing protection headers across main domains, portals, and authentication hosts | Subdomain and portal enumeration (login endpoints, documentation, public web servers) for absent `X-Frame-Options` and `CSP frame-ancestors` headers | 2964441, 1039805, 347782, 405342, 1212595 |
| 3 | Missing frame restriction header on secondary/utility subdomains | Download portals, demo instances, log viewers, UAT mailboxes, and signup subdomains embedded in a cross-origin `<iframe>` | 662155, 658011, 222762, 267075, 165542, 765955 |

### How hunters actually found these

- **Enumerating secondary subdomains and auxiliary hosts**: Hunters checked portals, login endpoints, documentation sites, demo instances, log viewers, and storefront subdomains where main-site framing headers were omitted (`1039805`, `347782`, `222762`, `267075`, `272387`, `223391`, `258283`).
- **Auditing authenticated state-changing and settings routes**: Researchers inspected response headers on profile/photo deletion, account preferences, team settings, reservation/donation flows, and OAuth consent pages, often finding unprotected user-action pages even when CSRF tokens were present (`201848`, `214087`, `305128`, `737625`, `1574017`, `688546`).
- **Testing local `<iframe>` harnesses with `sandbox` attributes**: Hunters loaded target URLs inside local cross-origin `<iframe>` templates—sometimes adding `sandbox` attributes—to confirm rendering and bypass JavaScript frame-busters (`347782`, `783191`, `688546`, `163646`, `1212595`).
- **Checking legacy browser and deprecated directive gaps**: Researchers tested in Internet Explorer when only `CSP frame-ancestors` was set (`338569`, `337219`), and spotted deprecated `X-Frame-Options: ALLOW-FROM` directives ignored by modern browsers (`658217`).
- **Re-testing adjacent routes and chaining client-side sinks**: Hunters checked related endpoints on a host after a prior framing fix (`264125`), or combined permissive framing on an API console with an unsafe DOM HTML sink to trigger self-DOM XSS (`953579`).

## 5. Procedure

**Step 1 — Inventory framing headers across all in-scope routes.** Review HTTP responses in Burp Suite for every in-scope domain and subdomain, checking `X-Frame-Options` and `Content-Security-Policy` (`frame-ancestors`). Flag any route that omits both headers or sets a permissive policy. Stop when every authenticated and state-changing route in your site map has a header verdict.

**Step 2 — Filter for state-changing or sensitive targets.** Prioritize routes where a user's click changes state or exposes sensitive actions, such as account deletion, photo removal, preferences updates, OAuth authorization, or payment confirmation. Identify the highest-impact single-click or short-sequence targets. Stop evaluating a route as a primary target and mark it informational if it performs no meaningful action.

**Step 3 — Verify cross-origin framing in a local test harness.** Load each flagged URL inside a cross-origin `<iframe>` on a local HTML page. Confirm in browser DevTools that the page renders inside the frame without being blocked by the browser or a JavaScript frame-buster. Stop testing a route if the browser enforces `DENY` or `SAMEORIGIN` and blocks rendering.

**Step 4 — Check for header-level bypasses and legacy gaps.** Inspect any present `X-Frame-Options` or `CSP frame-ancestors` headers for weak directives or legacy gaps. Verify whether deprecated `ALLOW-FROM` directives are ignored, legacy browsers lack `X-Frame-Options` fallback, or `sandbox` attributes neutralize JS frame-busters. Stop once you have confirmed whether any framing restriction can be bypassed.

**Step 5 — Demonstrate UI redressing on a real action.** Overlay a benign decoy element over the target control inside the `<iframe>` using CSS positioning and opacity. Confirm that clicking the decoy triggers the underlying authenticated action. Stop once you have captured a working PoC and visual proof of the state change.

## 6. How to prove it

The smallest evidence set that holds up in a report: the HTTP response headers showing the missing or bypassable `X-Frame-Options` / `CSP frame-ancestors` directive, a minimal HTML proof-of-concept embedding the target URL in an `<iframe>` with a decoy overlay aligned over the sensitive control, and a screenshot or short video showing the decoy click triggering the state-changing action in an authenticated session.

## 7. False positives and dead ends

- **Framable static or public pages without state-changing actions** — missing framing headers on marketing pages, documentation, or public homepages are routinely closed as informative/N/A because there is no sensitive action to hijack.
- **CSRF token protections alone** — CSRF tokens do not prevent clickjacking, because the victim's browser submits the legitimate, token-bearing form inside the `<iframe>`; conversely, do not confuse a frameable page with a CSRF vulnerability.
- **JavaScript frame-busters without server headers** — client-side frame-busting scripts can often be bypassed with `iframe` `sandbox` attributes, whereas proper `X-Frame-Options` or `CSP frame-ancestors` headers enforce framing at the browser level.

## 8. What the read reports teach, in one line each

| Report ID | Severity | Variant | One-line lesson |
|---|---|---|---|
| 463695 | medium | frameable security warning interstitial page | Browser-rendered TLS certificate warning interstitials lacked anti-framing protections, enabling UI redressing to bypass security warnings. |
| 201848 | medium | missing framing protection on action | The photo deletion endpoint failed to send `X-Frame-Options` or `CSP frame-ancestors` headers, allowing unintended photo removal via a decoy click target. |
| 338569 | medium | missing legacy framing protection header | Relying solely on `CSP frame-ancestors` without `X-Frame-Options` left legacy browsers (Internet Explorer) vulnerable to account deletion and rating manipulation. |
| 953579 | low | clickjacking to self DOM XSS | Permissive framing combined with an unsafe DOM HTML sink in an API console allowed cross-origin UI redressing to trigger self DOM XSS. |

Full originals: https://hackerone.com/reports/<id> for each ID above.

## 9. Gaps and honesty

This chapter read all 100 reports in `classified/clickjacking/` (100 of 100; 0 smaller reports unread). Of the 100 read reports, 87 (87.0%) were on-topic and 13 were off-topic (`noise`: 8, `ui-spoofing`: 2, `xss`: 1, `html-injection`: 1, `css-injection`: 1). Only 3 variants met the `>= 3` on-topic threshold for the main table; 54 distinct variants had `< 3` on-topic reports and were excluded from the main table, including:

- `missing framing protection on form` (227837, 163753)
- `undisclosed UI redressing surface` (776932, 1199904)
- `unsupported X-Frame-Options ALLOW-FROM directive` (591432, 198622)
- `missing framing protection on login` / `unprotected login page framing` (971234, 1400405, 146948, 1331485)
- `missing framing protection on homepage` (168358, 661768)
- `missing X-Frame-Options header` (202797, 49888)
- `state-changing action ui redressing` (228295, 965141)
- Single-report variants: `missing framing protection on endpoint` (244697), `missing framing protection on action` (201848), `frameable security warning interstitial page` (463695), `missing legacy framing protection header` (338569), `missing framing protection on booking` (355859), `missing framing protection on storefront` (264125), `inconsistent framing protection across pages` (214087), `missing framing protection on web app` (1206138), `nested iframe framing bypass` (85624), `deprecated framing directive bypass` (658217), `OAuth authorization page framing` (737625), `state-changing action endpoint framing` (305128), `payment flow page framing` (921709), `application settings page framing` (1574017), `missing frame protection on admin page` (728004), `clickjacking to self DOM XSS` (953579), `missing framing header on public page` (163646), `missing framing header on account settings` (783191), `missing framing header on main domain` (197115), `missing framing header on static homepage` (1245972), `missing framing header on documentation page` (272387), `missing framing header on preferences page` (688546), `missing framing header on main site` (163888), `missing framing headers across public routes` (289246), `missing framing header on documentation site` (223391), `missing framing header on storefront page` (258283), `missing X-Frame-Options response header` (337219), `missing CSP frame-ancestors header` (712376), `iframe overlay on account settings` (1301113), `framable SSO login page` (318295), `framable public homepage without action` (179839), `framable OAuth login error flow` (639682), `framable public marketing page` (947690), `framable web3 subdomain via tester` (1195209), `site-wide missing anti-framing headers` (1185949), `framable authenticated embed endpoint` (244967), `framable account settings subdomain` (765355), `HTML editor frameset filter bypass` (285609), `missing framing protection on profile` (1198907), `missing framing protection on verification` (270454), `missing framing protection on SSO` (299009), `missing framing protection on card` (154963), `missing framing protection on deletion` (1294767), `sandboxed iframe framebuster bypass` (200419), `static hosting missing security headers` (149572), and `UI framing action hijack` (1416612).
