# Web Cache Poisoning & Deception (web-cache) — testing playbook

> Built for authorized testing only, from publicly disclosed HackerOne reports. Every claim traces to a report ID; open it for the full original write-up.
> **Corpus stats:** 52 reports in `classified/web-cache/` | 52 read | 43 on-topic (82.7%) | Top variants: unreported cache poisoning DoS surface (3), unreported web cache deception surface (3), static extension path cache deception (2), unkeyed forwarded host header poisoning (2), undisclosed cache poisoning denial of service (2).

## 1. What this test is trying to learn

Whether an intermediary cache (CDN, reverse proxy, or application cache) either stores a crafted, attacker-influenced response and serves it to other users (cache poisoning — leading to XSS, redirects, or denial of service), or stores an authenticated, user-specific response under a public URL so an unauthenticated requester can retrieve it (web cache deception). The end state you are ruling in or out: shared cache state that crosses user or privilege boundaries.

## 2. When to run it

Run this test whenever the target sits behind a CDN or reverse proxy (`X-Cache`, `CF-Cache-Status`, `Age`, or `Via` headers), serves static or semi-static assets (JS chunks, CSS, font templates, embedded widgets), or exposes authenticated dynamic pages without `Cache-Control: no-store, private`. Skip deep cache testing on uncached APIs that return `Cache-Control: no-store` on every response directly from the origin.

Pair this with [request-smuggling.md](request-smuggling.md) when proxy and origin header parsing diverge, [xss.md](xss.md) when unkeyed inputs reflect into cached HTML or JS, and [dos.md](dos.md) when error responses are cacheable.

## 3. What you need already

An intercepting proxy (such as Burp Suite) to inspect response headers and replay requests, a cache-busting query parameter (e.g., `?cb=test123`) so you do not poison live user traffic while probing, and two browser contexts (one authenticated, one unauthenticated/private) for testing web cache deception.

## 4. Where to look — surfaces ranked by how often the corpus supports them

| # | Surface | What you inspect | Report(s) that prove it |
|---|---|---|---|
| 1 | Unreported cache poisoning DoS surface | Cacheable endpoints or static assets where unkeyed inputs or malformed requests trigger error or empty responses that the cache stores | 1346618, 291012, 1219038 |
| 2 | Unreported web cache deception surface | Authenticated dynamic endpoints where path or extension handling causes a proxy to store user-specific responses as public static assets | 1530066, 1343086, 1185028 |

### How hunters actually found these

- **Probing unkeyed headers with a cache-buster** — testing `X-Forwarded-Host`, forwarded scheme/port headers, cloud routing headers, malformed header names, or method-override headers alongside a cache-busting query parameter while watching CDN cache headers (`Age`, `X-Cache`) (303730, 504514, 728664, 942629, 1160407, 1795197).
- **Appending nonexistent static extensions to authenticated paths** — requesting dynamic user, confirmation, or collection endpoints with trailing `.css` or `.js` filenames and re-requesting the URL in a private session to spot cached user data or 404 pages (439021, 397508, 631589, 1271944).
- **Re-testing patched endpoints for parser mismatches** — revisiting embedded widget or JS endpoints from prior reports with null bytes, array-formatted query parameters, or UTF-8 character-vs-byte length discrepancies (334709, 350847, 326639).
- **Polling clean requests after looped or concurrent probes** — sending repeated or concurrent requests with modified `Host` ports or external forwarding headers and checking unheadered follow-up responses for persistence (1096609, 977851, 429747).
- **Auditing missing cache-control headers behind CDNs** — noticing dynamic pages exposing CSRF tokens or usernames without cache-prevention headers, or testing static JS/CSS assets for CDN caching anomalies (260697, 1581454).

## 5. Procedure

**Step 1 — fingerprint caching behavior safely.** Send a baseline GET request to candidate endpoints (homepage, static JS/CSS assets, embedded widgets, dynamic authenticated pages) with a unique cache-busting query parameter. Inspect `Age`, `X-Cache`, `CF-Cache-Status`, and `Cache-Control` across two consecutive requests to confirm a miss-to-hit transition. Stop if no shared cache layer is present.

**Step 2 — test unkeyed inputs for cache poisoning.** Add candidate unkeyed inputs (forwarding headers, routing headers, method-override headers, or non-standard host ports) alongside your cache-buster on cacheable endpoints. Check whether the response body, redirect target, or status code changes, then immediately replay the clean cache-busted request without the extra header. Confirm poisoning if the modified response persists; stop testing that input if the clean follow-up returns the unmodified baseline.

**Step 3 — test cache-poisoned denial of service (CPDoS) carefully.** Check whether invalid routing values, oversized headers, malformed header names, or method-override headers paired with a cache-buster cause the origin to return an error (404 or 502) or empty body that the CDN caches. Replay the clean cache-busted URL to confirm the error persists. Stop as soon as a single cache-busted URL reproduces the cached error; never test CPDoS without a cache-buster on production routes.

**Step 4 — test web cache deception on authenticated pages.** Request dynamic authenticated endpoints containing user identifiers or CSRF tokens with a trailing static file extension appended to the path. Check whether the origin still returns authenticated content (or a 404 page with user details) and whether the proxy caches it, then replay the exact URL in an unauthenticated private session to confirm the leak. Stop if the origin rejects the appended extension or the proxy does not cache the response.

**Step 5 — assess impact and stop.** Determine whether the cached response delivers executable script (stored XSS), leaks sensitive session/CSRF data, or causes persistent unavailability. Once you have a clean, reproducible cache-busted PoC, stop testing that surface.

## 6. How to prove it

The smallest evidence set that holds up in a report: the cache-busted request containing the unkeyed input or path suffix, the resulting response showing the altered or authenticated content, and a subsequent clean/unauthenticated request to the same cache-busted URL showing a cache hit (`Age` > 0 or `X-Cache: Hit`) serving the poisoned or leaked response.

## 7. False positives and dead ends

- **Unkeyed reflection without caching** — if the response reflects your header or parameter only on the request that carried it, and the clean follow-up request returns the normal response, it is not cache poisoning.
- **Private/browser-only caching** — `Cache-Control: private` means only the user's browser caches the response; it is not shared web cache deception unless an intermediary proxy ignores it.
- **Self-inflicted errors on uncached routes** — triggering a 404 or 502 that is not stored by the CDN (verified by a clean follow-up returning 200) is not CPDoS.

## 8. What the read reports teach, in one line each

| Report ID | Severity | Variant | One-line lesson |
|---|---|---|---|
| 1160407 | high | method override header cache poisoning | The CDN excluded the HTTP method-override header from the cache key and permitted unauthenticated PURGE requests while the origin honored the header to return empty responses. |
| 394016 | high | unkeyed forwarded host header poisoning | The application renders an unkeyed forwarded host header unescaped into HTML attributes while the HTTP response is cached across users. |
| 303730 | high | unkeyed forwarded host header poisoning | The server reflects an unkeyed forwarded host header into cached page attributes that client-side JavaScript uses to fetch and render unescaped external JSON. |
| 1795197 | high | unkeyed forwarded scheme host poisoning | The CDN omits forwarded scheme and host headers from the cache key while the origin uses them to generate cacheable redirect responses. |
| 942629 | high | unkeyed malformed header cache poisoning | The caching layer stores backend 502 error responses triggered by unkeyed malformed HTTP request headers. |
| 728664 | high | unkeyed routing header CPDoS | The CDN forwarded an unkeyed internal instance-routing header to the origin router and cached the resulting 404 error responses. |
| 350847 | medium | UTF-8 expansion cache poisoning DoS | The server validated URI length based on decoded character count rather than the re-encoded byte length reflected into the cached response. |
| 326639 | medium | array query parameter cache poisoning | The CDN normalized or ignored array parameter brackets in the cache key while the origin reflected the malformed parameters into a cacheable JavaScript response. |
| 334709 | medium | null byte parameter cache poisoning | The application failed to reject or strip null bytes and excessive parameter lengths before reflecting query values into a cacheable JavaScript response. |
| 1096609 | medium | unkeyed host port cache poisoning | The cache key omits the port portion of the Host header while the origin embeds the full Host value into cached response links. |
| 1271944 | low | path confusion web cache deception | The caching layer stored responses based solely on the trailing static file extension while the origin returned a 404 page containing authenticated user data without preventing caching. |

Full originals: https://hackerone.com/reports/<id> for each ID above.

## 9. Gaps and honesty

This chapter read all 52 reports in `classified/web-cache/` (0 smaller reports unread). Of the 52 read, 43 (82.7%) were on-topic and 9 were off-topic (`host-header-injection`: 3, `request-smuggling`: 2, `http-smuggling`: 1, `cryptographic-issue`: 1, `info-disclosure`: 1, `noise`: 1).

Only 2 variants met the `>= 3` on-topic threshold for the main surface table, and both were unreported/undisclosed surfaces in the corpus excerpts. The remaining 33 distinct variants had `< 3` on-topic reports each: `static extension path cache deception` (2: 439021, 397508), `unkeyed forwarded host header poisoning` (2: 394016, 303730), `undisclosed cache poisoning denial of service` (2: 1976449, 1173153), `unkeyed forwarding header cache poisoning` (2: 977851, 429747), `null byte parameter cache poisoning` (1: 334709), `UTF-8 expansion cache poisoning DoS` (1: 350847), `oversized header cache poisoning DoS` (1: 1183263), `missing cache-control web cache deception` (1: 260697), `proxy response cache poisoning` (1: 824753), `unkeyed forwarded host cache poisoning` (1: 504514), `unkeyed routing header CPDoS` (1: 728664), `unkeyed version header cache poisoning` (1: 1025575), `path confusion web cache deception` (1: 1271944), `static asset CDN cache poisoning` (1: 1581454), `array query parameter cache poisoning` (1: 326639), `unspecified web cache poisoning` (1: 1010858), `method override header cache poisoning` (1: 1160407), `unkeyed host port cache poisoning` (1: 1096609), `undisclosed web cache deception` (1: 1698316), `undisclosed static asset cache poisoning` (1: 1181946), `unkeyed malformed header cache poisoning` (1: 942629), `unkeyed forwarded scheme host poisoning` (1: 1795197), `static extension web cache deception` (1: 631589), `unkeyed header redirect DoS poisoning` (1: 409370), `client library host header caching` (1: 137756), `unrecognized extension cache deception bypass` (1: 1391635), `web cache deception leakage` (1: 1484468), `web cache poisoning injection` (1: 1621540), `web cache poisoning XSS` (1: 1424094), `host header cache poisoning` (1: 277192), `web cache deception XSS` (1: 504261), `web cache poisoning DoS` (1: 622122), and `web cache deception` (1: 2265400).
