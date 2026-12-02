# Cross-site scripting (XSS) — testing playbook

> Built for authorized testing only, from publicly disclosed HackerOne reports. Every claim traces to a report ID; open it for the full original write-up.
> **Stats:** 1,718 reports in `classified/xss/` | 12 read (template chapter; on-topic % not separately extracted) | **Top surfaces:** reflected GET/POST parameters, echoed cookies, `postMessage` handlers, OAuth/SSO flows, outdated third-party components.

## 1. What this test is trying to learn

Whether any input you control — a parameter, a header, a cookie, a file name, a chat message, a value inside a JSON body — comes back into a page in a browser-executable form, or reaches a JavaScript sink that a crafted value can turn into code execution. The end state you are ruling in or out: script running in a victim's session on the target origin.

## 2. When to run it

Worth concentrated effort when the target has user-generated content rendered to other users (reviews, tickets, chat), file upload with preview/download, third-party embedded components (documentation viewers, analytics, chat widgets), SSO/OAuth sign-in flows, or admin panels displaying user-supplied strings (names, user agents, referers). Skip deep XSS hunting on pure JSON APIs consumed only by non-browser clients, unless a value flows into a web view or an HTML email.

When XSS overlaps with cross-origin or session-chaining surfaces, pair this chapter with [auth-bypass.md](auth-bypass.md) (OAuth/SSO account takeover), [csrf.md](csrf.md) (state-changing actions), and [open-redirect.md](open-redirect.md) (redirect and fragment-leak chains).

## 3. What you need already

A crawled site map from Burp Suite, at least two account tiers (regular user and, if scope allows, a second account to receive stored content), and a browser with developer tools open. For blind XSS you need an out-of-band callback collector (a self-hosted XSS hunter style endpoint), used only against in-scope hosts.

## 4. Where to look — surfaces ranked by how often the corpus supports them

| # | Surface | What you inspect | Report that proves it |
|---|---|---|---|
| 1 | Reflected parameters on every GET/POST, including non-obvious ones (search, filters, `redirect`, error pages, `POST`-reflected forms) | Response body: is your value echoed raw between HTML tags or inside an attribute? | 1003433 (reflected to POST via hidden form fields) |
| 2 | Cookies echoed into page HTML | Set a cookie, reload, view source; is the value reflected unescaped? | 2010530 (Yelp `guvo` cookie reflection, cookie smuggling via `?canary=`) |
| 3 | `postMessage` handlers | DevTools: `window.addEventListener("message"` without an `event.origin` check | 1081167 (Shopify GA proxy; cookie read/write without XSS) |
| 4 | OAuth / SSO flows | Where do `code`, `id_token`, `state` land — fragment, query, or postMessage? Can `response_type`/`response_mode` be changed? | 1567186 (Reddit Apple sign-in, one-click ATO) |
| 5 | Old third-party components | Version banners of Swagger UI, chat widgets, editors; check their known XSS advisories | 418823 (Zomato, old Swagger UI on `/documentation`) |
| 6 | Stored fields shown to staff/admins | Submit a marker string in name, user agent, referer, uploaded filename; check where it renders | 1091118 (blind XSS in Rocket.Chat livechat) |
| 7 | API responses rendered as HTML | Content-Type of JSON/XML endpoints; do browsers render them as HTML when navigated to directly? | 1719588 (Reddit API HTML injection) |

### How hunters actually found these

Recurring discovery behaviors from the read reports in this template chapter:

- **Probing non-obvious reflection channels:** Testing POST-only hidden form parameters (`1003433`) and echoed cookie values (`2010530`) when standard query parameters are properly encoded.
- **Auditing `postMessage` listeners in DevTools:** Searching loaded JavaScript for `addEventListener("message"` without `event.origin` validation and tracing data flow to cookie or DOM sinks (`1081167`).
- **Manipulating OAuth response modes:** Switching `response_type` or `response_mode` during social sign-in to land tokens in URL fragments readable by framed or same-site XSS (`1567186`).
- **Fingerprinting third-party widgets and blind sinks:** Checking version banners on `/documentation` or chat widgets against known advisories (`418823`) and planting callback markers in staff-visible support fields (`1091118`).

## 5. Procedure

**Step 1 — Inventory every reflection.** In Burp, send a unique marker (`kxltest123`) in every parameter and search all responses for it. Record the parameter, the reflection context (HTML body, attribute, JavaScript string, or comment), and whether the Content-Type is HTML. Stop when every parameter in your site map has a reflection verdict.

**Step 2 — Classify each reflection's context.** For each hit, determine which characters survive unencoded: quotes, angle brackets, and backslashes. The context decides which characters you need intact; for example, if `<` is encoded but `"` is not, attribute injection may still work. Stop once every reflected parameter has a list of unencoded characters and a viable or ruled-out injection context.

**Step 3 — Test the cookie surface separately.** Set a custom cookie with a marker, reload, and view source to see if it reflects unescaped. Next, test whether a query parameter copies into a cookie (such as `?canary=` copied into `yelpmainpaastacanary` to smuggle a `guvo` cookie in report 2010530). If a cookie reflects and a non-HttpOnly session cookie exists on the same origin, impact is immediate. Stop after testing all reflected cookies and any parameter-to-cookie copy paths.

**Step 4 — Audit every `postMessage` listener.** In DevTools, search loaded JavaScript for `addEventListener("message"` and check for `e.origin` or `event.origin` validation. A listener that reads `e.data` without validating origin accepts messages from any framing or opening origin (report 1081167 traced this to `document.cookie` writes via a Google Analytics queue). Even without script execution, a `postMessage` primitive that writes cookies or DOM is a finding. Stop once every listener's origin check and reachable sink is documented.

**Step 5 — Trace the SSO flow end to end.** Start a social sign-in and modify `response_type` and `response_mode` on the provider's authorization request before completing it. Check whether the app accepts fragment or query responses instead of `web_message`, placing tokens in the URL. Then check if any allowed origin has an XSS or framing quirk to read that URL (report 1567186 combined a fragment response with a sandboxed `redditmedia.com` iframe inheriting `window.name` for one-click ATO). Stop once you confirm whether tokens can be forced into a readable URL and read by another page.

**Step 6 — Fingerprint embedded components.** Record the exact version of every third-party widget—documentation viewers (Swagger UI), chat widgets (Rocket.Chat, LiveChat), analytics, and rich-text editors. Check each version against public XSS advisories (report 418823 exploited an outdated Swagger UI on `/documentation`). Components outside the main application origin are frequently missed by routine testing. Stop when every third-party widget's version is checked against known advisories.

**Step 7 — Plant blind XSS markers in staff-visible fields.** Where scope allows, submit harmless callback-bearing markers in fields viewed by staff: support tickets, display names, uploaded file names, and user agents. Confirm firing in your collector and record which backend page fired and which cookies were visible (report 1091118). Stop after submitting markers to all in-scope staff-visible fields and allowing a reasonable review window on your collector.

**Step 8 — Chain before you report.** Evaluate whether a low-severity XSS can reach a session cookie lacking `HttpOnly`, persist into an admin panel (report 2010530), or capture an OAuth code (Step 5). The corpus shows that chaining is what separates a $100 low-severity report from a $7,500+ critical finding. Stop once you have either proved the highest reachable impact chain or confirmed the XSS is isolated.

## 6. How to prove it

The smallest evidence set that holds up in a report: the request with the marker value, the response showing it unescaped, one screenshot of execution (a `document.domain` alert or your collector log with timestamp), and the impact chain — which cookie or token is reachable from the injected origin. No database dumps, no real user data.

## 7. False positives and dead ends

- **JSON API reflecting your input** — harmless unless the endpoint can be rendered as HTML by a browser (navigate to it directly and check Content-Type handling) or its output is injected into a page.
- **postMessage that only accepts non-sensitive actions** or validates origin correctly — in 1081167, the researcher explicitly documented dead ends (GA's structured-clone restrictions blocking plugin-based eval) rather than claiming them; do the same.
- **Self-XSS** in a field only you can see — unless you can show a path where another user or an admin renders it (stored field, blind backend), it is not reportable.
- **Encoded reflections** — the app encoding angle brackets in one context says nothing about cookies, headers, or a second render path. Keep testing surfaces, not just parameters.

## 8. What the read reports teach, in one line each

| Report ID | Severity | Variant | One-line lesson |
|---|---|---|---|
| 1719588 | critical | HTML injection (API response) | An API endpoint whose response browsers render as HTML; check Content-Type behavior, not just the body. |
| 1567186 | critical | OAuth + DOM XSS | OAuth response-mode switch plus a sandboxed iframe; tokens in fragments are read by more windows than the one that requested them. |
| 2010530 | high | Cookie reflection / Stored XSS | Cookie values reflected unescaped; a query parameter that plants a cookie is the delivery vehicle. |
| 1081167 | medium | DOM XSS (`postMessage`) | Unvalidated `postMessage` origin; the impact work is finding the reachable sink, not the listener itself. |
| 1003433 | medium | Reflected XSS (POST) | POST-only reflection found by auto-submitting a hidden form; test POST bodies even when the UI shows no input. |
| 1091118 | low | Blind XSS | Blind XSS fires in third-party chat backends; report quality came from documenting the firing context. |
| 418823 | low | Reflected XSS (3rd-party) | Outdated Swagger UI; every `/documentation` page is a component-version check. |

Full originals: https://hackerone.com/reports/<id> for each ID above.

## 9. Gaps and honesty

This chapter deep-read 12 of 1,718 XSS reports. The 12 were chosen by report length, not by representativeness; DOM XSS via client-side template engines and mutation XSS are present in the folder but under-sampled here. The next pass should read the `mobile` (WebView UXSS, e.g., 906433) and `graphQL` folders for adjacent patterns, and re-run the classifier on the 2,612 currently uncategorized reports to recover more XSS cases.
