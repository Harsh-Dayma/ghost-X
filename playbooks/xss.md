# Cross-site scripting (XSS) — testing playbook

> Built for authorized testing only, from publicly disclosed HackerOne reports. Every claim traces to a report ID; open it for the full original write-up. Sources: classified/xss/ (1,720 reports); this chapter deep-reads the 12 most detailed.

## 1. What this test is trying to learn

Whether any input you control — a parameter, a header, a cookie, a file name, a chat message, a value inside a JSON body — comes back into a page in a browser-executable form, or reaches a JavaScript sink that a crafted value can turn into code execution. The end state you are ruling in or out: script running in a victim's session on the target origin.

## 2. When to run it

Worth concentrated effort when the target has any of: user-generated content rendered to other users (reviews, tickets, chat), file upload with preview/download, third-party embedded components (documentation viewers, analytics, chat widgets), SSO/OAuth sign-in flows, or admin panels that display user-supplied strings (names, user agents, referers). Skip deep XSS hunting on pure JSON APIs consumed only by non-browser clients, unless a value flows into a web view or an HTML email.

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

## 5. Procedure

**Step 1 — inventory every reflection.** In Burp, send each unique parameter value `kxltest123`. Search all responses for `kxltest123`. Record: parameter, context it appears in (HTML body, attribute, JavaScript string, comment), and whether the response's Content-Type is HTML. Stop when every parameter in your site map has a reflection verdict.

**Step 2 — classify each reflection's context.** For each hit, determine what characters survive the round trip: quotes, angle brackets, backslashes. The context (tag body, attribute value, JS string) decides which characters you need intact. If the response encodes `<` but not `"`, an attribute-injection may still be possible — note it and continue; do not declare the app safe because one context is encoded.

**Step 3 — test the cookie surface separately.** Cookies often skip the server-side escaping applied to parameters. Set a custom cookie with a marker, reload, and view source. Then test whether the application lets you set one cookie's value through another channel — a query parameter that is copied into a cookie (Yelp's `?canary=` copied into `yelpmainpaastacanary`, letting the attacker smuggle a `guvo` cookie past cookie parsing, report 2010530). If a cookie is reflected and a non-HTTPOnly session cookie exists on the same origin, impact is immediate.

**Step 4 — audit every `postMessage` listener.** In DevTools, search loaded JavaScript for `addEventListener("message"` and for `e.origin`/`event.origin` comparisons. A listener that reads `e.data` without validating `e.origin` accepts messages from any origin that can frame or open the page. Trace what the data controls — in report 1081167 it reached a Google Analytics call queue and from there `document.cookie` writes. Even without script execution, a postMessage primitive that writes cookies or DOM is a finding.

**Step 5 — trace the SSO flow end to end.** Start a social sign-in, and before completing it, modify `response_type` and `response_mode` on the provider's authorization request. Check whether the application enforces only its expected mode (`web_message` / postMessage) or also accepts fragment or query responses that place tokens in the URL. Then find any origin that both (a) is allowed to receive or read the URL and (b) has an XSS or same-origin quirk — in report 1567186, a sandboxed `redditmedia.com` iframe that inherited `window.name` from its parent combined with a fragment response mode to leak the Apple sign-in code to the attacker. This step is what turns a low-severity XSS into a one-click account takeover.

**Step 6 — fingerprint embedded components.** For every third-party widget — documentation (Swagger), chat (Rocket.Chat, LiveChat), analytics, rich-text editors — record the exact version and check it against public advisories. Report 418823 was simply an outdated Swagger UI accepting a crafted definition document; report 1091118 was a Rocket.Chat livechat widget firing on the support domain. Components outside the main application origin are frequently missed by the program's own testing.

**Step 7 — plant blind XSS markers in staff-visible fields.** Where scope allows, submit harmless callback-bearing markers in fields an administrator or agent will later view in a backend tool: support tickets, display names, uploaded file names, user agent. Confirm firing through your collector. The mark of a good blind XSS report (1091118) is documenting exactly which backend page fired, with which cookies visible, not just that a callback arrived.

**Step 8 — chain before you report.** A reflected XSS on a forgotten subdomain is low severity alone. Before writing it up, spend the effort to chain: does a session cookie lack HttpOnly (cookie theft)? Does an admin panel on the same origin render the same store (report 2010530 chained cookie reflection + parsing confusion into a persistent XSS that installed a keylogger on the business login page)? Can the XSS receive an OAuth code (step 5)? The corpus shows the difference between an accepted $100 report and a $7,500+ one is usually the chain, not the injection.

## 6. How to prove it

The smallest evidence set that holds up in a report: the request with the marker value, the response showing it unescaped, one screenshot of execution (a `document.domain` alert or your collector log with timestamp), and the impact chain — which cookie or token is reachable from the injected origin. No database dumps, no real user data.

## 7. False positives and dead ends

- **JSON API reflecting your input** — harmless unless the endpoint can be rendered as HTML by a browser (navigate to it directly and check Content-Type handling) or its output is injected into a page.
- **postMessage that only accepts non-sensitive actions** or validates origin correctly — in 1081167, the researcher explicitly documented dead ends (GA's structured-clone restrictions blocking plugin-based eval) rather than claiming them; do the same.
- **Self-XSS** in a field only you can see — unless you can show a path where another user or an admin renders it (stored field, blind backend), it is not reportable.
- **Encoded reflections** — the app encoding angle brackets in one context says nothing about cookies, headers, or a second render path. Keep testing surfaces, not just parameters.

## 8. What the read reports teach, in one line each

- 1003433 — POST-only reflection found by auto-submitting a hidden form; test POST bodies even when the UI shows no input.
- 2010530 — cookie values reflected unescaped; a query parameter that plants a cookie is the delivery vehicle.
- 1081167 — unvalidated postMessage origin; the impact work is finding the reachable sink, not the listener itself.
- 1567186 — OAuth response-mode switch plus a sandboxed iframe; tokens in fragments are read by more windows than the one that requested them.
- 418823 — outdated Swagger UI; every `/documentation` page is a component-version check.
- 1091118 — blind XSS fires in third-party chat backends; the report quality came from documenting the firing context.
- 1719588 — an API endpoint whose response browsers render as HTML; check Content-Type behavior, not just the body.

Full originals: https://hackerone.com/reports/<id> for each ID above.

## 9. Gaps and honesty

This chapter deep-read 12 of 1,720 XSS reports. The 12 were chosen by report length, not by representativeness; DOM XSS via client-side template engines and mutation XSS are present in the folder but under-sampled here. The next pass should read the `mobile` (WebView UXSS, e.g., 906433) and `graphQL` folders for adjacent patterns, and re-run the classifier on the 2,612 currently uncategorized reports to recover more XSS cases.
