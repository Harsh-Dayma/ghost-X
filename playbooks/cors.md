# Cross-Origin Resource Sharing (cors) — testing playbook

> Built for authorized testing only, from publicly disclosed HackerOne reports. Every claim traces to a report ID; open it for the full original write-up. Sources: classified/cors/ (58 reports; 58 largest read, 41 on-topic).

## 1. What this test is trying to learn

Whether an application, API gateway, reverse proxy, or microservice implements insecure Cross-Origin Resource Sharing (CORS) access control policies that instruct modern web browsers to relax the Same-Origin Policy (SOP). Specifically, this test identifies whether endpoints reflect arbitrary, client-controlled `Origin` request headers into `Access-Control-Allow-Origin` response headers, validate origins with permissive or flawed regular expressions, or configure `Access-Control-Allow-Origin: *` while exposing sensitive functionality, especially when paired with `Access-Control-Allow-Credentials: true` or unkeyed origin caching. The end state you are ruling in or out:
- Cross-origin unauthorized reading of private user records, account metadata, or sensitive personal data (`1005374`, `1530581`, `995144`, `1199527`, `2332728`);
- Full account takeover via cross-origin exfiltration of secret API keys, authentication tokens, or session identifiers (`733017`);
- Credentialed cross-origin interaction with authentication, login, or workspace management interfaces (`1771149`, `1199527`);
- Cross-origin exfiltration of real-time messaging, chat, or WebSocket communication tokens and configuration metadata (`859688`, `372452`, `311805`, `417453`);
- Unauthorized harvesting of tracking tokens or user session identifiers from analytics endpoints (`954512`);
- Web cache poisoning or denial of service caused by unkeyed caching of reflected `Origin` headers without proper `Vary: Origin` response controls (`591302`, `921704`, `288912`, `417453`);
- Origin validation bypasses enabling third-party domains to masquerade as trusted partners via prefix, suffix, or substring validation weaknesses (`426147`, `1192147`, `168574`);
- Unrestricted cross-origin user enumeration or visitor data harvesting via overly permissive public API endpoints (`772744`, `769058`, `1092125`, `1188684`).

## 2. When to run it

Worth concentrated effort on any web application, single-page application (SPA), or API architecture where browsers communicate across distinct origins or subdomains, especially when the target:
- Exposes authenticated REST, JSON, or XML APIs returning sensitive user details, profile information, or tenant metadata (`1005374`, `470298`, `1530581`, `995144`, `2332728`, `1183601`);
- Operates dedicated key-management, API credential, or personal access token portals (`733017`);
- Serves authentication workflows, login endpoints, or session-establishment routes (`1771149`);
- Exposes internal user dashboards, workspace consoles, or project management views (`1199527`, `235200`);
- Provides real-time polling services, chat infrastructure, or WebSocket handshake/info routes (`859688`, `372452`, `311805`, `417453`);
- Handles analytics logging, event tracking, or oEmbed metadata services (`954512`, `1187543`);
- Uses multi-tier caching architectures, edge proxies, or Content Delivery Networks (CDNs) where CORS response headers might be stored without varying on request origin (`591302`, `921704`, `288912`);
- Relies on custom origin validation filters, subdomain wildcard policies, or partner allowlists across brand properties (`426147`, `1192147`, `168574`);
- Exposes unauthenticated user-lookup or visitor tracking endpoints (`772744`, `769058`, `1092125`, `1188684`).

Skip deep CORS testing on completely static asset domains (serving public images, static CSS bundles, or font files) that handle no user data and maintain no session state, unless intermediate caching layers can be poisoned to deny legitimate client origins access to site assets.

## 3. What you need already

- An intercepting HTTP proxy (such as Burp Suite) configured to capture HTTP traffic, inspect response headers, and inject custom `Origin` request headers across GET, POST, and OPTIONS requests;
- At least one authenticated test account (plus session cookies, bearer tokens, or ambient browser credentials) to verify whether private endpoints expose authenticated responses to external callers (`1005374`, `733017`, `995144`);
- An authorized external test domain or local HTTP server under your control capable of serving custom HTML and JavaScript to simulate third-party cross-origin requests (`fetch()` or `XMLHttpRequest` with `credentials: 'include'` / `withCredentials = true`) in a genuine browser runtime (`733017`, `859688`, `372452`, `772744`);
- Browser developer tools with the Console and Network panels open to observe preflight `OPTIONS` requests, CORS header parsing errors, and cross-origin response access;
- A list of test origin variations designed to evaluate validation logic (e.g. prefix matches, suffix matches, null origins, and substring variants) when auditing custom origin-checking routines (`426147`, `1192147`, `168574`).

## 4. Where to look — surfaces ranked by how often the corpus supports them

Note: In `cors_summary.md`, exactly 2 variants reach the `>= 3` report threshold (`arbitrary origin reflection with credentials` with 7 reports and `credentialed arbitrary origin reflection` with 3 reports, totaling 10 reports). All remaining 27 variants have `< 3` on-topic reports each (4 with 2 reports; 23 with 1 report, totaling 31 reports) and are documented in Section 9 (Gaps and honesty) rather than the main procedure table.

| # | Surface | What you inspect | Report(s) that prove it |
|---|---|---|---|
| 1 | Arbitrary origin reflection with credentials on REST & authenticated service endpoints (7 reports) | Inject untrusted `Origin` headers on authenticated REST API GET/POST requests, login form endpoints, and token services; inspect whether the server dynamically echoes the injected origin in `Access-Control-Allow-Origin` while returning `Access-Control-Allow-Credentials: true` | 1005374, 1771149, 2332728, 470298, 1530581, 995144, 733017 |
| 2 | Credentialed arbitrary origin reflection across dashboards, WebSocket info, & tracking endpoints (3 reports) | Supply arbitrary `Origin` headers on authenticated dashboard routes, WebSocket setup/info endpoints, and analytics tracking endpoints (including via `OPTIONS` preflight requests); check for origin reflection with credentials enabled | 1199527, 859688, 954512 |

## 5. Procedure

**Step 1 — inventory authenticated endpoints, login forms, and stateful API routes.** Map the target application across routine browsing, authentication, dashboard navigation, and API interactions (`1005374`, `1199527`, `1530581`). Filter proxy history to identify endpoints handling sensitive information:
1. *Credential and token services*: endpoints displaying user API keys, secret credentials, or personal access tokens (`733017`);
2. *REST & JSON web services*: endpoints serving user profiles, account metadata, and private records (`1005374`, `470298`, `1530581`, `2332728`, `995144`);
3. *Authentication interfaces*: login POST routes and session initialization forms (`1771149`);
4. *Real-time and tracking services*: WebSocket connection/info endpoints (`859688`) and analytics tracking endpoints (`954512`);
5. *Administrative and user dashboards*: authenticated dashboard routes and workspace views (`1199527`).
Stop once every stateful or sensitive API endpoint has a recorded baseline request in your intercepting proxy.

**Step 2 — probe for arbitrary origin reflection across GET and POST endpoints.** Intercept requests to sensitive endpoints in your proxy and inject an external, third-party `Origin` header (such as `https://attacker.example.com`):
1. *GET requests*: test authenticated JSON, XML, and REST endpoints by supplying the external `Origin` (`1005374`, `470298`, `1530581`, `995144`, `1199527`, `2332728`). Observe whether the server blindly reflects the supplied origin in `Access-Control-Allow-Origin`.
2. *POST and login requests*: submit requests to form handlers, login routes, or stateful actions with an external `Origin` (`1771149`). Check whether the server echoes the caller's origin into the CORS response header.
3. *Token and key endpoints*: test credential management routes to verify if origin reflection is enabled on privileged secret-retrieval endpoints (`733017`).
Stop when the origin reflection behavior across all sensitive endpoints is cataloged.

**Step 3 — evaluate the credentials configuration (`Access-Control-Allow-Credentials`).** For every endpoint that reflects the supplied origin, check the accompanying CORS headers:
1. *Credentials header verification*: inspect the response for `Access-Control-Allow-Credentials: true` (`1005374`, `1771149`, `2332728`, `470298`, `1530581`, `995144`, `733017`, `1199527`).
2. *Authentication binding*: verify whether the endpoint utilizes cookie-based session identifiers or HTTP authentication that modern browsers transmit during credentialed cross-origin requests.
3. *Missing allowlist verification*: confirm that the server does not enforce a strict allowlist of trusted origins, but instead dynamically adopts any value provided in the client's `Origin` header.
Stop when all endpoints reflecting arbitrary origins with credentials enabled are confirmed.

**Step 4 — test OPTIONS preflight handling on non-simple methods and real-time endpoints.** Some modern APIs and streaming services only process CORS policies through preflight negotiations:
1. *Preflight probing*: send an `OPTIONS` request to the target endpoint specifying an untrusted `Origin`, `Access-Control-Request-Method: GET` (or `POST`), and any custom headers used by the application (`954512`). Check if the preflight response returns `Access-Control-Allow-Origin` echoing your origin with `Access-Control-Allow-Credentials: true`.
2. *WebSocket and real-time routes*: test WebSocket info or handshake negotiation endpoints (`859688`) using modified origin headers to verify whether cross-origin scripts can read connection tokens or establish authenticated communications.
Stop when preflight CORS responses and real-time endpoint policies have been audited.

**Step 5 — verify cross-origin read capability from an external test origin.** To confirm that browser Same-Origin Policy protections are bypassed in practice:
1. *Stage test page*: host a minimal HTML test page on an external test domain within your control (`733017`, `859688`).
2. *Execute credentialed request*: write a benign JavaScript script executing an asynchronous cross-origin request (`fetch()` with `credentials: 'include'` or `XMLHttpRequest` with `withCredentials = true`) targeting the vulnerable endpoint while authenticated in your browser session (`733017`, `859688`).
3. *Observe browser access*: confirm that the browser allows the JavaScript script on the external domain to read and inspect the response body without being blocked by CORS enforcement (`733017`, `1005374`).
Stop when cross-origin response readability is proven in an actual browser execution context.

**Step 6 — trace data sensitivity and establish the impact chain.** Evaluate the security impact of the exposed endpoint:
1. *Secret token exfiltration*: if the endpoint exposes API keys, signing tokens, or sensitive credentials, verify whether stealing these tokens enables full account takeover or unauthorized API access (`733017`).
2. *Private data disclosure*: if the endpoint exposes user profiles, private account settings, or organizational data, document the scope of confidential information leakage (`1005374`, `1199527`, `1530581`).
3. *Secondary action chaining*: evaluate whether credentials or tokens retrieved via CORS allow the tester to execute secondary state-changing operations where CSRF protections otherwise hinder direct cross-origin submission.
Stop when the full impact chain from origin reflection to data exposure or account takeover is established.

## 6. How to prove it

The smallest evidence set that demonstrates a genuine, high-impact CORS misconfiguration without disrupting application availability or accessing unauthorized user data:
- The raw HTTP request sent to the sensitive endpoint showing the injected external `Origin` header, paired with the raw HTTP response showing the exact origin echoed in `Access-Control-Allow-Origin` and `Access-Control-Allow-Credentials: true` (`1005374`, `1771149`, `2332728`, `470298`, `1530581`);
- A screenshot or console log from an external test domain executing a credentialed cross-origin read (`fetch()` or `XMLHttpRequest`), demonstrating that JavaScript running on the external origin successfully accessed the response body (`733017`, `859688`);
- A clear impact statement specifying the exact nature of the exposed data (e.g. personal API keys leading to account takeover as in `733017`, or private user account details as in `1005374`);
- No bulk automated scraping, no accessing third-party customer records, and no destructive modification of account state.

## 7. False positives and dead ends

- **Wildcard `Access-Control-Allow-Origin: *` on public or unauthenticated assets**: A wildcard origin policy is standard and safe on public static assets (such as fonts, stylesheets, public documentation, or real-time transport metadata as in `163491`, `310579`). Browsers explicitly reject credentialed requests (`withCredentials = true`) when a wildcard origin is returned. Unless unauthenticated data is sensitive or cache poisoning is possible, wildcard CORS is not a vulnerability.
- **Origin reflection without `Access-Control-Allow-Credentials: true`**: When an endpoint reflects an arbitrary `Origin` header in `Access-Control-Allow-Origin` but omits `Access-Control-Allow-Credentials` (or sets it to `false`), browsers refuse to expose ambient cookies or HTTP authentication headers on cross-origin requests. An external attacker cannot read authenticated user records through this behavior. It is only relevant if unauthenticated data is confidential or if responses are cached without `Vary: Origin` (`288912`, `417453`).
- **Unauthenticated public endpoints echoing Origin**: Public endpoints that return non-sensitive, publicly accessible information (such as public oEmbed metadata in `1187543` or open user-directory lookups in `1194280`, `1092125`) reflecting the `Origin` header. While strict allowlisting is best practice, the real-world security impact is negligible unless sensitive user-specific data or state modification is achievable.
- **Preflight reflections not supported by actual requests**: An endpoint or intermediary proxy might echo an arbitrary origin during an `OPTIONS` preflight request, but the backend application server might subsequently reject the actual `GET` or `POST` request or omit CORS headers on the stateful response (`954512`). Always test both the preflight and the actual credentialed request end-to-end.
- **Non-sensitive real-time polling data**: Endpoints that stream public or non-sensitive status updates may configure permissive CORS headers without exposing confidential customer state (`372452`, `311805`).
- **Off-topic vulnerability confusion in bug bounty archives**: Of the 58 reports in the folder, 17 were off-topic (8 `access-control`, 2 `idor`, 2 `info-disclosure`, 1 `subdomain-takeover`, 1 `postmessage`, 1 `noise`, 1 `mitm`, 1 `crlf-injection`). For instance, subdomain takeovers allowing cross-origin requests (`1018790`) or postMessage event listener flaws are distinct vulnerabilities and must not be conflated with server-side CORS header misconfigurations.

## 8. What the read reports teach, in one line each

- 733017 — API token listing endpoints that dynamically reflect arbitrary origins with credentials enabled permit cross-origin key exfiltration resulting in full account takeover.
- 1005374 — REST API GET endpoints that reflect untrusted client-supplied origins with credentials enabled expose sensitive account details to third-party domains.
- 1771149 — login form POST handlers reflecting external domain origins alongside enabled credentials expose authentication workflows to cross-origin interception.
- 470298 — JSON web service APIs that dynamically reflect arbitrary client origins while allowing credentials fail to enforce explicit domain allowlists.
- 1530581 — appending REST API routes and injecting custom Origin headers reveals unvalidated origin reflection with credentials enabled.
- 995144 — authenticated endpoints reflecting untrusted Origin headers in Access-Control-Allow-Origin allow third-party scripts to access private responses.
- 1199527 — authenticated dashboard routes reflecting arbitrary origins with credentials enabled permit unauthorized third-party cross-origin data reads.
- 859688 — WebSocket info and handshake endpoints echoing external origins with credentials enabled allow cross-origin extraction of connection tokens.
- 954512 — analytics tracking endpoints reflecting arbitrary origins on OPTIONS preflight requests with credentials enabled expose tracking session parameters.
- 591302 — cached REST API endpoints echoing Origin headers without keying the cache on Origin cause cross-origin responses to be cached for other clients.
- 426147 — origin validation checking only for a substring match of the target domain allows attackers to bypass restrictions using lookalike registered domains.
- 168574 — subdomain validation checking only that an Origin ends with the target domain without a leading dot permits bypass via unassociated domains.
- 772744 — user-listing REST APIs with overly permissive CORS configurations permit external domains to enumerate account records via credentialed cross-origin requests.
- 288912 — polling endpoints trusting arbitrary origins without an allowlist and omitting Vary: Origin risk poisoning shared HTTP caches.

Full originals: https://hackerone.com/reports/<id> for each ID above.

## 9. Gaps and honesty

This chapter reflects reading **all 58 reports** in `classified/cors/` (**0 smaller reports remain unread**). Of the 58 read, **41 (70.7%) were on-topic CORS misconfigurations** and **17 (29.3%) were off-topic**, broken down as: `access-control` (8 reports), `idor` (2 reports), `info-disclosure` (2 reports), `subdomain-takeover` (1 report), `postmessage` (1 report), `noise` (1 report), `mitm` (1 report), and `crlf-injection` (1 report).

Across the 41 on-topic reports, `cors_summary.md` recorded **29 distinct variant labels**. Exactly **2 raw variants** reached the `>= 3` report threshold (`arbitrary origin reflection with credentials` with 7 reports and `credentialed arbitrary origin reflection` with 3 reports, totaling 10 reports). The remaining **27 raw variant labels have `< 3` on-topic reports** (4 with 2 reports; 23 with 1 report, totaling 31 reports) and are held in this section rather than as standalone main procedure entries:

- **2-report variants (4 variants, 8 reports):**
  - `unkeyed origin header cache poisoning` (`591302`, `921704`)
  - `wildcard origin policy on endpoint` (`163491`, `310579`)
  - `arbitrary origin reflection on API` (`1183601`, `1187543`)
  - `undisclosed origin validation misconfiguration` (`1707616`, `1188684`)
- **Single-report variants (23 variants, 23 reports):**
  - `permissive credentials header configuration` (`1716286`)
  - `unspecified origin validation flaw` (`426165`)
  - `arbitrary origin trust misconfiguration` (`235200`)
  - `unverified origin validation failure` (`1404986`)
  - `arbitrary origin reflection on public API` (`1194280`)
  - `permissive public API origin policy` (`1092125`)
  - `arbitrary origin trust without vary header` (`288912`)
  - `arbitrary origin reflection on endpoint` (`311805`)
  - `arbitrary origin reflection without vary` (`417453`)
  - `permissive REST API origin policy` (`896093`)
  - `weak origin substring validation` (`426147`)
  - `permissive CORS on user enumeration API` (`772744`)
  - `permissive cross-origin visitor data exposure` (`769058`)
  - `prefix origin validation bypass` (`1192147`)
  - `credentialed cross-origin polling endpoint` (`372452`)
  - `suffix origin validation bypass` (`168574`)
  - `unverified SOP bypass claim` (`867436`)
  - `arbitrary browser extension origin trust` (`412490`)
  - `unspecified CORS origin misconfiguration` (`879582`)
  - `unspecified CORS user data exposure` (`317391`)
  - `unspecified CORS credential exposure` (`219014`)
  - `unspecified CORS validation bypass` (`1001951`)
  - `unspecified portal CORS misconfiguration` (`1006524`)

What remains unread: **0 smaller reports unread** (all 58 reports in the folder were read). Future testing passes should cross-reference the `access-control`, `csrf`, and `info-disclosure` chapters for related cross-origin authorization bypasses, cache poisoning side effects, and credential-leaking API routes.
