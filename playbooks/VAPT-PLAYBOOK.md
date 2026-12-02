# VAPT Field Playbook (`VAPT-PLAYBOOK`)

> **Authorized testing only.** This is the master field manual for an authorized web, API, and client assessment. It is not a second copy of the 28 vulnerability chapters—it tells you how to scope an engagement, map the visible application into surfaces, pick the right chapters in testing order, and document findings cleanly.

---

## 1. How to Use This Book

Do **not** run all 28 chapters blindly against every target. Blindly running every check wastes time on non-existent surfaces (for example, testing GraphQL or JWTs on a cookie-only static form site, or testing prototype pollution on a non-JavaScript backend) and creates unnecessary noise.

Instead, work **surface-first**:

1. **Complete Intake (Section 2)** before sending any test traffic so you know your boundaries, accounts, and rate limits.
2. **Map the Application (Section 3)** using your proxy history, browser DevTools, and client bundles to inventory the surfaces the application actually exposes.
3. **Follow the Test Order (Section 4)** for each observed surface, opening only the chapters that match what you can see. Use [CROSS-REFERENCE.md](CROSS-REFERENCE.md) when you need a quick matrix of specific sub-surfaces.
4. **Consult the Chapter Digests (Section 5)** for each selected chapter's intent and top three highest-confidence places to look, then open the linked `playbooks/<class>.md` chapter for full procedure and verification steps.
5. **Write Findings to Standard (Section 6)** using the smallest number of ordinary requests and zero exploit code.
6. **Account for Coverage Gaps (Section 7)** when assessing confidence or deciding whether a surface needs extra manual depth beyond what the corpus-backed chapters cover.

---

## 2. Intake

Record these five items in your engagement notes before testing begins:

| Intake Item | What to Record |
|---|---|
| **Scope** | Exact in-scope domains, wildcard subdomains, IP ranges, API base paths, mobile app binaries (APK/IPA), source repositories, and cloud/container assets. Note whether third-party integrations or SaaS-hosted subdomains are in scope. |
| **Roles** | Available test accounts and privilege tiers (unauthenticated, basic user, moderator/editor, tenant admin, super-admin), plus whether you have a second isolated tenant/organization for cross-tenant checks and separate email/TOTP channels for recovery and MFA tests. |
| **Environments** | Target environment type (production, staging, UAT, or local/container build), whether test data is isolated from real customer records, and which destructive or resource-heavy checks (such as memory-exhaustion or parser-crash tests) must stay in staging. |
| **Rate Limits** | Maximum allowed request rate, concurrency limits, automated scanner restrictions, and required custom headers or user-agent strings mandated by the program. |
| **Out-of-Scope Items** | Explicitly excluded hosts, paths, and vulnerability classes (commonly volumetric DoS, email spoofing/SPF/DMARC, clickjacking on static/unauthenticated pages, self-XSS, or third-party vendor portals), plus any forbidden actions against live user traffic. |

---

## 3. Map the Application

Walk the application normally through an intercepting HTTP proxy (such as Burp Suite) across every available role, inspect client-side JavaScript bundles and mobile traffic, and convert the raw proxy history into a surface inventory:

1. **Forms:** HTML forms and multi-step workflows—login, signup, password reset, profile settings, search/filter boxes, support/contact forms, comment/review editors, and checkout/cart submissions. Note both POST forms and state-changing GET links.
2. **APIs:** Structured backend endpoints—REST/JSON routes, GraphQL endpoints (`/graphql`, WebSocket subscriptions), XML/SOAP/RPC endpoints, and WebSocket/real-time polling channels. Record auth mechanisms (cookies vs. `Authorization: Bearer` / JWT) and identifier formats (numeric, UUID, slug, base64 GID).
3. **File Handling:** File uploaders (avatars, logos, chat attachments, support/recruitment forms), archive importers (ZIP/TAR, spreadsheets), remote-URL asset fetchers, and static file/download servers.
4. **Auth:** Login, registration, email/phone verification, 2FA/MFA/OTP/TOTP flows, passwordless links, session cookies (`SameSite`, `HttpOnly`, `Secure`, domain scope), JWT/JWE tokens, and OAuth/OIDC/SAML SSO callbacks.
5. **Admin:** Administrative, staff, moderation, or workspace-management panels; debug/status endpoints; plugin, theme, translation, or upgrade managers; and user/role invitation workflows.
6. **Exports:** Report generators, PDF/CSV/Excel exports, backup/config downloads, and media/document rendering pipelines (Markdown, SVG, HTML-to-PDF).
7. **Webhooks:** Outbound webhook configurations, mail/notification/integration testers, link-card/oEmbed/chat-preview fetchers, and project/repository import-by-URL handlers.
8. **Background Jobs:** Asynchronous import/restore pipelines, scheduled or triggered workflow email templates, CI/CD build runners, and queued document/media converters.

Also note **cross-cutting infrastructure and client surfaces** visible during mapping: CDN/reverse-proxy cache headers (`X-Cache`, `Age`, `Via`), dangling or third-party-hosted subdomains, embedded third-party widgets (Swagger UI, chat, rich-text editors), and native mobile deep links or exported components.

---

## 4. Test Order

Map each observed surface to the chapters worth opening, in the order a tester should work through them. Only existing chapters on disk are listed; `—` indicates no primary coverage for that column.

| Surface | 1st (Access & Boundaries) | 2nd (Input, Parsing & State) | 3rd (Transport, Cache & Client) |
|---|---|---|---|
| **Forms** | `access-control`, `idor`, `auth-bypass` | `csrf`, `sqli`, `xss`, `ssti`, `business-logic` | `clickjacking`, `dos` |
| **APIs (REST / JSON / RPC)** | `access-control`, `idor`, `info-disclosure` | `sqli`, `ssrf`, `prototype-pollution`, `deserialization`, `xxe` | `cors`, `csrf`, `jwt`, `dos` |
| **APIs (GraphQL)** | `graphQL`, `access-control`, `idor`, `info-disclosure` | `sqli`, `ssrf`, `csrf` | — |
| **File Handling** | `file-upload`, `path-traversal`, `idor`, `info-disclosure` | `rce`, `xxe`, `deserialization`, `ssrf` | `xss`, `csrf`, `dos` |
| **Auth & Session** | `auth-bypass`, `oauth`, `jwt`, `access-control` | `csrf`, `open-redirect`, `business-logic`, `sqli` | `cors`, `clickjacking`, `dos`, `info-disclosure` |
| **Admin & Staff Panels** | `access-control`, `auth-bypass`, `idor`, `info-disclosure` | `rce`, `sqli`, `path-traversal`, `file-upload`, `ssrf` | `csrf`, `cors`, `clickjacking`, `xss` |
| **Exports & Renderers** | `idor`, `info-disclosure`, `access-control` | `path-traversal`, `rce`, `ssrf`, `xxe`, `sqli` | `xss` |
| **Webhooks & Fetchers** | `ssrf`, `access-control` | `xxe`, `open-redirect` | `info-disclosure` |
| **Background Jobs & Templates** | `ssti`, `rce`, `deserialization` | `path-traversal`, `ssrf`, `sqli` | `info-disclosure` |
| **Reverse Proxy, CDN & DNS** | `subdomain-takeover`, `email-header` | `request-smuggling`, `web-cache`, `open-redirect` | `cors`, `ssrf`, `dos` |
| **Mobile & Deep Links** | `mobile`, `auth-bypass`, `access-control` | `oauth`, `open-redirect`, `path-traversal`, `sqli` | `csrf`, `info-disclosure`, `graphQL` |
| **Third-Party Widgets & UI** | `xss`, `info-disclosure` | `file-upload`, `deserialization`, `path-traversal` | `web-cache`, `ssrf` |

---

## 5. Chapter Digests (All 28 Chapters)

### 1. Access Control
- **Intent:** Determine whether any authorization boundary fails to validate the caller's current authority before performing a read, modification, deletion, or privileged execution across roles, tenants, revoked sessions, cloud IAM, or local OS permissions.
- **Top 3 Places to Look:**
  1. Role-tiered REST, GraphQL, and WebSocket endpoints replayed with lower-privileged, downgraded, or cross-tenant accounts.
  2. Features hidden or disabled in the client UI for lower tiers, plus exposed admin, workflow, or coordination panels.
  3. Permission-downgrade and member-removal transitions (testing whether prior sessions, signed URLs, or API tokens remain valid).
- **Chapter:** [playbooks/access-control.md](access-control.md)

### 2. Authentication Bypass
- **Intent:** Determine whether any authentication boundary—primary login, recovery, verification, 2FA/MFA, SSO/SAML/OAuth, or exposed admin/API routes—can be skipped, forged, brute-forced, replayed, or overridden.
- **Top 3 Places to Look:**
  1. 2FA/MFA/OTP/TOTP verification flows (rate limits, response tampering, missing session invalidation, and step skipping).
  2. Password reset and account-recovery flows (reusable tokens, token omission/prediction, and host/link poisoning).
  3. SSO/SAML/OAuth federation and exposed admin/staging portals (XML signature-to-assertion binding, unauthenticated registration, path ACLs).
- **Chapter:** [playbooks/auth-bypass.md](auth-bypass.md)

### 3. Business Logic
- **Intent:** Determine whether domain rules, transaction state machines, mathematical/financial computations, concurrency constraints, or multi-step workflows can be manipulated to violate business assumptions using otherwise valid requests.
- **Top 3 Places to Look:**
  1. Financial operations, checkout, credits, and coupons (quantity/price tampering, discount stacking, double-spending, and race conditions).
  2. Subscription tier limits, seat quotas, and free-trial gates tested via direct API calls or concurrent requests.
  3. Multi-step state transitions and email-normalization boundaries (out-of-order steps, nonce reuse, `+alias` account collisions).
- **Chapter:** [playbooks/business-logic.md](business-logic.md)

### 4. Clickjacking
- **Intent:** Determine whether an attacker-controlled page can embed an in-scope route in an `<iframe>` and trick an authenticated user into triggering a meaningful state-changing or sensitive UI action.
- **Top 3 Places to Look:**
  1. Authenticated state-changing UIs (account settings, profile/photo deletion, admin panels, interactive consoles) for missing `X-Frame-Options` or `CSP frame-ancestors`.
  2. OAuth/SSO authorization and consent prompts plus payment or donation flow pages.
  3. Secondary and utility subdomains (portals, login hosts, demo instances, download portals) where main-site framing headers are omitted.
- **Chapter:** [playbooks/clickjacking.md](clickjacking.md)

### 5. Cross-Origin Resource Sharing (CORS)
- **Intent:** Determine whether insecure CORS policies relax the Same-Origin Policy by reflecting arbitrary or weakly validated `Origin` headers or exposing sensitive endpoints with `Access-Control-Allow-Credentials: true`.
- **Top 3 Places to Look:**
  1. Authenticated REST/JSON APIs returning private user data, API keys, or session tokens when sent arbitrary or regex-edge `Origin` headers.
  2. Login, session-establishment, dashboard/workspace, and real-time polling or WebSocket handshake routes.
  3. Cached API/CDN endpoints reflecting `Origin` without `Vary: Origin`.
- **Chapter:** [playbooks/cors.md](cors.md)

### 6. Cross-Site Request Forgery (CSRF)
- **Intent:** Determine whether any state-changing HTTP request, OAuth/OIDC callback, WebSocket handshake, or client deep link executes in an authenticated victim's session without unguessable, session-bound anti-CSRF proof or strict origin enforcement.
- **Top 3 Places to Look:**
  1. State-changing POST forms and GET links for account, password, 2FA, payment, invite, or admin configuration actions.
  2. Custom anti-CSRF token implementations, double-submit cookies, and JSON/GraphQL endpoints accepting simple `Content-Type` downgrades or `SameSite=Lax` sibling-subdomain requests.
  3. OAuth/OIDC authorization and account-linking callbacks, login/session-fixation flows, and WebSocket upgrade handshakes.
- **Chapter:** [playbooks/csrf.md](csrf.md)

### 7. Insecure Deserialization
- **Intent:** Determine whether untrusted input from parameters, bodies, uploads, filesystem paths, cookies, or RPC packets reaches a deserialization routine or stream wrapper without strict type allowlisting or cryptographic verification.
- **Top 3 Places to Look:**
  1. Endpoints accepting serialized formats (PHP, Java, .NET, Python, Ruby) or XML-RPC/WDDX/AMF/JSON class-hook decoders.
  2. File uploaders, plugin packages, and third-party async UI upload components (e.g., Telerik UI, Nexus) plus filesystem paths reaching stream-wrapper-aware functions.
  3. Session serialization handlers and cookies processed by unvalidated deserialization sinks.
- **Chapter:** [playbooks/deserialization.md](deserialization.md)

### 8. Denial of Service (DoS)
- **Intent:** Determine whether unauthenticated or low-privilege input can exhaust server CPU, memory, disk, connection slots, or downstream client rendering with minimal attacker effort.
- **Top 3 Places to Look:**
  1. Registration, login, admin user-creation, password-change, and password-reset forms for unbounded password lengths before server-side hashing.
  2. Text, Markdown, HTML, URL, JSON/XML/YAML, and multipart/filename parsers for algorithmic complexity or parser crashes.
  3. Caching layers, HTTP/2 frame handling, and unthrottled script-concatenation or email-sending endpoints.
- **Chapter:** [playbooks/dos.md](dos.md)

### 9. Email Header & Spoofing
- **Intent:** Determine whether an unauthorized external mailer can send messages with a forged `From` header claiming the target's domain, and whether DNS email authentication controls (SPF, DKIM, DMARC) are missing, permissive, or unenforced.
- **Top 3 Places to Look:**
  1. External mail delivery testing with a benign forged `From` address targeting a controlled recipient inbox.
  2. Root domain and subdomain DNS TXT records (`SPF` and `_dmarc`) for missing records, permissive qualifiers, or unenforced `p=none` policies.
  3. Customer-facing or support subdomains that send mail independently of the root domain's policy.
- **Chapter:** [playbooks/email-header.md](email-header.md)

### 10. Unrestricted File Upload
- **Intent:** Determine whether any file-upload, attachment, or remote-fetch endpoint accepts unvalidated file types, extensions, MIME types, or destination paths that allow server execution, active client rendering, XML parsing, or unauthorized writes.
- **Top 3 Places to Look:**
  1. Secondary uploaders (support/recruitment forms, chat attachments, admin theming/logo uploaders) that often enforce weaker validation than primary profile avatars.
  2. Extension, MIME, and transit parameter handling (case/trailing-space/double-extension normalization, active SVG/HTML uploads, or altered slot/extension parameters).
  3. Remote-URL avatar or asset fetchers and unauthenticated public upload scripts.
- **Chapter:** [playbooks/file-upload.md](file-upload.md)

### 11. GraphQL Vulnerabilities
- **Intent:** Determine whether GraphQL introspection, root queries, nested fields, Relay global node ID resolvers, mutations, filter compilers, or subscriptions allow unauthorized reads, restricted actions, or policy bypasses.
- **Top 3 Places to Look:**
  1. Root queries, nested child resolvers, and field-level authorization tested with low-privilege or revoked tokens.
  2. Administrative, stateful, and financial mutations (including operations captured from mobile/POS clients).
  3. Schema introspection (`__schema`), Relay `node(id: ID!)` global ID decoding/type confusion, and `where`/`orderBy` sorting oracles.
- **Chapter:** [playbooks/graphQL.md](graphQL.md)

### 12. Insecure Direct Object Reference (IDOR)
- **Intent:** Determine whether any client-supplied object, user, tenant, or parent/child identifier allows an unauthenticated or lower-privileged/cross-tenant caller to read, modify, link, export, or delete another party's resources.
- **Top 3 Places to Look:**
  1. REST/API path segments and query parameters taking numeric, UUID, slug, or username IDs (comparing UI denials against direct API calls).
  2. POST/JSON/multipart request bodies, hidden form fields, and cross-resource linking actions (boards, comments, teams).
  3. File, attachment, image, PDF/CSV export, and batch-download endpoints, plus GraphQL node IDs and password-reset/ticket lookups.
- **Chapter:** [playbooks/idor.md](idor.md)

### 13. Information Disclosure
- **Intent:** Determine whether any endpoint, API/GraphQL field, static or debug file, repository, CI/CD log, cloud bucket, side channel, or memory buffer leaks credentials, PII, internal state, or unpublished data.
- **Top 3 Places to Look:**
  1. REST, AJAX, and GraphQL responses for unauthenticated PII, hidden serializer attributes, or unhandled exception stack traces.
  2. Config/VCS/debug endpoints, public code repositories, packaged mobile/JS bundles, and public CI/CD build logs for leaked secrets or internal URLs.
  3. Cloud storage buckets, uploaded documents, PDF exports, unlisted archives, and cache/timing/existence side channels.
- **Chapter:** [playbooks/info-disclosure.md](info-disclosure.md)

### 14. JSON Web Token (JWT)
- **Intent:** Determine whether JWT/JOSE issuance, validation, or session-lifecycle handling allows an attacker to forge, reuse, or hijack tokens via bypassed signature, expiration, audience, or user-ID checks.
- **Top 3 Places to Look:**
  1. API, internal proxy, and OIDC/SSO callback endpoints for missing signature, `exp`, `aud`, or user-ID claim validation.
  2. Integration and third-party app-linking endpoints tested with low-privileged accounts for unauthorized JWT issuance or claim leaks.
  3. Long-lived WebSocket or web-terminal sessions checked after underlying web session expiration.
- **Chapter:** [playbooks/jwt.md](jwt.md)

### 15. Mobile Security
- **Intent:** Determine whether a native or hybrid Android/iOS client exposes internal components, WebViews, deep-link routers, file handlers, local storage, or mobile-specific backend endpoints to unauthorized access or data theft.
- **Top 3 Places to Look:**
  1. `AndroidManifest.xml` for unprotected exported activities, services, receivers, and content providers (including launching them while a local PIN/biometric lock is active).
  2. Custom URI schemes and deep-link routers traced into internal WebViews and JavaScript bridges.
  3. Mobile-specific backend APIs routed through an intercepting proxy, plus mobile file-upload/content-picker handlers.
- **Chapter:** [playbooks/mobile.md](mobile.md)

### 16. OAuth & OpenID Connect
- **Intent:** Determine whether OAuth 2.0 or OIDC authorization, callback, token-exchange, or account-linking flows leak codes/tokens, accept unverified or mismatched identities, or allow unauthorized session binding.
- **Top 3 Places to Look:**
  1. `redirect_uri` and callback allowlists (arbitrary paths, subdomains, prefix/normalization mismatches) plus `Referer` and `postMessage` token/code leaks.
  2. Image or markup injection in OAuth-connected surfaces that triggers outbound requests leaking tokens.
  3. Account-merge boundaries with unverified provider emails, `state` validation/CSRF, and token revocation/connection-pool reuse.
- **Chapter:** [playbooks/oauth.md](oauth.md)

### 17. Open Redirect
- **Intent:** Determine whether user-controlled input reaches an HTTP redirect (`301`–`308`, `Location`) or browser DOM navigation sink without strict destination allowlisting, scheme validation, or authority canonicalization.
- **Top 3 Places to Look:**
  1. Authentication continuation parameters (`next`, `return_url`, `redirect_to`) on login, logout, registration, and password recovery.
  2. OAuth `redirect_uri`, post-logout URIs, and SAML `RelayState` parameters, plus external link/interstitial forwarders.
  3. Path-based/multi-slash canonicalization handlers, `Host`/`X-Forwarded-Host` redirect middleware, and SPA/WebView fragment or Intent sinks.
- **Chapter:** [playbooks/open-redirect.md](open-redirect.md)

### 18. Path Traversal
- **Intent:** Determine whether any user- or server-supplied path, filename, archive entry, symlink target, cookie, or client URI escapes its intended base directory before reaching a filesystem read, listing, write, deletion, or load operation.
- **Top 3 Places to Look:**
  1. Static file servers, directory-listing handlers, and exposed SSL VPN gateways or network appliances tested with raw unnormalized paths.
  2. File download, asset, translation, and web-customization query parameters or cookies.
  3. Archive upload/extraction (ZIP/TAR) and bulk import/restore pipelines (checking both `../` entries and symlinks).
- **Chapter:** [playbooks/path-traversal.md](path-traversal.md)

### 19. Prototype Pollution
- **Intent:** Determine whether attacker-controlled input reaches a JavaScript object-merging, extension, or path-assignment routine that writes properties onto `Object.prototype` or `constructor.prototype` without filtering prototype-referencing keys.
- **Top 3 Places to Look:**
  1. Node.js/JavaScript backend JSON body parsers, query-string parsers, and configuration/localization merge endpoints.
  2. Third-party npm object-extension, deep-merge, clone, and dot-path property-assignment utilities.
  3. Client-side SPA URL/hash/query parsers feeding DOM or widget configuration objects.
- **Chapter:** [playbooks/prototype-pollution.md](prototype-pollution.md)

### 20. Remote Code Execution (RCE)
- **Intent:** Determine whether attacker-controlled input crosses an execution boundary and evaluates as OS commands, application runtime code, or native machine instructions on the server, build runner, or client.
- **Top 3 Places to Look:**
  1. Endpoints or libraries invoking OS shells, CLI tools, archive/media converters, or admin upgrade/plugin-upload workflows.
  2. File upload, export, backup, and archive-import handlers that can write into webroots or trigger parser evaluation/memory bugs.
  3. Unsafe deserialization sinks, server-side template/dynamic-eval renderers, and shared CI/CD runners or container/Kubernetes boundaries.
- **Chapter:** [playbooks/rce.md](rce.md)

### 21. HTTP Request Smuggling
- **Intent:** Determine whether a front-end proxy, CDN, or load balancer and a back-end server disagree on HTTP request boundaries, allowing smuggled prefixes to bypass ACLs, poison responses, or hijack sessions.
- **Top 3 Places to Look:**
  1. Reverse proxies, CDNs, and load balancers using HTTP/1.1 keep-alive connection pooling (`CL.TE`, `TE.CL`, obfuscated `Transfer-Encoding`).
  2. HTTP/2-to-HTTP/1.1 downgrade paths in front-end intermediaries.
  3. Restricted administrative or login endpoints behind proxies to test whether smuggled prefixes bypass front-end ACLs or capture victim requests.
- **Chapter:** [playbooks/request-smuggling.md](request-smuggling.md)

### 22. SQL Injection (SQLi)
- **Intent:** Determine whether attacker-controlled input is interpolated into a backend SQL statement without strict parameterization, type enforcement, or identifier allowlisting.
- **Top 3 Places to Look:**
  1. GET query-string lookup parameters, POST forms, hidden fields, and JSON/AJAX/REST/GraphQL/SOAP API bodies.
  2. Search boxes, pagination controls, and server-side sorting or `ORDER BY` clauses, plus ORM/query-builder filter aliases.
  3. Login/signup/password-reset flows, CSV/Excel/XML import-export handlers, analytics headers (`User-Agent`, `Referer`, cookies), and Android exported content providers.
- **Chapter:** [playbooks/sqli.md](sqli.md)

### 23. Server-Side Request Forgery (SSRF)
- **Intent:** Determine whether an attacker-controlled URL, hostname, IP, header, routing cookie, or uploaded document causes the server or a backend worker/renderer to initiate an unintended outbound network connection.
- **Top 3 Places to Look:**
  1. Image, avatar, and media upload-by-URL handlers, remote proxies, and link-card/chat-preview/oEmbed fetchers.
  2. Webhooks, notification/mail/integration testers, OAuth/OIDC/SAML metadata/config endpoints, and repository/project importers.
  3. PDF/SVG/Markdown/headless renderers, reverse-proxy `Host`/routing headers and cookies, and XML-RPC/XXE endpoints.
- **Chapter:** [playbooks/ssrf.md](ssrf.md)

### 24. Server-Side Template Injection (SSTI)
- **Intent:** Determine whether user-controlled input is embedded into or evaluated by a server-side template engine without validation, escaping, or sandboxing.
- **Top 3 Places to Look:**
  1. User profile and signup name fields that render into delivered invitation, registration, or notification emails.
  2. Customizable workflow email or notification template editors.
  3. URL query or request parameters passed into inline template renderers or template compilation functions.
- **Chapter:** [playbooks/ssti.md](ssti.md)

### 25. Subdomain Takeover
- **Intent:** Determine whether any authoritative DNS record (`CNAME`, `A`, `ALIAS`, `NS`) points to a decommissioned, deallocated, or unprovisioned external/cloud resource that an attacker can claim to serve content under the target's subdomain.
- **Top 3 Places to Look:**
  1. Subdomain `CNAME` records pointing to decommissioned multi-tenant SaaS/PaaS providers (helpdesks, status pages, CDNs, GitHub Pages, Heroku, S3).
  2. Staging, QA, regional, or legacy marketing/documentation subdomains left behind after vendor offboarding or migrations.
  3. Reclaimable subdomains that receive parent-domain `.target.com` session cookies, sit in OAuth/CORS allowlists, or affect MX/mail routing.
- **Chapter:** [playbooks/subdomain-takeover.md](subdomain-takeover.md)

### 26. Web Cache Poisoning & Deception
- **Intent:** Determine whether an intermediary CDN, reverse proxy, or application cache stores an attacker-influenced response for other users (cache poisoning) or stores an authenticated user response under a public URL (cache deception).
- **Top 3 Places to Look:**
  1. Cacheable endpoints (`X-Cache`, `CF-Cache-Status`, `Age`) probed with a safe cache-buster for unkeyed headers (`X-Forwarded-Host`, scheme/port, routing headers).
  2. Authenticated dynamic pages tested with appended nonexistent static extensions (`.css`, `.js`) and re-requested unauthenticated.
  3. Embedded widgets and static JS/CSS endpoints with query/path parser mismatches or cacheable error responses.
- **Chapter:** [playbooks/web-cache.md](web-cache.md)

### 27. Cross-Site Scripting (XSS)
- **Intent:** Determine whether any input—parameter, header, cookie, filename, message, or JSON value—returns into a page in browser-executable form or reaches a JavaScript sink that executes script in a victim's session.
- **Top 3 Places to Look:**
  1. Reflected GET/POST parameters (search, filters, `redirect`, error pages, hidden form fields), echoed cookies, and API responses rendered as HTML.
  2. Stored user-supplied fields rendered to other users or staff/admins (names, `User-Agent`, `Referer`, uploaded filenames, chat/tickets).
  3. `postMessage` handlers lacking `event.origin` validation, OAuth/SSO callback sinks, and outdated embedded third-party widgets (Swagger UI, editors, viewers).
- **Chapter:** [playbooks/xss.md](xss.md)

### 28. XML External Entity (XXE)
- **Intent:** Determine whether any server-side XML parser processing user-supplied input resolves external DTDs or external entities, enabling local file read, directory listing, or outbound SSRF.
- **Top 3 Places to Look:**
  1. Direct XML/SOAP endpoints, certificate/enrollment servlets, and SAML single sign-on response parsers.
  2. `GET` or `application/json` REST/search endpoints switched to `POST` with `Content-Type: application/xml`.
  3. Uploaded spreadsheet archives (internal worksheet XML), JPEG XMP metadata, raw XML uploads, and remote sitemap/XML URL fetchers.
- **Chapter:** [playbooks/xxe.md](xxe.md)

---

## 6. Finding Standard

Every confirmed finding must be written in plain, reproducible prose using these six fields. **Do not include exploit code.**

1. **Title:** Concise `<Vulnerability Class> on <Surface/Endpoint>` (for example, `IDOR on Project Export Download Endpoint`).
2. **Affected Surface:** Exact host, HTTP method, path, parameter/header/field, or mobile/UI component, plus the minimum role required to reach it.
3. **Observed Behavior:** Factual statement of what the application accepted and returned (HTTP status, response fields, headers, or state change) versus what the trust boundary requires.
4. **Impact (Why It Matters):** Concrete consequence on confidentiality, integrity, or availability (e.g., cross-tenant PII exposure, unauthorized admin action, account takeover), grounded in observed behavior rather than speculation.
5. **Minimal Reproduction:** The smallest sequence of ordinary requests (using two owned test accounts or an unauthenticated session) needed for an engineer to verify the issue. State exact prerequisites, request changes, and the observable difference. No exploit scripts or weaponized payloads.
6. **Remediation Direction:** Architectural or code-level fix direction (e.g., enforce server-side object ownership check against the authenticated session, switch to strict allowlist canonicalization, require `SameSite` + session-bound anti-CSRF tokens, or use parameterized queries).

---

## 7. Coverage Gaps

Copied directly from [playbooks/STATUS.md](STATUS.md) without smoothing over or filling in unread or under-sampled areas:

| class | reports in folder | reports read | on-topic | variants | chapter | gaps |
|---|---:|---:|---:|---:|---|---|
| xss | 1,720 | 12 (largest) | 12 | 7 | playbooks/xss.md | DOM XSS and mutation XSS under-sampled; 2,612 reports still uncategorized |
| rce | 1,449 | 300 (largest) | 78 | 8 surfaces (78 distinct <3 variants) | playbooks/rce.md | 1,149 smaller reports unread; 222/300 off-topic; all 78 raw variant labels <3 individually; 4 surface-isolated cases (1632921, 2260337, 1073202, 1063256) |
| idor | 216 | 216 (largest) | 187 | 1 (>=3) / 176 total | playbooks/idor.md | 0 smaller reports unread; 29/216 off-topic; 175 <3 variants |
| auth-bypass | 511 | 300 (largest) | 135 | 0 (>=3) / 132 total | playbooks/auth-bypass.md | 211 smaller reports unread; 165/300 off-topic; 132 <3 variants |
| info-disclosure | 669 | 300 (largest) | 200 | 1 (>=3) / 193 total | playbooks/info-disclosure.md | 369 smaller reports unread; 100/300 off-topic; 192 <3 variants |
| ssrf | 224 | 224 (largest) | 203 | 0 (>=3) / 195 total | playbooks/ssrf.md | 0 smaller reports unread; 21/224 off-topic; 195 <3 variants |
| sqli | 207 | 207 (largest) | 173 | 5 (>=3) / 146 total | playbooks/sqli.md | 0 smaller reports unread; 34/207 off-topic; 141 <3 variants |
| access-control | 188 | 188 (largest) | 131 | 0 (>=3) / 130 total | playbooks/access-control.md | 0 smaller reports unread; 57/188 off-topic; 130 <3 variants |
| csrf | 377 | 300 (largest) | 188 | 5 (>=3) / 170 total | playbooks/csrf.md | 77 smaller reports unread; 112/300 off-topic; 165 <3 variants |
| path-traversal | 272 | 272 (largest) | 199 | 9 (>=3) / 158 total | playbooks/path-traversal.md | 0 smaller reports unread; 73/272 off-topic; 149 <3 variants |
| open-redirect | 243 | 243 (largest) | 198 | 2 (>=3) / 184 total | playbooks/open-redirect.md | 0 smaller reports unread; 45/243 off-topic; 182 <3 variants |
| business-logic | 85 | 85 (largest) | 50 | 0 (>=3) / 49 total | playbooks/business-logic.md | 0 smaller reports unread; 35/85 off-topic; 49 <3 variants |
| subdomain-takeover | 160 | 160 (largest) | 158 | 11 (>=3) / 86 total | playbooks/subdomain-takeover.md | 0 smaller reports unread; 2/160 off-topic; 75 <3 variants |
| graphQL | 86 | 86 (largest) | 67 | 1 (>=3) / 58 total | playbooks/graphQL.md | 0 smaller reports unread; 19/86 off-topic; 57 <3 variants |
| deserialization | 61 | 61 (largest) | 54 | 1 (>=3) / 48 total | playbooks/deserialization.md | 0 smaller reports unread; 7/61 off-topic; 47 <3 variants |
| cors | 58 | 58 (largest) | 41 | 2 (>=3) / 29 total | playbooks/cors.md | 0 smaller reports unread; 17/58 off-topic; 27 <3 variants |
| prototype-pollution | 54 | 54 (largest) | 52 | 3 (>=3) / 41 total | playbooks/prototype-pollution.md | 0 smaller reports unread; 2/54 off-topic; 38 <3 variants |
| web-cache | 52 | 52 (largest) | 43 | 2 (>=3) / 35 total | playbooks/web-cache.md | 0 smaller reports unread; 9/52 off-topic; 33 <3 variants |
| file-upload | 47 | 47 (largest) | 34 | 0 (>=3) / 33 total | playbooks/file-upload.md | 0 smaller reports unread; 13/47 off-topic; 33 <3 variants |
| request-smuggling | 44 | 44 (largest) | 42 | 0 (>=3) / 40 total | playbooks/request-smuggling.md | 0 smaller reports unread; 2/44 off-topic; 40 <3 variants |
| oauth | 62 | 62 (largest) | 41 | 1 (>=3) / 34 total | playbooks/oauth.md | 0 smaller reports unread; 21/62 off-topic; 33 <3 variants |
| xxe | 27 | 27 (largest) | 26 | 0 (>=3) / 26 total | playbooks/xxe.md | 0 smaller reports unread; 1/27 off-topic; 26 <3 variants |
| jwt | 16 | 16 (largest) | 11 | 0 (>=3) / 11 total | playbooks/jwt.md | 0 smaller reports unread; 5/16 off-topic; 11 <3 variants |
| ssti | 12 | 12 (largest) | 8 | 0 (>=3) / 8 total | playbooks/ssti.md | 0 smaller reports unread; 4/12 off-topic; 8 <3 variants |
| mobile | 69 | 69 (largest) | 60 | 0 (>=3) / 60 total | playbooks/mobile.md | 0 smaller reports unread; 9/69 off-topic; 60 <3 variants |
| email-header | 28 | 28 (largest) | 15 | 2 (>=3) / 7 total | playbooks/email-header.md | 0 smaller reports unread; 13/28 off-topic; 5 <3 variants |
| clickjacking | 100 | 100 (largest) | 87 | 3 (>=3) / 57 total | playbooks/clickjacking.md | 0 smaller reports unread; 13/100 off-topic; 54 <3 variants |
| dos | 319 | 300 (largest) | 251 | 3 (>=3) / 237 total | playbooks/dos.md | 19 smaller reports unread; 49/300 off-topic; 234 <3 variants |
