# Denial of Service (dos) — testing playbook

> Built for authorized testing only, from publicly disclosed HackerOne reports. Every claim traces to a report ID; open it for the full original write-up.
>
> **Corpus stats:** 319 reports in `classified/dos/` · 300 read · 251 on-topic (83.7%) · **Top variants:** unbounded password length hashing exhaustion (4), unbounded password length in hashing (3), unbounded password length hashing (3), unvalidated input in LDAP filter (2), unauthenticated script concatenation amplification (2) · **Top surfaces:** registration and signup password fields, login and password-change forms, password reset flows.

## 1. What this test is trying to learn

Whether any unauthenticated or low-privilege input you control can exhaust server CPU, memory, disk, connection slots, or downstream client rendering. Common inputs include password fields, HTTP headers, multipart bodies, file uploads, cache keys, and parser inputs. The end state you are ruling in or out is repeatable resource exhaustion, process crash, or service/account lockout triggered with minimal attacker effort.

## 2. When to run it

Worth concentrated effort when the target has authentication, registration, or password-reset endpoints that hash passwords. Also prioritize rich-text/Markdown/HTML/URL renderers, file upload or multipart/XML/JSON/YAML parsers, HTTP/2 or caching layers, and public script-concatenation or email-sending endpoints. Skip destructive load or flooding tests unless explicitly authorized in scope; prefer single-request algorithmic complexity, length-limit, and parser-crash checks.

Related chapters: [web-cache.md](web-cache.md) (cache-poisoning DoS), [file-upload.md](file-upload.md) (upload filename bloat and parser limits), and [access-control.md](access-control.md) (unauthenticated or unthrottled endpoint exposure).

## 3. What you need already

You need an intercepting proxy (Burp Suite) with a crawled site map and a test account. Add a second account if testing client-side or cross-user rendering DoS. Use a local or staging instance when testing memory corruption, Valgrind/ASan traces, or connection-exhaustion thresholds safely.

## 4. Where to look — surfaces ranked by how often the corpus supports them

| # | Surface | What you inspect | Report(s) that prove it |
|---|---|---|---|
| 1 | Registration, admin user-creation, and signup password fields | Whether an arbitrarily long password is accepted without a maximum length cap before server-side hashing | 1462175, 1727424, 1411363, 738569 |
| 2 | Login and authenticated password-change forms | Whether login or security-settings password updates enforce a maximum character limit prior to hashing | 840598, 952349, 949712 |
| 3 | Password reset and recovery flows | Whether password reset endpoints enforce both client-side and server-side upper length bounds before hashing | 1243009, 1285694, 1820864 |

## 5. Procedure

**Step 1 — Check password length limits across all auth flows.** Submit an oversized password string via the proxy (bypassing any frontend `maxlength` attribute) on registration (1462175, 1411363, 738569), login (952349), admin user creation (1727424), password change (949712), and password reset (1285694, 1820864). Measure response latency to determine whether the server rejects the input immediately or hashes it. Stop once every authentication and account-management endpoint has a verified length verdict.

**Step 2 — Test text, Markdown, HTML, and URL renderers for algorithmic complexity.** Submit long repeated delimiter or partial-link sequences on comment, issue, profile, and preview endpoints. Check for polynomial or catastrophic regex backtracking (1283484, 1543584, 1543718, 1684163, 2402193) or unbounded payload storage and rendering (557154, 1018037). Time a single request across increasing input sizes to confirm whether CPU time grows super-linearly, and stop before saturating a shared production instance.

**Step 3 — Audit HTTP headers, multipart bodies, and cache keys.** Inspect endpoints that parse `Host`, `Range`, `Accept`, `Content-Type`, or `Content-Disposition` headers for regex backtracking (661722, 1489141) or unguarded header-to-regex interpolation (1057216). On cached endpoints, test whether a nonexistent port in the `Host` header is reflected in a cacheable 301 redirect using a cache-busting query parameter (1198434, 1322732). Stop once each header-parsing and caching path is confirmed safe or reproducible with a single clean replay.

**Step 4 — Inspect file, archive, and structured-data parsers.** Test malformed declarations in error-recovery mode (262665), empty multipart bodies (1514863), oversized `Content-Length` or binary length fields (1596252, 506498), and malformed compressed headers (270059) in a local or authorized staging environment. Observe whether the parser crashes, leaks memory, or attempts unbounded allocations. Stop once you capture a minimal local PoC or confirm bounds checks hold.

**Step 5 — Check public amplification and unthrottled endpoints.** Verify whether script-concatenation endpoints, XML-RPC pingback handlers (787179), or email-triggering forms such as contact (223542) and password-reset OTP (640781) lack authentication, request caps, or rate limits. Confirm the missing control and amplification factor with minimal requests rather than running an actual flood. Stop as soon as the missing cap or rate limit is demonstrated.

## 6. How to prove it

Provide the exact HTTP request (or minimal local PoC) showing the missing bound or algorithmic flaw. Include timing or resource measurements across 2–3 input sizes demonstrating super-linear growth or excessive memory allocation. For cache poisoning or client DoS, attach a clean replay proving the impact without disrupting other users.

## 7. False positives and dead ends

- **Frontend-only length limits** — a `maxlength` attribute in HTML does not protect the server; always test the raw POST body in a proxy (1285694, 1820864).
- **Rate-limiting or brute-force findings** — 49 of 300 read reports in `classified/dos/` were off-topic (including 14 access-control, 8 noise, and 7 rate-limiting/rate-limit reports); missing rate limits without measurable resource exhaustion or amplification are routinely closed as informative or out of scope.
- **Unverified extrapolation** — claiming a server crash from a small input without demonstrating super-linear growth, timeout, or a local reproduction trace weakens the report.

## 8. What the read reports teach

| Report ID | Severity | Variant | One-line lesson |
|---|---|---|---|
| 2334401 | high | HTTP/2 header continuation frame flood | HTTP/2 parsers need aggregate memory and frame limits for buffered continuation headers across idle or dropped connections. |
| 1198434 | high | cache poisoning via host port | Reflecting an unvalidated `Host` header port in a cached 301 redirect poisons the site-wide cache. |
| 1635854 | high | gRPC nil pointer dereference crash | Incoming gRPC proposal requests must validate nil pointers and nested fields before dereferencing properties. |
| 1322732 | high | host header cache poisoning DoS | Always retest unpatched URL paths after a host-header cache-poisoning fix. |
| 184712 | high | invalid memory access in array concatenation | Bytecode execution of conditional splat constructs must validate array object state before modifying arrays. |
| 270059 | high | malformed compressed input memory exhaustion | LZMA decompression paths must validate header-specified sizes before allocating memory. |
| 1543718 | high | markdown preview CPU exhaustion | Markdown preview endpoints without complexity or resource limits saturate server CPUs on repetitive input. |
| 1489141 | high | multipart header regex catastrophic backtracking | Multipart `Content-Disposition` header parsers are a prime target for catastrophic regex backtracking. |
| 1434056 | high | multipart parser integer underflow crash | Pointer-difference underflow in C multipart parsers wraps to huge unsigned allocations before copying memory. |
| 1518036 | high | regex compiler repetition exhaustion | Regex compiler checks that measure memory instead of iteration work fail on repeated empty sub-expressions. |
| 505278 | high | stream character conversion endless loop | Character-set conversion stream filters can enter endless loops under ignore-error conversion flags. |
| 506498 | high | unbounded binary deserialization memory allocation | Binary deserializers that reserve memory from unvalidated length fields trigger exabyte-scale allocation attempts. |
| 1018037 | high | unbounded profile name DoS | Profile name fields need maximum length validation across both server and client endpoints. |
| 1077136 | medium | HTML injection DOM clobbering crash | Missing HTML attribute sanitization in hyperlinks enables DOM clobbering that crashes client apps. |
| 2402193 | medium | HTML word truncation regex backtracking | HTML-aware word truncation regexes permit catastrophic backtracking on long sequences of unclosed tag characters. |
| 706934 | medium | JSON parser unguarded option branch | Parser initialization paths taken when options are nil or omitted still need unsafe-object-creation restrictions. |
| 1300802 | medium | exception middleware stack overflow crash | Returning a non-frozen shared constant response from exception middleware without a body proxy causes stack overflow during logging. |
| 787179 | medium | exposed XML-RPC pingback amplification endpoint | Exposed XML-RPC pingback methods without access controls or rate limits enable outbound request reflection. |
| 2921724 | medium | guest-triggered hypervisor lock deadlock | Re-entrant lock acquisition during multi-access instruction emulation allows guest-triggered hypervisor deadlocks. |
| 588562 | medium | native library memory leak exhaustion | Native file-comparison functions that allocate heap memory without freeing on return cause exhaustion over repeated calls. |
| 262665 | medium | null pointer dereference in XML recovery | XML parser error-recovery mode can leave internal state null after malformed declarations before dereferencing it. |
| 1543584 | medium | polynomial regex in markdown rewriting | Link-rewriting regexes for uploaded files need linear-time engines or bounded matching to prevent polynomial backtracking. |
| 858603 | medium | predictable log path hardlink crash | Privileged services writing predictably named logs to user-writable directories risk hardlink crashes. |
| 1283484 | medium | regex catastrophic backtracking in lexer | Syntax-highlighting lexers with overlapping quantifiers hit cubic backtracking on unclosed delimiters. |
| 2258758 | medium | unbounded Unicode username form processing | Oversized invalid Unicode usernames without length or normalization limits stall login processing and cause timeouts. |
| 2271054 | medium | unbounded numerical loop iteration control | Treating a maximum constant as a lower bound instead of an upper bound lets callers control loop counts. |
| 764434 | medium | unbounded upload filename response bloat | Unbounded uploaded profile image filenames stored in the database bloat downstream API responses. |
| 1514863 | medium | uninitialized pointer in multipart parser | Multipart parsers must initialize body pointers and check for empty bodies before passing them to string search. |
| 661722 | low | HTTP header regex backtracking | Authentication header parameter parsers need linear-time regexes or bounded matching. |
| 191994 | low | invalid pointer dereference in object freeze | Object freeze handlers must check for immediate values before treating an operand as a heap object pointer. |
| 1378706 | low | regular expression catastrophic backtracking | Overlapping nested quantifiers without input length bounds cause catastrophic backtracking. |
| 557154 | low | unbounded comment payload resource exhaustion | Issue comments without maximum character length and complexity validation exhaust storage and rendering resources. |
| 1596252 | low | unbounded request body memory allocation | Request body readers that trust `Content-Length` when called with a zero max-size cap trigger OOM aborts. |
| 640781 | low | unthrottled password reset email bombing | Password reset OTP endpoints without rate limits allow unbounded reset email bombing. |
| 223542 | none | unthrottled contact form email flooding | Contact forms lacking anti-automation tokens or rate limits permit repeated email flooding. |
| 1684163 | n/a | HTML attribute sanitizer ReDoS | SVG attribute value sanitizers need linear-time regexes or bounded matching to prevent ReDoS. |
| 1057216 | n/a | HTTP header regex injection ReDoS | Interpolating untrusted HTTP proxy headers into a regex creates header-triggered ReDoS. |
| 621308 | n/a | invalid pointer dereference on immediate | Frozen-state checks must validate receiver object type before dereferencing pointers. |
| 42797 | n/a | recursive parameter parsing stack exhaustion | Unbounded recursive parameter normalization re-triggered during exception logging exhausts the stack. |

Full originals: https://hackerone.com/reports/<id> for each ID above.

### How hunters actually found these

- **Submitting oversized passwords across every auth endpoint:** Hunters tested registration, admin user-creation, login, password-change, and password-reset forms with arbitrarily long strings—bypassing frontend limits—to see if the server hashed them without a length cap (1462175, 1727424, 1411363, 738569, 840598, 952349, 949712, 1168804).
- **Auditing regexes in lexers, renderers, and sanitizers:** Researchers reviewed syntax-highlighting lexers, Markdown rewriters, and HTML/SVG sanitizers in source code to spot overlapping or nested quantifiers that trigger cubic or exponential backtracking (1283484, 1543584, 1543718, 1684163, 2402193).
- **Fuzzing and minimizing crashes under sanitizers:** Hunters compiled parsers and sandboxed interpreters with AddressSanitizer, Valgrind, or gdb, then fed malformed XML, compressed streams, or minimized scripts to capture segfaults and OOM backtraces (262665, 184712, 191994, 212456, 484930).
- **Probing HTTP/2 framing, timeouts, and header parsers:** Researchers inspected HTTP/2 frame-buffering logic, stalled HTTP/1.1 connection timeouts, and proxy/response header parsers for file-descriptor leaks, cache poisoning, and timeout-fix bypasses (2319584, 1043360, 868834, 507525, 1531958).
- **Checking unauthenticated amplification and utility functions:** Hunters targeted public script-concatenation endpoints with large handle lists and reviewed npm packages for unescaped input reaching LDAP filter evaluation (1887996, 1861569, 907311, 906959, 670779).

## 9. Gaps and honesty

This chapter covers 300 of the 319 reports in `classified/dos/` (the 300 largest by size; 19 smaller reports remain unread). Of the 300 read, 251 (83.7%) were on-topic and 49 were off-topic (`access-control`: 14, `noise`: 8, `rate-limiting`: 6, `info-disclosure`: 5, `business-logic`: 3, `brute-force`: 3, `auth-bypass`: 2, `rce`: 1, `privilege-escalation`: 1, `injection`: 1, `rate-limit`: 1, `hardcoded-secret`: 1, `input-validation`: 1, `ssrf`: 1, `account-takeover`: 1).

Only 3 variants met the `>= 3` on-topic threshold, and all 3 were variations of unbounded password length hashing. The remaining 234 distinct variants had `< 3` on-topic reports each. These include ReDoS and regex backtracking, HTTP/2 frame and header exhaustion, multipart/XML/JSON/YAML parser crashes, cache poisoning DoS, unthrottled email or script-loader endpoints, and native or interpreter memory corruption.
