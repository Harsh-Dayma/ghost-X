# HTTP Request Smuggling (request-smuggling) — testing playbook

> Built for authorized testing only, from publicly disclosed HackerOne reports. Every claim traces to a report ID; open it for the full original write-up.
> **Stats:** 44 reports in `classified/request-smuggling/` | 44 read | 42 on-topic (95.5%) | **Top variants:** obsolete line folding `Transfer-Encoding` (2), standard `CL.TE` header ambiguity (2), frontend/backend HTTP desync (1), `TE.CL` header parsing disagreement (1), duplicate `Transfer-Encoding` `CL.TE` desync (1) | **Top surfaces:** reverse proxies & CDNs, HTTP/1.1 keep-alive connection pools, HTTP parser header/chunked-body handlers, HTTP/2-to-HTTP/1.1 downgrades, administrative/login endpoints.

## 1. What this test is trying to learn

Whether a front-end proxy, CDN, or load balancer and a back-end application server disagree on where one HTTP request ends and the next begins. When they disagree, a crafted request can leave a smuggled prefix or second request on a shared connection to bypass proxy access controls, poison responses for other users, or trigger unintended routing.

## 2. When to run it

Worth concentrated effort when the target sits behind a reverse proxy, CDN, or multi-tier HTTP architecture—especially with keep-alive connection pooling or HTTP/2-to-HTTP/1.1 downgrades—or when auditing HTTP server/runtime parsers against RFC 7230. Skip or deprioritize on single-tier servers with no intermediary proxy unless you are specifically testing the HTTP parser itself.

When smuggling chains into broader impact, pair this chapter with [access-control.md](access-control.md) (proxy access-control bypasses), [web-cache.md](web-cache.md) (shared cache and response poisoning), and [auth-bypass.md](auth-bypass.md) (reaching restricted or administrative endpoints).

## 3. What you need already

An HTTP proxy with raw-request editing and connection-reuse control (such as Burp Suite Repeater with HTTP/1.1 keep-alive and Turbo Intruder), a baseline of normal responses on target endpoints (e.g., `200 OK` vs `401 Unauthorized` or `404`), and, if testing parser source code, access to the HTTP header and chunked-body parsing implementation.

## 4. Where to look — surfaces ranked by how often the corpus supports them

No individual variant in `classified/request-smuggling/` reached the >= 3 on-topic report threshold (all 40 distinct variants have 1 or 2 reports). All 40 `<3` variants are listed in Section 9, and the merged testing workflow is covered in Section 5.

| # | Surface | What you inspect | Report(s) that prove it |
|---|---|---|---|
| — | No variant with >= 3 on-topic reports | See Section 9 for all 40 `<3` variants | — |

### How hunters actually found these

Recurring discovery behaviors from the read reports in `classified/request-smuggling/`:

- **Probing keep-alive pools with automated desync tools:** Running Burp Suite Turbo Intruder, Burp Intruder, or custom scanners with `CL.TE`, `TE.CL`, and obfuscated header permutations over shared connections (`726773`, `771666`, `737140`, `867952`, `1063493`, `1063627`).
- **Auditing HTTP parser source code against RFC 7230:** Inspecting how runtimes parse chunk extensions, obsolete line folding (`obs-fold`), bare `LF`/`CR` delimiters, and whitespace around header colons (`1238099`, `1501679`, `1238709`, `1524692`, `2001873`, `965267`).
- **Re-testing prior patches and sweeping subdomains:** Checking updated runtimes for bypasses of earlier `Transfer-Encoding` fixes (`1665156`, `1630336`, `1524555`) and applying desync probes across sibling subdomains (`715996`, `713285`).
- **Testing proxy-vs-backend edge cases:** Comparing how proxies and backends handle duplicate headers, empty-value headers with bare `LF`, `CL.0` `POST` bodies, and chunked trailer limits (`867577`, `1675191`, `2299692`, `2280391`, `1943608`).

## 5. Procedure

**Step 1 — Test standard `CL.TE` and `TE.CL` framing ambiguity.** Send a keep-alive request containing both `Content-Length` and `Transfer-Encoding: chunked` with a zero-chunk terminator and an embedded second request prefix. Then send follow-up requests over the same connection pool (726773, 1120982, 867952). Expected result: either two concatenated responses return on the connection (1120982), or a follow-up request receives an unexpected status or response from the smuggled prefix (726773, 867952). Stop when you have confirmed whether the front-end and back-end agree on body-length precedence.

**Step 2 — Probe obfuscated and malformed `Transfer-Encoding` / `Content-Length` headers.** Test tab-obfuscated `Transfer-Encoding` headers (1063493, 1063627), obsolete line folding (`obs-fold`) continuations (1501679, 1665156, 1630336), and duplicate `Transfer-Encoding` headers (867577, 1002188). Also test leading whitespace or a space before the colon (2237099, 1238709), and concatenated or substring-matched `chunked` values (1524555, 965267). Expected result: the front-end normalizes or ignores the header differently from the back-end, re-creating a `CL.TE` or `TE.CL` desync. Stop when all header-obfuscation permutations return consistent rejections or identical framing.

**Step 3 — Test bare `LF`, bare `CR`, and header-delimiting edge cases.** Send requests with bare line feeds (`LF` without `CR`) in chunk extensions (1238099), as header terminators (526880), or immediately before `Transfer-Encoding` on empty-value headers (1675191). Also test bare `LF` inside header values to inject a new `Content-Length` header (1524692), as well as standalone `CR` delimiters (2001873). Expected result: a CRLF-strict proxy forwards data that the back-end splits into a separate header or chunk boundary, enabling proxy access-control bypass (1238099, 1675191). Stop when the parser strictly rejects non-CRLF delimiters.

**Step 4 — Check chunked trailers, `CL.0`, and connection-state edge cases.** Test malformed or oversized chunked trailer sections (2299692, 2280391) and `CL.0` framing where a `POST` body is shorter than `Content-Length` or ignored (1943608, 2327341). Also check pause-based connection-state desynchronization (1667974) and HTTP/2 downgrade smuggling (1211724). Expected result: trailing bytes or unconsumed body data are interpreted as the start of the next request. Stop when connection state is cleanly reset on malformed framing or timeouts.

**Step 5 — Chain the desync into demonstrable impact.** Test whether the smuggled prefix can reach restricted internal or admin endpoints (1238099, 1675191, 740037), abuse a `Host`-header-dependent redirect (1063493), or inject script into subsequent responses (726773). Expected result: a follow-up request hits an unauthorized route, triggers an off-site redirect, or renders injected content. Stop once you have a minimal, reproducible proof of impact.

## 6. How to prove it

The smallest evidence set that holds up in a report: the exact raw HTTP request(s) showing the framing ambiguity or delimiter mismatch, the follow-up request on the same connection (or Turbo Intruder / proxy log) showing the smuggled prefix executing (e.g., an unexpected `200 OK` instead of `401 Unauthorized` as in 867952, or two concatenated responses as in 1120982), and a clear demonstration of impact (such as reaching a restricted endpoint or triggering an unintended redirect) without affecting real users.

## 7. False positives and dead ends

- **Single-request errors without connection poisoning** — a `400 Bad Request` or timeout on a malformed header does not prove smuggling unless a follow-up request on the shared connection is affected or two responses are returned.
- **Host-header injection without framing desync** — modifying `Host` on a standalone request is a separate issue (1 off-topic report in this folder) unless chained via a smuggled request (1063493).
- **Incomplete or unverified parser quirks** — a permissive parser in isolation is only exploitable when paired with an upstream proxy that disagrees on the same input (1238099, 1524692).

## 8. What the read reports teach, in one line each

| Report ID | Severity | Variant | One-line lesson |
|---|---|---|---|
| 726773 | high | `TE.CL` header parsing disagreement | Frontend uses `Transfer-Encoding` while backend uses `Content-Length`, letting a smuggled prefix poison the connection pool. |
| 1120982 | high | `standard CL.TE header ambiguity` | Conflicting `Content-Length` and `Transfer-Encoding` on a keep-alive connection returned two concatenated responses. |
| 867952 | high | `standard CL.TE header ambiguity` | `CL.TE` on a login endpoint confirmed by receiving `200 OK` instead of `401 Unauthorized` on the follow-up request. |
| 1524692 | medium | `bare LF header field injection` | Bare `LF` inside a header value injected a `Content-Length` header that only the back-end parsed. |
| 1238099 | medium | `bare LF in chunk extension` | Bare `LF` in a chunk extension caused proxy/backend disagreement, bypassing proxy access controls. |
| 1675191 | medium | `empty header bare LF TE obfuscation` | Empty-value header terminated by bare `LF` before `Transfer-Encoding` bypassed proxy controls. |
| 1501679 | medium | `obsolete line folding Transfer-Encoding` | Obsolete line folding in `Transfer-Encoding` bypassed RFC 7230 validation when evaluated before unfolding. |
| 1238709 | medium | `space before header colon` | Space before the colon in `Content-Length` was ignored by the proxy but honored by the back-end. |
| 1063493 | low | `tab-obfuscated Transfer-Encoding CL.TE desync` | Tab-obfuscated `Transfer-Encoding` chained with a `Host`-header redirect to redirect victims. |

Full originals: https://hackerone.com/reports/<id> for each ID above.

## 9. Gaps and honesty

This chapter read all 44 of 44 reports in `classified/request-smuggling/` (0 smaller reports unread). Of the 44 read, 42 (95.5%) were on-topic and 2 were off-topic (`noise`: 1, `host-header-injection`: 1). All 40 distinct variants had fewer than 3 on-topic reports:
- **2 reports each:** `obsolete line folding Transfer-Encoding` (1501679, 1665156), `standard CL.TE header ambiguity` (1120982, 867952).
- **1 report each:** `frontend backend HTTP desync` (771666), `TE.CL header parsing disagreement` (726773), `duplicate Transfer-Encoding CL.TE desync` (867577), `malformed Transfer-Encoding CL.TE desync` (737140), `leading whitespace Content-Length obfuscation` (2237099), `bare LF in chunk extension` (1238099), `tab-obfuscated Transfer-Encoding CL.TE desync` (1063493), `bare LF header terminator mismatch` (526880), `bare LF header field injection` (1524692), `empty header bare LF TE obfuscation` (1675191), `space before header colon` (1238709), `obfuscated transfer encoding CL.TE` (1063627), `CL.TE request smuggling` (866382), `bare CR header delimiter parsing` (2001873), `CR-to-hyphen header normalization mismatch` (922597), `concatenated transfer encoding header parsing` (1524555), `malformed chunked trailer parsing` (2299692), `CL.TE socket poisoning smuggling` (713285), `client-side connection desync POST` (2327341), `TCP/TLS socket poisoning smuggling` (777651), `duplicate transfer encoding header parsing` (1002188), `oversized chunked trailer exception smuggling` (2280391), `chunked transfer encoding desync` (715996), `obs-fold transfer encoding bypass` (1630336), `permissive Transfer-Encoding substring matching` (965267), `reverse proxy protocol desynchronization` (1594627), `pause-based connection state desynchronization` (1667974), `multi-line Transfer-Encoding header parsing` (1630667), `flawed Transfer-Encoding header parsing` (1630668), `improper HTTP header field delimiting` (1630669), `malformed Transfer-Encoding header parsing` (735748), `header injection via transform escapes` (1478633), `newline injection in host rule` (1575912), `CL.0 request framing desynchronization` (1943608), `administrative portal HTTP request smuggling` (740037), `incorrect HTTP header field parsing` (1888760), `HTTP framing desynchronization on subdomain` (1631228), `HTTP/2 downgrade request smuggling` (1211724).
