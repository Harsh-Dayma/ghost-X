# XML External Entity (XXE) (`xxe`) — testing playbook

> Built for authorized testing only, from publicly disclosed HackerOne reports. Every claim traces to a report ID; open it for the full original write-up.
> **Stats:** 27 reports in `classified/xxe/` | 27 read | 96.3% on-topic (26 of 27) | **Top variants:** SAML response XML entity parsing (1), remote sitemap XML parser (1), REST wall count endpoint (1), XML API servlet entity expansion (1), certificate enrollment REST XML endpoint (1) | **Top surfaces:** direct XML/SOAP endpoints, `Content-Type` XML switches on REST/search APIs, uploaded archives and image XMP metadata, remote XML/sitemap fetchers, SAML SSO flows.

## 1. What this test is trying to learn

Whether any server-side XML parser that processes user-supplied input resolves external Document Type Definitions (DTDs) or external entities. Input surfaces include XML request bodies, JSON or `GET` endpoints switched to `Content-Type: application/xml`, uploaded archives or image metadata, SAML responses, and remotely fetched XML documents. The end state you are ruling in or out: arbitrary local file read, directory listing, file existence enumeration via parser errors, or outbound Server-Side Request Forgery (SSRF) from the backend.

## 2. When to run it

Worth concentrated effort when the target accepts XML or SOAP bodies, exposes REST/search APIs that might accept `Content-Type` switching to XML, or supports file uploads and imports (spreadsheets, sitemaps, images with XMP metadata). Also run this when testing SAML single sign-on flows or crawlers that fetch remote XML URLs. Skip deep XXE hunting on static sites or pure JSON APIs that strictly reject XML content types and never pass input to an XML unmarshaller.

When XXE overlaps with adjacent vulnerability classes, pair this chapter with [ssrf.md](ssrf.md) (outbound callbacks via external entities), [path-traversal.md](path-traversal.md) (local file and directory disclosure), and [file-upload.md](file-upload.md) (spreadsheet archives and image XMP metadata).

## 3. What you need already

A crawled site map from Burp Suite, an HTTP proxy to intercept and replay requests (including changing HTTP methods and `Content-Type` headers), and an out-of-band (OOB) HTTP/DNS callback collector for blind XXE verification, used only against in-scope hosts.

## 4. Where to look — surfaces ranked by how often the corpus supports them

No individual variant in `classified/xxe/` reached the `>= 3` on-topic report threshold (all 26 distinct variants appeared once each). The table below is therefore empty; see Section 9 for the full list of `< 3` variants.

| # | Surface | What you inspect | Report(s) that prove it |
|---|---|---|---|
| — | No variant with `>= 3` on-topic reports | — | — |

### How hunters actually found these

Recurring discovery behaviors from the read reports in `classified/xxe/`:

- **Switching `Content-Type` on JSON and GET APIs:** Intercepting search or REST API requests and converting `GET` parameters or `application/json` bodies to `POST` requests with `Content-Type: application/xml` (`154096`, `106797`).
- **Hiding entities in uploaded archives and image metadata:** Modifying internal worksheet XML inside uploaded spreadsheet archives (`105434`), embedding external DTDs in JPEG XMP metadata (`836877`), or bypassing photo upload filters to submit raw XML (`500515`).
- **Targeting remote sitemap and URL XML fetchers:** Supplying external entity URLs to site audit sitemap importers (`312543`), `robots.txt` crawlers (`1156748`), or URL query parameters (`486732`), including re-testing patched endpoints with external parameter entities (`486732`).
- **Probing native XML, SOAP, and SAML endpoints:** Injecting DTD entities into SAML `SAMLResponse` login `POST`s (`106865`), XML login APIs (`105753`), certificate enrollment REST endpoints (`2573567`), and XML servlets (`248668`).

## 5. Procedure

**Step 1 — test direct XML and SOAP endpoints.** Identify any endpoint that natively accepts XML (such as XML API servlets, SOAP endpoints, or certificate enrollment endpoints). Submit an XML document with an external entity reference inside a parsed element and observe whether the response reflects local file contents, returns a file-path parser error, or triggers an outbound callback to your collector (248668, 2573567, 762251). Stop when every native XML endpoint has a verified verdict.

**Step 2 — switch `Content-Type` on JSON and GET APIs.** Convert `GET` parameters or `application/json` bodies on search and REST endpoints to `POST` requests with `Content-Type: application/xml` (or `text/xml`) and XML elements. Check whether an underlying XML unmarshaller resolves external entities via OOB callbacks (154096) or error-based file existence enumeration (106797). Stop when every REST and search endpoint has been tested for XML unmarshalling.

**Step 3 — inspect file upload and archive import features.** Test features that accept structured documents or media:
- **Spreadsheet and document archives:** Extract the archive, inject an external entity declaration into an internal worksheet XML file, repackage, and import it to see if local file contents appear in application output (105434).
- **Image metadata:** Embed an external DTD reference inside the XMP metadata block of an uploaded image (such as a profile avatar) and monitor for outbound HTTP requests from the backend image processor (836877).
- **Unrestricted uploads:** Test whether extension or MIME-type checks can be bypassed to upload raw XML files that the server subsequently parses (500515).
Stop once every file upload, archive import, and image processing flow has a verified verdict.

**Step 4 — test remote XML fetching and sitemaps.** Supply a collector-hosted XML document containing an external entity or parameter entity declaration wherever the app fetches remote XML (site audit crawlers, `robots.txt` sitemaps, or URL parameters). Monitor your collector for backend fetches and check responses for local file or directory data (312543, 1156748, 486732). Stop once every remote XML fetch surface has been tested with both direct and parameter entities.

**Step 5 — check SAML and login flows.** Intercept SAML single sign-on `POST` requests (`SAMLResponse`) and XML-based login APIs. Test whether the XML parser disables DTDs and external entity resolution before validating signatures or credentials (106865, 105753). Stop when all SAML and XML-based login flows have been verified.

## 6. How to prove it

The smallest evidence set that holds up in a report: the exact HTTP request (or uploaded file structure) containing the benign entity reference, the parser's response showing either a harmless local file/directory read, a distinct file-existence error message, or a timestamped out-of-band HTTP callback log to your collector. Do not exfiltrate sensitive user data or credentials.

## 7. False positives and dead ends

- **Parser rejects DTDs with a security exception** — if the server returns an explicit error stating DTDs or external entities are disallowed and no OOB callback arrives, the parser is hardened.
- **Patched direct entities but unpatched parameter entities** — do not stop testing after a direct external entity is blocked; re-test with external parameter entities via remote XML URLs (486732).
- **Content-Type ignored** — if switching a JSON endpoint to `application/xml` returns a `415 Unsupported Media Type` or continues parsing only JSON, no XML unmarshaller is reachable on that route.

## 8. What the read reports teach, in one line each

| Report ID | Severity | Variant | One-line lesson |
|---|---|---|---|
| 836877 | critical | Image XMP metadata XML parser | Embedding an external DTD reference in JPEG XMP metadata triggered outbound HTTP SSRF during avatar upload. |
| 312543 | critical | Remote sitemap XML parser | Remote sitemap import in a site audit crawler parsed external entities, yielding local file read and directory listing. |
| 106797 | high | REST API content-type XML switch | Switching a JSON REST search endpoint to XML `Content-Type` exposed file existence enumeration via parser errors. |
| 105434 | high | Spreadsheet archive worksheet XML parser | Modifying an internal worksheet XML inside an uploaded spreadsheet archive disclosed local files in application output. |
| 486732 | high | URL parameter remote XML parser | Re-testing a patched endpoint with external parameter entities in a remotely fetched XML URL bypassed the initial fix. |
| 248668 | medium | XML API servlet entity expansion | XML API servlet triggered error-based local file disclosure and outbound SSRF when a file entity was placed in a numeric field. |
| 154096 | n/a | Search API content-type XML switch | Converting a `GET` search API request to `POST` with an XML `Content-Type` revealed blind OOB SSRF. |

Full originals: https://hackerone.com/reports/<id> for each ID above.

## 9. Gaps and honesty

This chapter read all 27 reports in `classified/xxe/` (27 of 27; 0 smaller reports unread). Of the 27 read reports, 26 (96.3%) were on-topic and 1 was off-topic (`info-disclosure`: 1).

All 26 on-topic variants had only 1 report each (`< 3` threshold): SAML response XML entity parsing (106865), remote sitemap XML parser (312543), REST wall count endpoint (106802), XML API servlet entity expansion (248668), certificate enrollment REST XML endpoint (2573567), web crawler sitemap XML parser (1156748), authenticated XML parser input (1095645), search API content-type XML switch (154096), REST API content-type XML switch (106797), spellcheck endpoint XML input (715949), unrestricted file upload XML parser (500515), spreadsheet archive worksheet XML parser (105434), image XMP metadata XML parser (836877), URL parameter remote XML parser (486732), XML request body external entity (227880), API login XML body XXE (105753), third-party XML library parser (25537), SOAP API endpoint XML parser (762251), unspecified web endpoint XML parser (483774), forms processing XML parser (1321070), file upload XML parser (105787), subdomain web endpoint XML parser (150520), web server XML parser (188743), connector designer XML parser (112116), blind out-of-band XML parser (296622), and unspecified XML parser endpoint (130661).
