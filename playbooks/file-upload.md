# Unrestricted File Upload (file-upload) — testing playbook

> Built for authorized testing only, from publicly disclosed HackerOne reports. Every claim traces to a report ID; open it for the full original write-up.
> **Stats:** 47 reports in `classified/file-upload/` | 47 read | 34 on-topic (72.3%) | **Top variants:** unauthenticated public upload endpoint (2), unrestricted form file upload (1), extension filter trailing space bypass (1), XML-based vector image upload (1), unrestricted support form file upload (1).

## 1. What this test is trying to learn

Whether any file-upload, attachment, or remote-fetch endpoint accepts unvalidated file types, extensions, MIME types, or destination paths. The end state you are ruling in or out is whether uploaded content is stored or served in a way that enables server-side execution, active client-side rendering, XML parsing, or unauthorized filesystem writes.

## 2. When to run it

Worth concentrated effort whenever the target exposes user or admin file managers, avatar/logo/theming uploaders, support or recruitment forms with attachments, chat attachment handlers, or remote-URL asset fetchers. Skip deep upload testing on endpoints that enforce a strict non-executable allowlist, re-encode media server-side, and serve assets from an isolated origin with `Content-Disposition: attachment`.

When uploaded files or fetchers overlap with other vulnerability classes, pair this chapter with [xss.md](xss.md) (inline SVG/HTML rendering), [access-control.md](access-control.md) (unauthenticated or privileged upload endpoints), and [ssrf.md](ssrf.md) (remote-URL asset fetchers).

## 3. What you need already

A crawled site map from Burp Suite covering authenticated and unauthenticated upload forms, plus an intercepting proxy to inspect multipart POST requests and response headers. Prepare benign test files (such as harmless text, image, and SVG/HTML markers) for authorized verification.

## 4. Where to look — surfaces ranked by how often the corpus supports them

No individual variant in `classified/file-upload/` reached the >= 3 on-topic report threshold (all 33 distinct variants have 1–2 reports each; see Section 9 for the full list).

| # | Surface | What you inspect | Report(s) that prove it |
|---|---|---|---|
| — | No surface reached >= 3 on-topic reports | See Section 9 for all 33 `<3` variants | — |

### How hunters actually found these

Recurring discovery behaviors from the read reports in `classified/file-upload/`:
- **Bypassing blocked script uploads with normalization or extension masking:** After direct script uploads failed, hunters appended trailing spaces to script extensions (`506646`), renamed script or HTML content to allowed image or text extensions (`823588`, `155690`, `697959`), or switched suffixes to SHTML/HTML (`412481`).
- **Tampering with allowed uploads or alternative URL parameters in transit:** Hunters intercepted valid uploads in an HTTP proxy to alter the extension, size, or numeric slot parameter (`1850065`, `259913`), or abused remote avatar URL fetchers when direct uploads rejected disallowed types (`463604`, `149268`).
- **Testing secondary forms with weaker validation:** Rather than checking only primary profile avatars, hunters submitted active files (HTML, SVG, scripts) through support wizards, recruitment uploaders, chat attachments, and theming settings (`813395`, `865354`, `925513`, `412481`, `155690`).
- **Probing unauthenticated upload scripts and public file browsers:** Hunters located public upload endpoints or file browser routes with public-mode parameters that allowed writes without authentication (`698789`, `698793`, `683024`).

## 5. Procedure

**Step 1 — inventory every upload and remote-fetch surface.** Map all multipart upload forms, API upload endpoints, chat/support attachments, theming/avatar uploaders, and remote-URL fetchers. Check whether unauthenticated requests are accepted on public-facing or misconfigured endpoints (698789, 698793, 683024). Stop when every upload surface in scope is cataloged.

**Step 2 — test extension and MIME validation.** Upload a benign file with disallowed or active extensions (HTML, SHTML, SVG, or script extensions) to check for a strict server-side allowlist (412481, 865354, 925513). If blocked, test whether validation relies on client-side checks (1850065), extension-only checks without content inspection (823588, 697959), or trailing-space normalization bugs (506646). Stop when you know which extensions and content types pass server-side checks.

**Step 3 — inspect remote-URL and alternative upload paths.** Test URL-based avatar or asset fetchers with external URLs pointing to SVG or archive files. Observe whether the server fetches and saves them with their original extensions without content validation (149268, 463604). Stop once you have verified whether alternative fetch paths bypass direct upload restrictions.

**Step 4 — check destination path, slot, and parser handling.** Inspect upload parameters for numeric slot manipulation (259913) or arbitrary destination path control on administrative uploaders (343726). For SVG or XML uploads, check whether the XML parser processes external entities (845832) or serves embedded script markup inline (437863). Stop when destination control and parser behavior are confirmed.

**Step 5 — verify storage location and serving headers.** Access the uploaded file's returned URL (or check whether the path is disclosed, as in 949295). Observe whether the server evaluates the file server-side (412481) or serves it with an active `Content-Type` without `Content-Disposition: attachment` (155690, 437863). Stop once you have confirmed whether uploaded content is executed, parsed, or rendered actively.

## 6. How to prove it

Collect the smallest evidence set that holds up in a report: the intercepted upload request showing the accepted filename/content-type and the server response with any returned storage path. Pair this with one benign proof of impact, such as server-side evaluated output of a harmless marker (412481) or response headers showing active content served inline. Never upload destructive shells or access sensitive data beyond minimal proof.

## 7. False positives and dead ends

- **Upload accepted without a reachable or active render path** — if the server accepts an arbitrary extension but stores it outside the web root, renames it randomly without disclosing the path (949295), or forces `Content-Disposition: attachment` from an isolated domain, impact is limited.
- **Client-side-only restrictions** — a file picker that filters extensions in the browser is not a vulnerability by itself; you must prove the server accepts the bypassed upload (1850065, 808287).

## 8. What the read reports teach, in one line each

| Report ID | Severity | Variant | One-line lesson |
|---|---|---|---|
| 506646 | critical | extension filter trailing space bypass | Appending a trailing space to script extensions bypassed filename normalization before extension validation. |
| 1850065 | high | client-side upload validation bypass | Intercepting an allowed attachment in transit bypassed client-side extension and size restrictions. |
| 412481 | high | server-side include script upload | Altering an uploaded filename suffix to SHTML on a recruitment uploader led to server-side include evaluation exposing configuration metadata. |
| 698789 | high | unauthenticated public upload endpoint | An unauthenticated public upload script accepted files without authentication or validation. |
| 823588 | medium | extension-only check content mismatch upload | Renaming script content with an image extension bypassed extension-only checks that ignored magic bytes. |
| 437863 | low | unrestricted SVG HTML upload | An administrative file manager allowlisted SVG uploads without sanitizing embedded HTML script markup or enforcing safe download headers. |
| 149268 | n/a | remote URL arbitrary file fetch | A remote avatar URL fetcher saved external SVG and archive files to a web-accessible directory with original extensions. |

Full originals: https://hackerone.com/reports/<id> for each ID above.

## 9. Gaps and honesty

This chapter read all 47 reports in `classified/file-upload/` (0 smaller reports unread). Of the 47 read, 34 (72.3%) were on-topic and 13 were off-topic (`xss`: 3, `access-control`: 3, `info-disclosure`: 1, `noise`: 1, `header-injection`: 1, `ui-spoofing`: 1, `path-traversal`: 1, `open-redirect`: 1, `nosql-injection`: 1). Only 1 on-topic report (`412481`) was high-quality; many others were medium/low detail or redacted excerpts.

All 33 distinct on-topic variants had `< 3` reports and were excluded from the Section 4 surface table:
- `unauthenticated public upload endpoint`: 2 (698789, 698793)
- `unrestricted form file upload`: 1 (1606957)
- `extension filter trailing space bypass`: 1 (506646)
- `XML-based vector image upload`: 1 (845832)
- `unrestricted support form file upload`: 1 (813395)
- `authenticated arbitrary path file upload`: 1 (343726)
- `chat attachment unrestricted file upload`: 1 (925513)
- `server-side include script upload`: 1 (412481)
- `upload slot parameter manipulation`: 1 (259913)
- `extension-only check content mismatch upload`: 1 (823588)
- `support request active content upload`: 1 (865354)
- `unrestricted SVG HTML upload`: 1 (437863)
- `unauthenticated arbitrary file upload`: 1 (683024)
- `client-side upload validation bypass`: 1 (1850065)
- `unrestricted upload without path disclosure`: 1 (949295)
- `remote URL arbitrary file fetch`: 1 (149268)
- `unrestricted theming image upload`: 1 (155690)
- `extension-only MIME policy bypass`: 1 (697959)
- `avatar URL parameter upload bypass`: 1 (463604)
- `upload restriction bypass`: 1 (722919)
- `unrestricted contact image upload`: 1 (808287)
- `authenticated arbitrary script upload`: 1 (1121317)
- `unrestricted partner upload endpoint`: 1 (1890284)
- `authenticated upload filter bypass`: 1 (841397)
- `unrestricted image upload API`: 1 (748903)
- `unrestricted file upload endpoint`: 1 (2357778)
- `unrestricted web upload functionality`: 1 (253202)
- `dangerous file type upload`: 1 (1081766)
- `executable file upload endpoint`: 1 (666716)
- `unrestricted chat file upload`: 1 (692360)
- `unrestricted web upload endpoint`: 1 (191243)
- `privileged arbitrary file upload`: 1 (129641)
- `unrestricted file upload`: 1 (184596)
