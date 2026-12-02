# Server-Side Template Injection (ssti) — testing playbook

> Built for authorized testing only, from publicly disclosed HackerOne reports. Every claim traces to a report ID; open it for the full original write-up.
> **Stats:** 12 reports in `classified/ssti/` | 12 read | 8 on-topic (66.7%) | **Top variants (1 report each):** URL query parameter template injection, template compilation function code injection, inline template rendering query parameter, signup name field template injection, profile field email template injection.

## 1. What this test is trying to learn

Whether any user-controlled input is embedded into or evaluated by a server-side template engine without validation, escaping, or sandboxing. Common inputs include query parameters, signup or profile name fields, custom workflow email templates, and parameters passed to inline renderers or compilation functions. The end state you are ruling in or out: server-side expression evaluation leading to arbitrary file read, runtime object/metadata access, or remote code execution.

## 2. When to run it

Worth concentrated effort when the target renders dynamic emails or invitations from user profile or signup fields (164224, 1104349), or exposes customizable workflow email templates (423541). Also prioritize endpoints that pass query or request parameters into inline template renderers (942103, 1537694) or use template compilation functions on untrusted inputs (904672). Skip deep SSTI testing on static endpoints or pure data APIs that never pass user input into a template engine.

When template surfaces overlap with client-side rendering or post-exploitation, pair this chapter with [xss.md](xss.md) (client-side template injection vs. server-side evaluation), [rce.md](rce.md) (code execution escalation), and [path-traversal.md](path-traversal.md) (arbitrary file read).

## 3. What you need already

A mapped set of user-input surfaces (query parameters, signup/profile forms, workflow or notification template editors) and a secondary email inbox or test account to receive rendered email templates (164224, 423541). Where source-assisted testing is in scope, you also need controller or library code access to spot inline template rendering or compilation calls (942103, 904672).

## 4. Where to look — surfaces ranked by how often the corpus supports them

| # | Surface | What you inspect | Report(s) that prove it |
|---|---|---|---|
| — | No single variant reached ≥ 3 on-topic reports in this 12-report corpus | See Section 9 for all 8 single-report variants | — |

### How hunters actually found these

Recurring discovery behaviors from the read reports in `classified/ssti/`:

- **Probing query parameters on exposed portal endpoints:** Supplying template expressions in URL query parameters on exposed portal endpoints to test for known SSTI flaws (1537694).
- **Injecting arithmetic probes into profile and signup fields:** Entering arithmetic template probes into profile or signup name fields and triggering invitation or registration emails to inspect the delivered message for template errors (164224, 1104349).
- **Testing customizable workflow email templates:** Sending test messages from customizable email template editors to an inbox and inspecting the rendered output for object stringification and constructor metadata (423541).
- **Reviewing source code for inline rendering and template compilation:** Auditing controller or utility library code to spot request parameters passed directly to an inline template renderer (942103) or untrusted inputs passed to a template compilation function (904672).

## 5. Procedure

**Step 1 — probe query and request parameters.** Send a benign arithmetic or syntax probe in URL query parameters and request parameters on portal or echo-style endpoints. Check whether the response evaluates the expression or returns a template engine error (1537694, 942103). Stop when every candidate parameter has been tested without evaluation or template errors.

**Step 2 — test profile and signup fields that flow into emails.** Enter a benign arithmetic template probe into profile or signup name fields, then trigger an invitation or registration email to a secondary inbox you control (164224, 1104349). Inspect the received email for evaluated output or template engine error messages. Stop once all profile and signup fields that flow into emails have been tested and their delivered messages inspected.

**Step 3 — test customizable workflow email templates.** Send test messages from any customizable workflow email template editor to an inbox you control (423541). Inspect the rendered output for evaluated expressions, object stringification, or constructor/prototype metadata. Stop once every customizable email template surface has been tested.

**Step 4 — review inline rendering and template compilation paths (when source is available).** Inspect controller and library code for request parameters passed directly into an inline template renderer (942103) or untrusted inputs passed into a template compilation function (904672). Verify whether untrusted input reaches template evaluation without validation or sandboxing. Stop once all in-scope template rendering and compilation call sites have been reviewed.

**Step 5 — confirm engine capabilities safely.** Probe any confirmed template error or evaluation iteratively using non-destructive expressions to identify the engine version and supported tags or object access (164224, 423541). Stop as soon as you have minimal proof of server-side evaluation, metadata disclosure, or non-destructive file read.

## 6. How to prove it

Collect the exact input surface (parameter, profile/signup field, or template editor) and the benign probe or template syntax supplied. Pair this with the rendered output (HTTP response or received email) showing server-side evaluation, template error/version disclosure, runtime object metadata, or non-destructive file read (164224, 423541, 942103).

## 7. False positives and dead ends

- **Client-side or reflected XSS mistaken for SSTI** — 2 of the 4 off-topic reports in this folder were XSS rather than server-side template evaluation; verify that the expression is evaluated on the server rather than in the browser.
- **Literal reflection without evaluation** — if your probe string is echoed back verbatim in the response or email, the template engine treated it as plain text rather than executable template syntax.
- **Insufficiently disclosed reports** — reports that only mention SSTI in a title without discovery or reproduction details (301406, 299241) cannot be used to infer a reliable testing surface.

## 8. What the read reports teach, in one line each

| Report ID | Severity | Variant | One-line lesson |
|---|---|---|---|
| 1537694 | critical | URL query parameter template injection | An exposed portal endpoint evaluated a template expression supplied in a URL query parameter. |
| 299241 | critical | undisclosed web application template injection | Title-only disclosure of critical SSTI in an undisclosed web application, with discovery details omitted. |
| 301406 | high | server-side template filesystem access | Title-only disclosure referencing SSTI filesystem access on a billing demo host, with discovery details omitted. |
| 1104349 | high | signup name field template injection | A signup name field embedded user input into a server-side template without escaping or sanitization. |
| 904672 | high | template compilation function code injection | A template compilation function in a JavaScript utility library evaluated untrusted inputs/options without restricting arbitrary code execution. |
| 942103 | none | inline template rendering query parameter | Source review of a development test server controller showed request parameters passed directly to an inline template renderer, yielding RCE. |
| 164224 | n/a | profile field email template injection | An arithmetic probe in profile name fields triggered a template error in an invitation email, leading to engine fingerprinting and arbitrary file read. |
| 423541 | n/a | workflow email template expression injection | Workflow email template testing revealed object stringification and constructor names in rendered inbox messages. |

Full originals: https://hackerone.com/reports/<id> for each ID above.

## 9. Gaps and honesty

All 12 reports in `classified/ssti/` were read (0 smaller reports unread). Of the 12, 8 were on-topic (66.7%) and 4 were off-topic (`noise`: 2, `xss`: 2). Only 2 of the 8 on-topic reports were high quality (942103, 164224).

All 8 distinct variants had fewer than 3 on-topic reports (1 report each) and are listed here rather than in Section 4:
- URL query parameter template injection: 1 (1537694)
- template compilation function code injection: 1 (904672)
- inline template rendering query parameter: 1 (942103)
- signup name field template injection: 1 (1104349)
- profile field email template injection: 1 (164224)
- workflow email template expression injection: 1 (423541)
- server-side template filesystem access: 1 (301406)
- undisclosed web application template injection: 1 (299241)
