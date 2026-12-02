# Prototype pollution (prototype-pollution) — testing playbook

> Built for authorized testing only, from publicly disclosed HackerOne reports. Every claim traces to a report ID; open it for the full original write-up. Sources: classified/prototype-pollution/ (54 reports; 54 largest read, 52 on-topic).
>
> **Stats:** 54 reports in folder | 54 read | 52 on-topic (96.3%) | Top variants: `object extension prototype key injection` (5), `object merge utility prototype pollution` (3), `recursive object merge prototype modification` (3), `object merge utility prototype injection` (2), `nested property path write pollution` (2) | Top surfaces: object extension utilities, object merge utilities, recursive object merge / mixin routines

## 1. What this test is trying to learn

Whether any attacker-controlled input — a JSON body, query string, URL hash, multipart field name, or configuration object — reaches a JavaScript object-merging, extension, or path-assignment routine. Specifically, you are testing whether that routine writes properties onto `Object.prototype` (or `constructor.prototype`) without filtering prototype-referencing keys. The end state you are ruling in or out: polluting shared object prototypes so that downstream application logic, rendering, or process execution inherits attacker-controlled properties.

## 2. When to run it

Worth concentrated effort when the target is a Node.js/JavaScript backend or client-side web application that parses structured user input into objects, merges configuration or localization objects, or relies on third-party npm utility packages for deep merging, cloning, extending, or dot-path property assignment. Skip deep prototype-pollution hunting on non-JavaScript backends unless a JavaScript/Node.js service or client-side bundle is in scope. When prototype pollution is confirmed, chain it using [xss.md](xss.md) for client-side script gadgets, [rce.md](rce.md) for server-side runtime/environment gadgets, or [access-control.md](access-control.md) for authorization-property overrides.

## 3. What you need already

A crawled site map or API inventory, a local proxy (such as Burp Suite) to intercept and replay structured requests, a browser with developer tools open for client-side bundles, and an inventory of JavaScript/npm dependencies (via `package.json`, lockfiles, or client-side bundle fingerprinting).

## 4. Where to look — surfaces ranked by how often the corpus supports them

| # | Surface | What you inspect | Report(s) that prove it |
|---|---|---|---|
| 1 | Object extension utilities | Functions that copy or extend properties from untrusted objects onto target objects; check whether prototype-chain keys are filtered or blocked | 430291, 801522, 438274, 381185, 430831 (missing filtering or validation of prototype-chain keys during object extension) |
| 2 | Object merge utilities | General-purpose object-merging and cloning utilities that accept caller-controlled structures; check whether prototype-referencing keys are rejected | 310706, 310443, 310439 (object-merging and manipulation utilities failing to guard against prototype-referencing keys) |
| 3 | Recursive object merge / mixin routines | Deep-merge and recursive property-copying routines; check whether recursive traversal blocks writes to shared prototype properties | 311333, 310708, 311236 (recursive merge, deep-merge, and mixin utilities lacking key validation) |

### How hunters actually found these

- **Auditing npm utility packages for missing key guards:** Researchers inspected object-extension, deep-merge, mixin, and dot-path setter libraries (e.g., 430291, 801522, 788883, 380878) to see whether prototype-chain keys were filtered across all assignment paths.
- **Testing parsers and built-in runtime APIs:** Hunters examined multipart request parsers (804772), JSON parsers (916430), patch-application helpers (980649), and runtime formatting APIs like `console.table` (1431042) where caller-supplied keys or parameters reach plain objects.
- **Following up on patched versions and sibling modules:** Researchers re-tested updated library releases (864701), checked related initialization directives after an earlier finding (1280002), and audited sibling utility modules in multi-library disclosures (310706, 311333, 310708, 311236).
- **Pairing pollution primitives with reachable gadgets:** Hunters combined prototype pollution with client-side URL hash parsers (998398), diagram renderers (1106238), and Node.js `child_process` environment options (878181) to demonstrate XSS or execution impact.

## 5. Procedure

**Step 1 — inventory object-merging and extension dependencies.** Review the target's `package.json`, lockfiles, or client-side JavaScript bundles for object-extension, deep-merge, mixin, or cloning utilities. In the corpus, these account for the three main supported surfaces (430291, 310706, 311333). Expected outcome: a complete list of third-party utilities handling untrusted objects. Stop when every relevant utility in scope is identified.

**Step 2 — trace untrusted input to object-manipulation sinks.** Map every endpoint or client-side parser that accepts structured input (JSON bodies, query parameters, URL hashes, or configuration directives). Trace whether that input flows into an object extension, merge, or recursive copy routine. Expected outcome: a mapped list of reachable sinks. Stop when every structured input channel has a sink verdict.

**Step 3 — test key filtering on object extension and merge routines.** Submit benign, uniquely named test properties nested under prototype-referencing keys through each mapped input channel. Verify whether the routine rejects or strips prototype-chain keys before assigning properties onto the target object (430291, 310443, 310708). Expected outcome: a pass/fail key-filtering result per sink. Stop when every mapped sink has been tested.

**Step 4 — verify prototype modification without destructive impact.** Confirm whether the test property becomes readable on a newly created plain object in the same runtime context. Avoid overwriting built-in methods or triggering server crashes. Expected outcome: proof that `Object.prototype` is writable from untrusted input. Stop as soon as shared prototype modification is confirmed or ruled out.

**Step 5 — assess downstream impact.** Check whether any reachable gadget in the application or runtime reads unset properties from `Object.prototype` (such as template rendering, configuration defaults, or environment options). Expected outcome: a verified impact chain showing what the polluted property controls. Stop when you confirm a safe gadget or document that no reachable gadget exists.

## 6. How to prove it

The smallest evidence set that holds up in a report: the exact affected package/version or endpoint, the request or function call showing prototype-referencing keys are not filtered, and proof that a benign property was inherited by a separate plain object (or triggered a safe downstream gadget). Do not crash production services or overwrite built-in methods on shared instances.

## 7. False positives and dead ends

- **Denial-of-service or access-control bugs misfiled as prototype pollution** — 2 of the 54 reports in the folder were off-topic (`dos`: 1, `access-control`: 1). Verify that `Object.prototype` is actually modified rather than just triggering a parser error or authorization flaw.
- **Mitigated library versions** — confirm the exact deployed version; some updates patch one key-traversal path while leaving another intact, so test the specific version in use rather than assuming vulnerability from package name alone.
- **Unreachable gadgets** — polluting `Object.prototype` in an isolated script without demonstrating either an exposed input vector or a reachable impact gadget is insufficient for a high-severity finding.

## 8. What the read reports teach, in one line each

| Report ID | Severity | Variant | One-line lesson |
|---|---|---|---|
| 381185 | critical | object extension prototype key injection | npm object-extension library allowed injecting properties onto `Object.prototype` without key filtering. |
| 801522 | critical | object extension prototype key injection | npm object-extension utility permitted modifying properties on the base object prototype due to a missing guard. |
| 430291 | medium | object extension prototype key injection | npm object-extension library lacked filtering of prototype-chain keys during object extension. |
| 430831 | medium | object extension prototype key injection | npm object-extension package failed to filter prototype-chain keys during extension. |
| 438274 | medium | object extension prototype key injection | npm object-extension package lacked validation to reject prototype-chain keys. |
| 310706 | medium | object merge utility prototype pollution | Recursive object-merging utility module failed to guard against prototype-referencing keys in attacker-controlled structures. |
| 310439 | low | object merge utility prototype pollution | Object-cloning and merging utility module failed to reject prototype-referencing keys. |
| 310443 | low | object merge utility prototype pollution | General-purpose utility library failed to filter prototype-referencing keys when merging or setting nested properties. |
| 310708 | low | recursive object merge prototype modification | Deep-merge utility lacked key validation to prevent writes to shared prototype properties. |
| 311236 | low | recursive object merge prototype modification | Mixin utility did not restrict prototype-related keys during recursive property copying. |
| 311333 | low | recursive object merge prototype modification | Recursive merge utility failed to block prototype-referencing property keys in untrusted input. |

Full originals: https://hackerone.com/reports/<id> for each ID above.

## 9. Gaps and honesty

This chapter read all 54 of 54 reports in `classified/prototype-pollution/` (0 smaller reports unread). Of the 54 read, 52 were on-topic (96.3%) and 2 were off-topic (`dos`: 1, `access-control`: 1). None of the 52 on-topic reports were rated high-quality.

Out of 41 distinct variants, only 3 had 3 or more on-topic reports and appear in the main table above; the remaining 38 variants had fewer than 3 reports each and are listed here instead of the main procedure:
- `object merge utility prototype injection` (2: 871156, 878339)
- `nested property path write pollution` (2: 788883, 390860)
- `recursive object merge prototype injection` (2: 439120, 439098)
- `localization library object prototype pollution` (1: 968355)
- `console table properties parameter pollution` (1: 1431042)
- `diagram renderer stored XSS pollution` (1: 1106238)
- `charting library prototype property injection` (1: 776371)
- `URL hash deparam script gadget` (1: 998398)
- `child process environment option pollution` (1: 878181)
- `deep assign utility prototype pollution` (1: 310707)
- `deep extend utility prototype pollution` (1: 310446)
- `recursive merge utility prototype pollution` (1: 311337)
- `deep defaults utility prototype pollution` (1: 310514)
- `options merge utility prototype pollution` (1: 311336)
- `remote input object prototype injection` (1: 390857)
- `library utility prototype property injection` (1: 1001218)
- `deep extend helper prototype pollution` (1: 454365)
- `diagram directive config prototype pollution` (1: 1280002)
- `JSON parser prototype key assignment` (1: 916430)
- `object utility library prototype injection` (1: 878394)
- `object mixer utility prototype modification` (1: 959987)
- `path-based property setter prototype pollution` (1: 878332)
- `merge patch apply prototype pollution` (1: 980649)
- `dot-path property utility prototype pollution` (1: 980599)
- `key path property write pollution` (1: 877515)
- `cached lookup key prototype pollution` (1: 390847)
- `multipart request parsing prototype pollution` (1: 804772)
- `recursive merge constructor prototype pollution` (1: 380878)
- `recursive object merge prototype pollution` (1: 381194)
- `constructor prototype property traversal pollution` (1: 380873)
- `utility library prototype property overwrite` (1: 864701)
- `object merge prototype key injection` (1: 439107)
- `property expression prototype modification` (1: 910206)
- `deep clone prototype property injection` (1: 778414)
- `dot-notation setter prototype injection` (1: 719856)
- `utility library prototype property injection` (1: 841380)
- `zipped object path prototype injection` (1: 712065)
- `improper JSON handling prototype pollution` (1: 2095061)
