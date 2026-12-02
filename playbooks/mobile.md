# Mobile Security (mobile) — testing playbook

> Built for authorized testing only, from publicly disclosed HackerOne reports. Every claim traces to a report ID; open it for the full original write-up. Sources: `classified/mobile/` (69 reports; 69 largest read, 60 on-topic).
>
> **Corpus stats:** 69 reports in folder | 69 read | 60 on-topic (87.0%) | Top variants/surfaces (1 report each, none >= 3): unprotected exported Android components, unvalidated deep link WebView redirect, exported activity WebView URL injection, mobile browser address bar spoofing, deep link redirect and bridge leak.

## 1. What this test is trying to learn

Whether a mobile application (Android or iOS) exposes internal components, WebViews, deep link routers, file handlers, local storage, or backend endpoints to unauthorized access, intent hijacking, or data exfiltration. The threat model covers a co-installed app, a crafted web link, or a network/backend observer. The end state you are ruling in or out: unauthorized code execution in a privileged WebView, theft of private app files or tokens, local authentication bypass, or unauthenticated backend access.

## 2. When to run it

Worth concentrated effort when the target includes a native or hybrid Android/iOS client that: registers custom URI schemes or deep links, embeds WebViews with JavaScript interfaces, exports Android components, handles file uploads or content pickers, enforces a local PIN/biometric lock, or uses mobile-specific backend endpoints. Skip deep mobile component testing when the target is purely a mobile-responsive web application with no native binary or custom URI/IPC surface.

Related chapters to pair with this test: [access-control.md](access-control.md) for backend API authorization, [auth-bypass.md](auth-bypass.md) for local passcode or biometric lock bypasses, [path-traversal.md](path-traversal.md) for file URI and symlink validation bypasses, and [oauth.md](oauth.md) for mobile token revocation and deep link redirect flows.

## 3. What you need already

Decompile or inspect the target mobile binary (APK/IPA) for its manifest (`AndroidManifest.xml`), string resources, and routing/bridge code. Prepare an emulator or test device with ADB or authorized runtime inspection tooling, plus a second co-installed PoC app to send intents, register receivers, or act as a malicious content picker. Route mobile API traffic through an HTTP intercepting proxy.

## 4. Where to look — surfaces ranked by how often the corpus supports them

No individual variant in the `mobile` corpus reached the >= 3 on-topic report threshold (all 60 distinct variants appeared in 1 report each). All 60 `<3` variants are listed in Section 9 (Gaps and honesty) rather than in this table.

| # | Surface | What you inspect | Report(s) that prove it |
|---|---|---|---|
| — | No >= 3 variants | See Section 9 for all 60 `<3` variants | — |

### How hunters actually found these

- **Auditing `AndroidManifest.xml` and decompiled routers:** Hunters inspect component declarations for exported activities, services, and receivers lacking permissions, then trace how custom scheme deep links reach internal WebViews (97295, 328486, 537670, 258460, 1087744).
- **Building small PoC apps for IPC and content pickers:** Researchers write co-installed Android PoC apps to act as malicious content pickers, notification listeners, or zero-permission broadcast receivers, and launch exported components while locked (1142918, 1161401, 185862, 631206).
- **Comparing path filters against OS aliases and symlinks:** Hunters review file-handling code in exported upload activities and test whether filesystem symlinks, storage alias paths, or multi-file intent handlers evade naive path checks (375083, 377107, 1454002).
- **Extracting packaged resources and intercepting traffic:** Researchers pull backend database URLs from Android string resources to test unauthenticated access, intercept login/logout traffic to verify token revocation, and hook runtime authentication methods (1065134, 1172205, 80512).

## 5. Procedure

**Step 1 — Audit the manifest and exported components.** Inspect `AndroidManifest.xml` for exported activities, services, broadcast receivers, and content providers lacking permission enforcement. Test whether an unprivileged co-installed app can launch internal activities (bypassing passcode locks, 631206), start exported upload services (258460), or intercept unprotected broadcasts (185862). Expected outcome: confirm whether any unprivileged caller can invoke internal components or receive sensitive broadcasts. Stop when every exported component enforces a verified caller or permission check.

**Step 2 — Trace deep links and WebView bridges.** Map all registered custom URI schemes and deep link routers. Trace whether browser-supplied URLs or intent data reach an internal WebView without origin validation (328486, 537670) or path canonicalization (1087744). Enumerate exposed JavaScript interfaces and test if crafted preview URLs or injected scripts can exfiltrate JWTs or cookies (1372667, 1343300). Expected outcome: confirm whether untrusted URIs execute script or leak auth headers via a native bridge. Stop when all deep link routers enforce strict origin/path allowlists and disable untrusted bridge access.

**Step 3 — Test file uploaders, content pickers, and path validation.** Inspect how the app handles file URIs from share intents or third-party content pickers. Test whether canonical paths are validated against symbolic links (375083), alias paths (377107), multi-file intent handlers (1454002), and malicious content pickers returning private app directory URIs (1142918). Expected outcome: confirm whether an attacker can read or upload files from the app's private data directory. Stop when all file URI handlers resolve canonical paths and reject internal app directories.

**Step 4 — Inspect notifications, PendingIntents, and local IPC.** Check notification creation and background downloaders for mutable implicit `PendingIntent`s. Test whether a notification-listener PoC app can intercept and populate the intent to inherit the target app's permissions (1161401). Expected outcome: confirm whether `PendingIntent`s are immutable or explicit. Stop when all sensitive `PendingIntent`s use `FLAG_IMMUTABLE` or explicit component targets.

**Step 5 — Test local authentication, runtime integrity, and logout hygiene.** Verify whether local PIN, passcode, or biometric locks are enforced across all entry paths, including deep links and exported activities (631206). Test if client-side UI checks can be bypassed via runtime method hooking (80512), and verify that logout revokes OAuth bearer tokens server-side (1172205) and wipes local keys. Expected outcome: confirm whether local locks can be skipped or sessions survive logout. Stop when all entry points enforce lock state, runtime checks resist tampering, and logout invalidates tokens.

**Step 6 — Check packaged resources, backend endpoints, and E2EE bindings.** Extract packaged string resources and binaries for hardcoded backend database URLs and test for missing authentication or authorization rules (1065134). For end-to-end encrypted clients, verify that downloaded public keys are cryptographically bound to the local private key (1189162). Expected outcome: confirm whether backend endpoints enforce auth and E2EE keys are verified. Stop when all extracted endpoints require authorization and E2EE key bindings are cryptographically checked.

## 6. How to prove it

Provide the smallest reproducible evidence set: the manifest declaration or decompiled routing/bridge snippet, the exact intent, deep link, or API request (or minimal PoC app action), and a screenshot or log showing the unauthorized state. Examples include an internal file exfiltrated, a WebView bridge invoked, a passcode bypassed, or an unauthenticated backend response. Do not exfiltrate real user data.

## 7. False positives and dead ends

- **Exported components that enforce caller permissions or validate caller identity** — an `exported="true"` flag alone is not a finding if the component checks signatures, permissions, or rejects untrusted callers.
- **Deep links that only open external browsers or strictly allowlisted origins** — confirm the URL actually loads inside a privileged internal WebView or triggers an authenticated bridge before reporting.
- **Local DoS / crashes without security impact** — unhandled deeplink parsing exceptions (e.g., 859136) are low-severity local availability issues unless they chain into data loss or privilege escalation.

## 8. What the read reports teach, in one line each

| Report ID | Severity | Variant | One-line lesson |
|---|---|---|---|
| 1343300 | high | WebView URL injection bridge takeover | Deep link URLs passed into a JavaScript-enabled WebView with exposed native interfaces are not sanitized before evaluation. |
| 1372667 | high | deep link redirect and bridge leak | Verification redirect parameter bypasses internal URL filtering and invokes a native WebView bridge that attaches the user's JWT header to an attacker preview URL. |
| 1065134 | high | unauthenticated mobile backend database | Backend database URL extracted from Android string resources lacks authentication and authorization rules. |
| 537670 | medium | exported activity WebView URL injection | Exported launcher activity forwards incoming intent URIs to a WebView router without validating caller identity or target origin. |
| 631206 | medium | exported activity passcode lock bypass | Exported internal file-display activity lacks a lock-state check, bypassing the local passcode lock. |
| 258460 | medium | exported upload service file theft | Exported third-party background upload service accepts arbitrary local file paths and remote upload URLs from co-installed apps. |
| 1189162 | medium | missing E2EE public key verification | E2EE client omits cryptographic verification that a downloaded public key corresponds to the local private key. |
| 377107 | medium | path validation bypass via alias | Exported file-receiving activity relies on a non-canonical directory prefix bypassed via user-storage aliases. |
| 375083 | medium | symlink bypass in exported uploader | Exported upload activity validates URI path segments rather than resolving symbolic links, allowing private database exfiltration. |
| 1142918 | medium | unvalidated content picker file URI | File upload flow accepts arbitrary file URIs from third-party content pickers without checking if they point to the app's own private data directory. |
| 1087744 | low | deep link traversal WebView bridge abuse | Deep link path prefix validation fails to canonicalize traversal segments before routing into a bridge-enabled WebView. |
| 1454002 | low | exported activity file URI exposure | Multi-file intent handler on an exported upload activity lacks internal path validation. |
| 1172205 | low | incomplete mobile OAuth token revocation | Mobile logout request omits a required token hint parameter, leaving OAuth bearer tokens valid after sign-out. |
| 1161401 | low | mutable implicit PendingIntent hijacking | Download completion notification uses a mutable implicit PendingIntent, allowing a notification-listener app to inherit permissions. |
| 185862 | low | unprotected system location broadcast | System broadcasts carrying sensitive location data lack permission restrictions, letting zero-permission apps track GPS coordinates. |
| 80512 | n/a | client-side PIN runtime method hooking | Client-side PIN lock relies solely on a UI check without runtime integrity protections, allowing method hooking bypass. |
| 859136 | n/a | unhandled deeplink intent crash | Missing exception handling in deeplink URI parsing allows co-installed apps to crash the client on demand. |
| 328486 | n/a | unvalidated deep link WebView redirect | Exported deep link handler routes browser-supplied URL query parameters into an internal WebView without destination validation. |

Full originals: https://hackerone.com/reports/<id> for each ID above.

## 9. Gaps and honesty

- **Read vs. total:** 69 of 69 reports in `classified/mobile/` were read (0 smaller reports unread).
- **Off-topic count and breakdown:** 9 of 69 reports were off-topic (`access-control`: 5, `info-disclosure`: 2, `html-injection`: 1, `unrestricted-file-upload`: 1), leaving 60 on-topic reports (87.0%).
- **Variants with < 3 on-topic reports (60 total, 1 report each):**
  - unprotected exported Android components (97295)
  - unvalidated deep link WebView redirect (328486)
  - exported activity WebView URL injection (537670)
  - mobile browser address bar spoofing (175958)
  - deep link redirect and bridge leak (1372667)
  - unvalidated content picker file URI (1142918)
  - unrestricted internal app file access (1408692)
  - exported upload service file theft (258460)
  - deep link traversal WebView bridge abuse (1087744)
  - mutable implicit PendingIntent hijacking (1161401)
  - WebView URL injection bridge takeover (1343300)
  - symlink bypass in exported uploader (375083)
  - insecure in-app browser component (1122177)
  - email verification resets privacy flag (472013)
  - unprotected system location broadcast (185862)
  - missing E2EE public key verification (1189162)
  - missing TLS certificate validation (2293)
  - exported activity file URI exposure (1454002)
  - incomplete mobile OAuth token revocation (1172205)
  - stale video frame transmission (1641088)
  - malformed message client crash (832217)
  - exported activity passcode lock bypass (631206)
  - unauthenticated mobile backend database (1065134)
  - path validation bypass via alias (377107)
  - unhandled deeplink intent crash (859136)
  - deeplink biometric authentication bypass (637194)
  - unsanitized reaction control-character crash (784676)
  - mobile client state overwrite (519059)
  - default remote lookup parameter omission (1167916)
  - unprotected mobile broadcast receiver (1596459)
  - client-side PIN runtime method hooking (80512)
  - mobile app passcode check bypass (1784645)
  - residual encryption keys after logout (1189168)
  - mobile application cache corruption (1074613)
  - mobile client URI obfuscation (176159)
  - unprotected broadcast receiver dialog injection (394332)
  - exposed content provider token leak (473690)
  - third-party app cache database access (377582)
  - sensitive input leakage via logs (462416)
  - mobile browser origin URL spoofing (1751333)
  - unprotected intent unauthorized call initiation (2139260)
  - advertising identifier privacy handling misuse (803941)
  - deep link app PIN bypass (1825679)
  - deep link webview session theft (424443)
  - deep link arbitrary file write (1768166)
  - exposed local proxy port disclosure (292761)
  - protected component access code execution (1095633)
  - hardcoded credentials in mobile binary (246995)
  - insecure global broadcast receiver usage (192886)
  - exported activity webview exposure (694053)
  - mobile client admin override bypass (2043885)
  - Android cloud storage credential leak (440629)
  - Android arbitrary file theft (1094702)
  - unspecified Android application vulnerability (1343528)
  - two-factor authentication bypass (1747978)
  - embedded intent protected component access (200427)
  - unprotected Android SDK broadcast (180349)
  - Android remote user session theft (401940)
  - Android application information disclosure (201855)
  - hardcoded credentials in Android app (412772)
