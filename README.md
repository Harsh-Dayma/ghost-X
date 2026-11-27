# GHOST-X: Evidence-Backed Web Security Testing Playbook

GHOST-X is a structured, source-cited web vulnerability assessment and penetration testing (VAPT) field manual. Each chapter is constructed from real-world disclosed bug bounty reports, identifying where vulnerabilities actually manifest, the missing controls that cause them, and step-by-step verification procedures.

---

## Testing Chapters

| Vulnerability Class | Description | Playbook Link |
|---|---|---|
| **Cross-Site Scripting (XSS)** | Reflected, stored, and DOM-based injection sinks | [xss.md](playbooks/xss.md) |
| **Remote Code Execution (RCE)** | Command injection, deserialization, and runner escapes | [rce.md](playbooks/rce.md) |
| **Insecure Direct Object References (IDOR)** | Horizontal and vertical object reference tampering | [idor.md](playbooks/idor.md) |
| **Authentication & Session Bypasses** | Password reset flaws, 2FA bypasses, and token issues | [auth-bypass.md](playbooks/auth-bypass.md) |
| **Sensitive Information Disclosure** | Leaked credentials, exposed endpoints, and cloud keys | [info-disclosure.md](playbooks/info-disclosure.md) |
| **Server-Side Request Forgery (SSRF)** | Internal metadata, cloud backends, and parser pivots | [ssrf.md](playbooks/ssrf.md) |
| **SQL Injection (SQLi)** | Parameter injection, ORM escapes, and second-order flaws | [sqli.md](playbooks/sqli.md) |
| **Broken Access Control** | Role escalation, administrative boundary failures | [access-control.md](playbooks/access-control.md) |
| **Cross-Site Request Forgery (CSRF)** | State-changing actions lacking anti-CSRF protections | [csrf.md](playbooks/csrf.md) |
| **Path Traversal & Arbitrary File Read** | Path canonicalization bypasses and directory escapes | [path-traversal.md](playbooks/path-traversal.md) |
| **Open Redirection** | Parameter manipulation, OAuth callback confusion | [open-redirect.md](playbooks/open-redirect.md) |
| **Business Logic Flaws** | State-machine confusion, race conditions, workflow bypasses | [business-logic.md](playbooks/business-logic.md) |
| **Subdomain Takeover** | Dangling DNS CNAME and cloud provider re-registration | [subdomain-takeover.md](playbooks/subdomain-takeover.md) |
| **GraphQL Vulnerabilities** | Introspection, query manipulation, node ID bypasses | [graphQL.md](playbooks/graphQL.md) |
| **Insecure Deserialization** | Object stream tampering across Java, PHP, Ruby, and Python | [deserialization.md](playbooks/deserialization.md) |
| **CORS Misconfigurations** | Insecure wildcard reflection and null origin acceptance | [cors.md](playbooks/cors.md) |

---

## Chapter Structure

Every chapter follows an identical nine-part testing methodology:
1. **Target Learning Goal:** What the test determines.
2. **Execution Timing:** When the test is relevant during an assessment.
3. **Prerequisites:** What access, accounts, and tools are required.
4. **Target Surfaces Table:** Attack surfaces ranked by real-world report frequency, citing report IDs.
5. **Step-by-Step Procedure:** Actionable, non-destructive testing steps.
6. **Proof Standards:** Minimal, harmless proof-of-concept requirements.
7. **False Positives & Dead Ends:** Documented non-issues to avoid wasting time.
8. **Real-World Lessons:** Key findings and techniques from high-quality disclosures.
9. **Gaps & Honesty:** Statistical breakdown of reviewed data and edge cases.

---

## Scope & Authorized Testing Notice

This repository is developed strictly for educational, defensive, and authorized security assessments. All testing activities must only be carried out against systems you have explicit, documented permission to test.
