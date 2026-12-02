# Email Header & Spoofing (email-header) — testing playbook

> Built for authorized testing only, from publicly disclosed HackerOne reports. Every claim traces to a report ID; open it for the full original write-up.
> **Stats:** 28 reports in `classified/email-header/` | 28 read (53.6% on-topic, 15/28) | **Top variants:** forged sender header via mailer (7), missing SPF and DMARC records (3), missing DMARC policy enforcement (1), permissive SPF and missing DMARC (1), missing SPF record spoofing (1) | **Top surfaces:** forged sender header via mailer, missing SPF and DMARC records.

## 1. What this test is trying to learn

Whether an unauthorized external mailer can send messages with a forged sender header (`From`) claiming the target organization's domain, and whether the target's DNS email authentication controls (SPF, DKIM, and DMARC) are missing, permissive, or unenforced. The end state you are ruling in or out: spoofed emails purporting to come from the target domain or its support addresses arriving in a controlled recipient inbox without rejection.

## 2. When to run it

Worth concentrated effort when the target operates corporate or customer-facing email domains, sends transactional or support emails (e.g., support addresses), or exposes subdomains that may lack the root domain's mail policies. Skip deep testing if the target's scope explicitly excludes email spoofing, SPF/DMARC/DKIM findings, or social engineering, or if the domain is parked and does not send mail.

Pair this chapter with [subdomain-takeover.md](subdomain-takeover.md) when auditing unconfigured or dangling subdomains, [info-disclosure.md](info-disclosure.md) when harvesting corporate email addresses via OSINT, and [auth-bypass.md](auth-bypass.md) when evaluating social-engineering or account-recovery impersonation chains.

## 3. What you need already

A list of in-scope domains and subdomains, a DNS lookup tool or online SPF/DMARC validator, a controlled recipient mailbox to receive test deliveries, and an authorized external mailer or spoofing test tool to verify whether forged sender headers are accepted.

## 4. Where to look — surfaces ranked by how often the corpus supports them

| # | Surface | What you inspect | Report(s) that prove it |
|---|---|---|---|
| 1 | Forged sender header via mailer | Whether an external mailer or hosted mail script can send an email with the target's `From` address and have it reach a controlled inbox | 1878756, 163156, 163526, 276614, 240987, 229599, 163501 |
| 2 | Missing SPF and DMARC records | DNS TXT records for the target domain (`SPF` and `_dmarc` records): whether both are absent | 423336, 418743, 1176090 |

### How hunters actually found these

Recurring discovery behaviors from the `how_found` notes in this class:

- **Harvesting target email addresses via OSINT:** Collecting organization and support email addresses before testing spoofing (`1878756`, `240987`, `229599`).
- **Auditing DNS TXT records with validators:** Checking SPF, DKIM, and `_dmarc` records across root domains and subdomains to spot missing records, neutral or soft-fail SPF qualifiers, or `p=none` DMARC policies (`423336`, `418743`, `1180668`, `263736`, `224186`).
- **Sending forged test emails via external mailers:** Using public spoofing services or hosted PHP mail scripts to send a benign forged `From` message to a controlled inbox (`163156`, `163526`, `263508`, `276614`, `496360`).
- **Contrasting delivery against a protected baseline:** Comparing test delivery behavior against a known-protected domain to confirm inbox arrival stems from missing target controls rather than lenient recipient filtering (`163501`).

## 5. Procedure

**Step 1 — Inventory target domains and email addresses.** Gather the in-scope root domains, subdomains, and public-facing organization or support email addresses (e.g., via OSINT discovery as in report 1878756). Expected outcome: a complete list of domains and sender addresses that send or could be impersonated in mail. Stop when every in-scope domain and public support address is cataloged.

**Step 2 — Inspect DNS email authentication records.** Query the DNS TXT records for each target domain and subdomain to check SPF, DKIM, and DMARC (`_dmarc`) policies (reports 423336, 418743). Expected outcome: confirmation of whether records are missing or use permissive qualifiers such as soft-fail, neutral, or `p=none`. Stop once every target domain has a recorded SPF and DMARC status.

**Step 3 — Test forged sender delivery to a controlled inbox.** Send a benign test message with a forged `From` header claiming the target domain or support address (reports 240987, 229599) using an external mailer or hosted mail script to your own controlled mailbox. Expected outcome: observation of whether the message is rejected, quarantined, or delivered to the inbox. Stop after verifying delivery behavior for each vulnerable or unverified target domain.

**Step 4 — Compare against a protected baseline.** Contrast ambiguous test deliveries against a known-protected domain (report 163501) using the same mailer and recipient inbox. Expected outcome: proof that inbox delivery results from the target's missing or permissive authentication controls rather than lenient recipient filtering. Stop once baseline comparison confirms or rules out target-side enforcement gaps.

## 6. How to prove it

The smallest evidence set that holds up in a report: the DNS query output showing missing or non-enforcing SPF/DMARC records, the test email headers from the controlled recipient inbox showing the forged `From` address and authentication results, and confirmation that the message arrived without rejection. No real user mailboxes or phishing content.

## 7. False positives and dead ends

- **Generic advisories without target-specific verification** — filing a report based solely on missing SPF/DMARC records without demonstrating discovery steps or delivery impact (report 1176090) is weak and frequently rejected.
- **Recipient-side spam filtering** — a spoofed email landing in spam rather than the inbox may still indicate missing enforcement, but programs often require clear proof of inbox delivery or lack of `p=reject`/`p=quarantine` before triaging.
- **Out-of-scope or non-sending domains** — many bug bounty programs explicitly exclude missing SPF/DMARC/DKIM or email spoofing; verify program scope before testing.

## 8. What the read reports teach, in one line each

| Report ID | Severity | Variant | One-line lesson |
|---|---|---|---|
| 263736 | none | neutral SPF record spoofing | The domain configures a neutral SPF qualifier instead of a strict fail policy to block unauthorized senders. |
| 1180668 | none | permissive SPF and missing DMARC | The domain configures a soft-fail SPF policy without DMARC or DKIM enforcement to reject spoofed sender headers. |
| 224186 | n/a | permissive DMARC none policy | The DMARC policy enforces a non-blocking none action for both the root domain and subdomains instead of rejecting forged mail. |

Full originals: https://hackerone.com/reports/<id> for each ID above.

## 9. Gaps and honesty

This chapter read all 28 reports in `classified/email-header/` (0 smaller reports unread). Of the 28 reports, 15 (53.6%) were on-topic and 13 were off-topic (`misconfiguration`: 11, `host-header-injection`: 1, `noise`: 1). Five distinct on-topic variants had fewer than 3 supporting reports and are omitted from Section 4:
- `missing DMARC policy enforcement` (1 report: 496360)
- `permissive SPF and missing DMARC` (1 report: 1180668)
- `missing SPF record spoofing` (1 report: 263508)
- `neutral SPF record spoofing` (1 report: 263736)
- `permissive DMARC none policy` (1 report: 224186)
