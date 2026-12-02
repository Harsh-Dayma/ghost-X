# Subdomain takeover (subdomain-takeover) — testing playbook

> Built for authorized testing only, from publicly disclosed HackerOne reports. Every claim traces to a report ID; open it for the full original write-up.
>
> **Corpus stats**: 160 reports in `classified/subdomain-takeover/`, 160 read, 158 on-topic (98.8%). Top variants: dangling subdomain DNS record (20), dangling DNS CNAME record (13), unspecified subdomain takeover surface (10), dangling third-party SaaS CNAME record (7), unclaimed SaaS CNAME record (5).

## 1. What this test is trying to learn

Whether any authoritative DNS record (`CNAME`, `A`, `ALIAS`, `NS`) belonging to the organization points to an external, third-party, or cloud resource that has been decommissioned, deallocated, released, or left unprovisioned without removing the DNS pointer, or points to an external service or hosting platform lacking strict domain ownership verification. The end state you are ruling in or out: an external party claiming the destination resource (SaaS tenant, cloud storage bucket, PaaS custom domain, CDN distribution, deallocated cloud IP address, or unregistered domain) to serve arbitrary content under the target organization's trusted subdomain.

The corpus establishes five primary impact chains stemming from subdomain takeover:
- **Stored cross-site scripting (XSS)** on the target subdomain origin, executing script within the victim's browser session (`217358`, `220002`, `209004`, `2499178`);
- **Parent-domain and SSO session cookie theft**, where session cookies scoped broadly to the parent domain (e.g. `.target.com`) leak to attacker-controlled content hosted on the reclaimed subdomain (`219205`, `172137`, `335330`, `2499178`);
- **Credential harvesting, brand impersonation, and phishing** via authentic-looking portals, customer support helpdesks, and storefronts carrying valid SSL/TLS certificates on genuine company subdomains (`869605`, `1086108`, `1711890`);
- **Interception of internal communications and email routing**, where taking over a dangling CNAME to an unregistered domain or a mail-related record allows configuring MX records to intercept incoming messages (`2499178`, `2567048`, `736863`);
- **Bypassing cross-origin security boundaries**, including Cross-Origin Resource Sharing (CORS) configurations with wildcard subdomain allowlists, OAuth redirect URI restrictions, and Content Security Policies (CSP) trusting subdomains (`335330`, `219205`).

## 2. When to run it

Worth concentrated effort on every external attack surface and infrastructure engagement, especially when:
- The organization delegates subdomains to multi-tenant Software-as-a-Service (SaaS) or Platform-as-a-Service (PaaS) providers such as Zendesk, Fastly, CloudFront, GitHub Pages, Heroku, Shopify, Tumblr, Medium, Unbounce, Statuspage, UserVoice, or hosted course platforms (`869605`, `1457928`, `781614`, `171942`, `180393`, `221631`, `217358`, `1690951`, `824909`);
- Infrastructure decommissioning, migrations, or vendor offboarding have occurred without synchronized DNS cleanup, leaving orphaned DNS pointers (`1457928`, `474798`, `193056`, `1180697`, `1197013`, `1295497`);
- Staging, QA, testing, development, or regional environment subdomains exist in DNS records (`1711890`, `1540252`, `1108125`, `570651`);
- External marketing landing pages, blogs, help centers, status pages, or documentation portals are hosted on third-party platforms (`159156`, `781614`, `824909`, `737695`, `264494`, `863551`);
- Cloud object storage buckets (e.g., AWS S3, Google Cloud Storage, Azure Blob Storage) host static assets or documentation websites (`779442`, `1329792`, `207576`, `186766`, `474798`, `193056`, `531890`);
- Ephemeral or static cloud compute IP addresses are assigned directly via `A` records without dedicated IP reservation (`1182864`, `1179193`, `1112679`, `1197013`, `1180697`, `1295497`);
- Subdomains point to external third-party domain names or typos that may be unregistered or expired (`2499178`, `2552243`, `1312365`);
- Third-party hosting platforms or multi-tenant API portals permit binding custom domains without requiring cryptographic DNS TXT ownership verification (`217358`, `220002`, `209004`, `2523654`, `275714`, `175070`, `210188`, `145224`).

Skip deep takeover verification only on root/apex domains backed by active on-premise infrastructure with no external CNAME or cloud IP delegation, or purely internal private DNS zones unreachable from public networks.

When takeover is confirmed, pair this chapter with [xss.md](xss.md) (script execution and parent-domain cookie theft), [cors.md](cors.md) (wildcard subdomain origin trust), and [auth-bypass.md](auth-bypass.md) (OAuth redirect URI allowlists).

## 3. What you need already

- **Subdomain inventory**: An enumerated list of target subdomains obtained through passive DNS reconnaissance, certificate transparency logs, DNS zone enumeration, and search engine results (`869605`, `195350`, `918946`);
- **DNS resolution tooling**: Command-line DNS query utilities (`dig`, `nslookup`, `massdns`, or custom resolver scripts) to inspect `CNAME`, `A`, `AAAA`, `NS`, and `SOA` records and identify `NXDOMAIN` statuses or alias chains (`2499178`, `1457928`, `388622`, `484420`);
- **HTTP/HTTPS inspection client**: An intercepting HTTP client (such as Burp Suite, `curl`, or a browser) to evaluate HTTP status codes (`404 Not Found`, `403 Forbidden`, `502 Bad Gateway`), server headers, and response bodies for third-party hosting error signatures (e.g., `NoSuchBucket`, `There is no app configured at that hostname`, `Project Not Found`, `No such hub`, or provider proxy headers) (`275714`, `863551`, `163790`, `1297689`, `952166`);
- **WHOIS and domain registrar search tools**: WHOIS querying utilities or web-based registrar lookup interfaces to verify whether external domains referenced in CNAME targets are unregistered and available for purchase (`2499178`);
- **Test accounts on multi-tenant platforms**: Non-privileged research accounts on common multi-tenant SaaS and cloud providers (e.g. AWS, Zendesk, Fastly, CloudFront) to verify tenant name availability and test custom domain binding controls non-destructively without impacting production services (`869605`, `275714`, `2523654`).

## 4. Where to look — surfaces ranked by how often the corpus supports them

The 11 surfaces below represent all variant categories supported by $\ge 3$ on-topic reports in `subdomain-takeover_summary.md`, accounting for 76 on-topic reports. All 75 variants with $< 3$ on-topic reports (encompassing 82 reports) are documented in Section 9.

| # | Surface | What you inspect | Report(s) that prove it |
|---|---|---|---|
| 1 | Dangling subdomain DNS record (20 reports) | Authoritative DNS zone records pointing to decommissioned or unallocated cloud/hosting infrastructure (e.g., `mozaws.net`, `mozgcp.net`, `mozilla.org`) where the record remains active after backend cleanup | 2285286, 2286867, 2287098, 2017323, 2140976, 2171494, 2398630, 2545012, 2123680, 2127469, 2129791, 2131215, 2134671, 2135054, 2143408 |
| 2 | Dangling DNS CNAME record (13 reports) | DNS CNAME aliases pointing to decommissioned cloud endpoints, inactive email delivery providers, unprovisioned storefronts, deleted blogs, or unclaimed CDN/traffic routing profiles | 1457928, 779442, 2567048, 1183296, 1711890, 340580, 388622, 368119, 1256389, 352869, 399165, 142096, 1341133 |
| 3 | Unspecified subdomain takeover surface (10 reports) | Subdomains identified as vulnerable in bounty disclosures where specific DNS record types or provider details were redacted in the public disclosure | 363778, 184884, 263902, 707748, 1130376, 205949, 233408, 197489, 186393, 289051 |
| 4 | Dangling third-party SaaS CNAME record (7 reports) | CNAME records pointing to external SaaS services (status page providers, hosted course platforms, landing page hosts, blogging engines) where tenant accounts were closed or never registered | 159156, 781614, 824909, 221631, 1690951, 737695, 1540252 |
| 5 | Unclaimed SaaS CNAME record (5 reports) | CNAME records delegating subdomains to third-party SaaS services (unconfigured hub services, blogging platforms, hosted forums, helpdesks) returning error pages indicating the tenant is claimable | 863551, 180393, 264494, 171942, 1646554 |
| 6 | Dangling cloud subdomain DNS record (5 reports) | DNS records under cloud-hosted domains pointing to decommissioned, unallocated, or unprovisioned cloud provider resources | 2037032, 2194289, 2269867, 2190380, 2209571 |
| 7 | Dangling cloud IP A record (4 reports) | Static DNS A records pointing to deallocated or released ephemeral cloud compute IP addresses (e.g. AWS EC2, GCP, Azure VMs) that can be reacquired by another cloud tenant | 1295497, 1112679, 1197013, 1180697 |
| 8 | Hosting platform domain binding bypass (3 reports) | Third-party hosting platform API endpoints and parameter validation (URL update parameters, page-notes metadata, alternate API endpoints) allowing custom domain claims without ownership proof | 217358, 220002, 209004 |
| 9 | Unclaimed cloud storage bucket CNAME (3 reports) | Subdomain CNAME records pointing to non-existent or deleted cloud object storage bucket endpoints (e.g. AWS S3 buckets) that allow public registration | 1329792, 207576, 186766 |
| 10 | Dangling object storage DNS record (3 reports) | DNS records referencing decommissioned, deleted, or unprovisioned cloud object storage website endpoints returning bucket-not-found errors | 474798, 193056, 531890 |
| 11 | Dangling subdomain DNS misconfiguration (3 reports) | Misconfigured or orphaned DNS records leaving target subdomains claimable by external parties across various infrastructure setups | 1280167, 1101877, 1089502 |

### How hunters actually found these

- **Enumerating subdomains and filtering for 404s or `NXDOMAIN` CNAME chains**: Hunters enumerated subdomains from public lists, search results, and infrastructure domains, then filtered for provider 404 pages (`1717626`, `952166`, `953719`, `1474784`, `195350`) or traced chained `CNAME` records returning `NXDOMAIN` (`383564`, `484420`).
- **Checking CNAME/NS targets against WHOIS and provider signup flows**: Hunters ran DNS and WHOIS lookups to spot unregistered external CNAME targets (`2499178`), deleted cloud DNS `NS` zones (`746000`), nonexistent storage buckets (`918946`, `1297689`, `294201`, `1329792`), and unclaimed SaaS or CDN bindings (`869605`, `145224`, `2523654`).
- **Auditing `A` records for terminated cloud compute IPs**: Hunters queried `A` records for target subdomains and spotted static IPs still pointing to deallocated or ephemeral cloud instances (`1295497`, `1294492`, `1034023`).
- **Probing prior hosting-platform domain-binding fixes**: Hunters reviewed earlier disclosed fixes on third-party landing-page platforms and tested alternate page-update parameters, URL-change endpoints, and page-notes metadata APIs for missing ownership validation (`217358`, `220002`, `209004`).
- **Inspecting parent-domain SSO cookie scope after spotting unclaimed CDNs**: After finding a subdomain pointing to an unclaimed CDN hostname, hunters checked centralized SSO `Set-Cookie` domain attributes to prove parent-domain session cookie theft (`219205`, `172137`).

## 5. Procedure

**Step 1 — Enumerate subdomains and catalog DNS record types.**
Collect all in-scope subdomains through passive DNS reconnaissance, certificate transparency logs, and DNS zone enumeration (`869605`, `195350`, `918946`). Run automated DNS queries for each identified host to resolve `CNAME`, `A`, `AAAA`, `NS`, and `SOA` records (`1457928`, `2499178`, `779442`). Filter results to highlight:
1. Subdomains aliased via `CNAME` to external third-party services, SaaS platforms, or cloud hostnames (`1457928`, `869605`, `1711890`);
2. Subdomains resolving via `A` records to public cloud provider IP address spaces (`1295497`, `1112679`, `1197013`, `1180697`);
3. Subdomains delegating authority via `NS` records to external DNS zones (`746000`, `1342422`, `794382`).
*Expected result*: A structured baseline mapping every discovered subdomain to its resolved IP/alias targets and DNS status (`2285286`, `1457928`).
*When to stop*: When every in-scope subdomain has its DNS records categorized and active resolving hosts are separated from unresolved or external targets.

**Step 2 — Trace CNAME alias chains and inspect destination status.**
Trace the full alias resolution chain for every subdomain configured with a `CNAME` record (`340580`, `484420`, `325336`):
1. *NXDOMAIN targets*: check whether the ultimate CNAME destination domain returns `NXDOMAIN` during recursive DNS resolution (`388622`, `484420`, `383564`).
2. *Unregistered external domains*: inspect whether the destination domain in the CNAME record is expired or unregistered (`2499178`, `2552243`, `1312365`). Run a WHOIS lookup and registrar availability check on the target domain name (`2499178`).
3. *Chained cloud aliases*: trace intermediate CNAME hops pointing to deallocated cloud VMs, traffic managers, or load balancers (`484420`, `383564`, `325336`).
*Expected result*: Identification of CNAME records that point to non-existent hostnames, deprovisioned resources, or unregistered third-party domains (`1457928`, `2499178`, `388622`).
*When to stop*: When all CNAME destination domains are confirmed active and legally owned, or flagged as orphaned.

**Step 3 — Inspect third-party SaaS and PaaS custom domain bindings.**
Inspect HTTP/HTTPS responses and tenant registration workflows for subdomains pointing to multi-tenant SaaS or PaaS providers (`869605`, `1646554`, `781614`, `824909`, `737695`, `180393`, `221631`, `264494`, `159156`, `1690951`, `1711890`, `863551`):
1. Send HTTP and HTTPS requests to the subdomain; record response status codes, body text, and headers (`275714`, `863551`, `952166`).
2. Identify vendor-specific error messages indicating an unlinked or deleted tenant (e.g., `Help Center Closed`, `There is no app configured at that hostname`, `Project Not Found`, `No such hub`, `Site not found`) (`863551`, `1646554`, `163790`, `952166`).
3. Verify tenant registration availability safely by checking whether the orphaned tenant identifier or custom domain mapping can be claimed by an arbitrary account (`869605`, `1646554`, `171942`, `275714`).
*Expected result*: Pinpointing subdomains where the third-party account was terminated or never created while the DNS delegation remained active (`869605`, `781614`, `824909`).
*When to stop*: When all SaaS-pointed subdomains are confirmed bound to active, verified enterprise accounts, or documented as claimable.

**Step 4 — Audit cloud object storage buckets and website hosting endpoints.**
Probe subdomains resolving to cloud object storage website or REST endpoints (AWS S3, Google Cloud Storage, Azure Blob Storage) via `CNAME` or `ALIAS` records (`1329792`, `207576`, `186766`, `474798`, `193056`, `531890`, `779442`, `918946`, `1297689`):
1. Make HTTP and HTTPS requests directly to the subdomain hostname.
2. Inspect the XML or HTML response body for cloud storage error codes indicating the bucket does not exist (e.g., `NoSuchBucket`, `The specified bucket does not exist`, `BucketNotFound`, or HTTP 404 responses with cloud storage headers) (`207576`, `193056`, `1297689`).
3. Check whether the target bucket name (matching the FQDN or CNAME destination) is available for registration in the provider console without domain ownership verification (`1329792`, `207576`, `186766`, `474798`, `531890`).
*Expected result*: Confirmation that a DNS record references a non-existent cloud storage bucket name that any cloud account can provision to serve custom web content (`207576`, `193056`, `474798`).
*When to stop*: When all cloud storage CNAMEs point to existing, organization-controlled storage buckets.

**Step 5 — Probe cloud compute IP allocations (dangling A records).**
Probe cloud compute IP allocations for subdomains resolving via `A` records to cloud infrastructure IP blocks (AWS EC2, Google Cloud Compute, Azure Virtual Machines) (`1295497`, `1112679`, `1197013`, `1180697`, `1182864`, `1179193`, `276269`):
1. Query the subdomain's `A` record to extract the destination IP address (`1295497`, `1112679`).
2. Connect to the IP address over HTTPS (port 443) and inspect the presented TLS/SSL certificate (`1112679`): check if the certificate is self-signed, belongs to an unrelated organization, or is absent.
3. Test whether the IP address belongs to an ephemeral cloud pool that was released by the organization upon terminating a virtual machine (`1295497`, `1112679`).
4. In cloud providers permitting regional public IP allocation, determine whether the IP address is unallocated and can be claimed by a newly provisioned instance under a researcher account (`1197013`, `1180697`, `1182864`, `1179193`).
*Expected result*: Discovery of static DNS `A` records pointing to released cloud IP addresses that can be claimed by an external cloud account (`1197013`, `1180697`, `1112679`, `1295497`).
*When to stop*: When every cloud `A` record is verified to point to an active, reserved, organization-owned compute asset.

**Step 6 — Test cloud CDN distributions, PaaS custom domains, and hosting platform binding bypasses.**
Evaluate multi-tenant cloud CDN and custom domain binding controls (`175070`, `219205`, `172137`, `210188`, `145224`, `365853`, `163790`, `424669`):
1. *Missing CDN distributions*: check for HTTP error responses indicating that an active CNAME points to a CDN service (such as CloudFront or Fastly) where no distribution currently claims the subdomain as an alternate domain name (`175070`, `219205`, `172137`).
2. *Hosting platform parameter injection*: on third-party website hosting and landing page platforms, test whether page creation or domain update APIs accept arbitrary custom domains without verifying DNS ownership (`217358`, `220002`, `209004`). Test injecting the target domain into alternate URL-change parameters (`217358`), modifying URL update API endpoints (`220002`), or appending domain parameters to page-metadata/notes update requests (`209004`).
3. *Unverified custom domain grace periods*: test whether static hosting providers serve custom domain traffic immediately upon entry for a temporary grace period (e.g. 7 days) before enforcing DNS ownership verification (`2523654`).
*Expected result*: Identification of CDN endpoints or hosting platform API parameter bypasses allowing arbitrary accounts to bind target subdomains (`217358`, `175070`, `2523654`).
*When to stop*: When CDN distributions and hosting platform endpoints enforce strict pre-binding DNS ownership validation.

**Step 7 — Inspect DNS zone delegations, nameservers, and staging/cloud configurations.**
Audit DNS zone delegation and development infrastructure (`746000`, `1342422`, `794382`, `1092859`, `1280167`, `1101877`, `1089502`, `1108125`, `570651`):
1. *Dangling nameserver delegations*: query `NS` records for subdomains to verify whether zone authority is delegated to cloud DNS hosted zones (such as AWS Route 53 or Azure DNS) that were deleted or deprovisioned (`746000`, `1342422`, `794382`).
2. *Staging and internal subdomains*: examine staging, testing, and legacy DNS records for stale entries pointing to defunct external services (`1280167`, `1101877`, `1089502`, `1108125`, `570651`).
3. *Wildcard domain records*: check whether wildcard DNS records (`*.target.com`) route unresolved subdomains to external services without explicit tenant reservation (`915649`, `148770`).
*Expected result*: Discovery of dangling NS zone delegations or orphaned staging DNS records allowing complete control over subdomain resolution (`746000`, `1280167`).
*When to stop*: When all delegated nameservers and staging records resolve to actively managed, authoritative company DNS zones.

**Step 8 — Evaluate impact chaining and security boundaries before reporting.**
Trace and document the full blast radius across connected application domains before submitting a report:
1. *Parent-domain session cookies*: inspect `Set-Cookie` headers on the organization's main web applications and single sign-on (SSO) portals (`219205`, `172137`, `335330`, `2499178`). Check if cookies specify `Domain=.target.com` (allowing any subdomain to read or overwrite the cookie).
2. *Cross-Origin Resource Sharing (CORS)*: test API endpoints across the organization to determine if `Access-Control-Allow-Origin` dynamically trusts subdomains via regex (e.g., `https://*.target.com`) or reflects subdomain origins (`335330`).
3. *OAuth / OIDC redirect URI allowlists*: verify whether identity providers allow wildcard subdomains in OAuth `redirect_uri` parameters, allowing an attacker on the claimed subdomain to capture authorization codes or access tokens (`335330`).
4. *Content Security Policy (CSP) allowlists*: check if high-security applications list `*.target.com` in their `script-src` or `frame-src` directives, converting the subdomain takeover into stored XSS on the primary domain (`217358`, `220002`, `209004`, `2499178`).
5. *Email routing and MX records*: for takeovers involving unregistered CNAME destination domains or mail records, verify whether an attacker can configure MX records to intercept incoming emails addressed to the organization (`2499178`, `2567048`, `736863`).
*Expected result*: A comprehensive impact chain documenting the transition from dangling DNS configuration to session hijacking, cross-origin data theft, or email interception (`219205`, `2499178`, `335330`).
*When to stop*: When the entire attack chain is proven with non-destructive evidence and justified with concrete impact.

## 6. How to prove it

The smallest evidence set that conclusively demonstrates subdomain takeover without disrupting production services or violating authorized testing scope:
1. **DNS query output**: Complete command-line output (`dig` or `nslookup`) showing the authoritative record (`CNAME`, `A`, `NS`), the destination hostname or IP, and the resolution status (such as `NXDOMAIN` or CNAME target) (`2499178`, `869605`, `1457928`, `388622`);
2. **HTTP response evidence**: Raw HTTP request and response headers showing the third-party provider's unclaimed signature (such as `NoSuchBucket`, unconfigured tenant error, or 404 from a known SaaS/CDN provider) (`207576`, `863551`, `175070`, `1297689`);
3. **Safe non-destructive verification proof**: If claiming a tenant or provisioning a resource to verify takeover, host only a harmless, non-indexed static text file (e.g., a unique verification token or report ID) on a dedicated subpath without altering the homepage or defacing public content (`869605`, `175070`, `207576`, `1197013`);
4. **Registrar / WHOIS lookup screenshots**: For takeovers involving unregistered external domains, include registrar search results demonstrating that the target domain is available for public registration — without purchasing the domain if prohibited by scope, budget, or local residency rules (`2499178`);
5. **Cloud IP allocation proof**: For deallocated cloud compute IPs, provide provider console output or API metadata showing the IP address was allocated to an attacker-controlled test instance (`1197013`, `1180697`, `1182864`);
6. **Impact chain documentation**: Explicitly detail the reached security boundaries, including parent-domain cookie scoping (`219205`, `172137`), CORS allowlists (`335330`), or OAuth redirect URI patterns that can be abused.

*Strict prohibitions*: Do NOT execute defacements, host unauthorized marketing/SEO content, deploy malicious scripts, exfiltrate real user data, or hijack active customer accounts.

## 7. False positives and dead ends

- **Mandatory domain ownership verification**: Many modern cloud, CDN, and SaaS providers (e.g., GitHub Pages, Heroku, AWS CloudFront, Shopify) require adding cryptographic DNS TXT verification records before a custom domain can be bound to a new tenant. A 404 response on such platforms without the ability to claim the hostname is a dead end (`2523677`).
- **Unregistered domains subject to registrar or residency restrictions**: In report `2499178`, a dangling CNAME pointed to an unregistered domain, but strict country-code top-level domain (ccTLD) residency requirements prevented immediate acquisition; the DNS vulnerability exists, but acquisition may be legally or procedurally restricted.
- **Provider API domain binding restrictions**: Attempting to claim a custom domain where the service provider's backend enforces tenant authorization or blocks unverified custom domains. In reports `217358`, `220002`, and `209004`, multiple standard API endpoints rejected custom domain claims before the researcher identified an unvalidated alternate parameter or metadata endpoint.
- **Dangling cloud IPs belonging to active third parties or shared CDN pools**: A subdomain resolving to an IP address that returns 404 or an unexpected TLS certificate does not guarantee the IP can be reallocated (`1112679`). If the IP is owned by another enterprise or is part of a shared load balancer/CDN pool (e.g. Cloudflare, Akamai, Fastly), it cannot be claimed via cloud IP reallocation.
- **NXDOMAIN status on internal or private DNS zones**: An `NXDOMAIN` response on internal split-horizon DNS records or private subdomains unreachable from the public internet cannot be claimed by external adversaries.
- **Temporary CDN or gateway 502/503 errors**: Transient backend timeouts or de-provisioning cycles can return error pages that mimic unclaimed services; verify persistent DNS records and provider tenant status rather than relying solely on transient HTTP status codes.

## 8. What the read reports teach, in one line each

| Report ID | Severity | Variant | One-line lesson |
|---|---|---|---|
| 2499178 | critical | dangling CNAME to unregistered domain | Dangling CNAMEs pointing to expired external domains enable full domain takeover, email interception, and cookie theft without requiring domain registration if residency rules restrict purchase. |
| 1197013 | high | dangling cloud IP A record | Dangling DNS A records pointing to unallocated cloud compute IP addresses allow any tenant in that cloud region to reacquire the IP and serve verification content. |
| 1180697 | high | dangling cloud IP A record | When a cloud compute instance is terminated without removing its static DNS A record, acquiring that IP on a new cloud instance gives full HTTP response control. |
| 275714 | high | unclaimed third-party API portal domain | Third-party API proxy headers in HTTP responses expose external portal providers where custom domains can be claimed via trial accounts without ownership verification. |
| 1182864 | medium | dangling A record to cloud IP | Static DNS A records pointing to deallocated cloud compute IP addresses can be claimed by allocating that IP to a newly launched cloud instance. |
| 1179193 | medium | dangling A record to cloud IP | Verifying domain ownership scope via WHOIS and resolving dangling A records to released cloud IPs allows taking over HTTP responses. |
| 869605 | medium | unclaimed SaaS helpdesk CNAME record | Dangling helpdesk CNAMEs can be safely verified by confirming tenant availability during trial signup and publishing an unpublished PoC article. |
| 1112679 | low | dangling cloud IP A record | Inspecting TLS certificates on subdomains resolving to cloud IPs reveals whether the deallocated IP has been claimed by an unrelated third party. |
| 217358 | low | hosting platform domain binding bypass | Hosting platform domain validation bypasses occur when alternate page-update parameters fail to enforce custom domain ownership checks. |
| 220002 | low | hosting platform domain binding bypass | Reviewing prior bug bounty fixes reveals that developers often patch one URL-modification parameter while leaving alternate API endpoints unvalidated. |
| 209004 | low | hosting platform domain binding bypass | Domain binding authorization must be validated across all metadata endpoints; page-notes update APIs may accept arbitrary domain parameters. |
| 195350 | low | unclaimed SaaS podcast hosting CNAME | Enumerating subdomains on infrastructure calling domains reveals forgotten CNAME delegations pointing to unclaimed third-party podcast hosting services. |
| 2523654 | low | unverified static hosting custom domain | Static hosting services that serve custom domain traffic during a 7-day grace period before requiring DNS verification are vulnerable to temporary takeover. |
| 175070 | n/a | unclaimed CDN distribution CNAME | Missing CDN distribution error responses on HTTP/HTTPS indicate that a subdomain can be claimed as an alternate CNAME on a new CDN distribution. |
| 171942 | n/a | unclaimed SaaS CNAME record | Tracing DNS aliases and redirect chains identifies expired custom domain mappings on external blogging platforms that can be claimed by new accounts. |
| 207576 | n/a | unclaimed cloud storage bucket CNAME | CNAME alias chains resolving to unregistered cloud object storage bucket names allow third parties to register the bucket and serve restricted PoC files. |

Full originals: https://hackerone.com/reports/<id> for each ID above.

## 9. Gaps and honesty

This chapter deep-read all 160 reports in `classified/subdomain-takeover/` (160 read out of 160 total in folder, 158 on-topic, 2 off-topic). Zero smaller reports remain unread.

The 2 off-topic reports identified and excluded from variant support are:
- `noise` (1 report: empty disclosed report body containing only metadata with no vulnerability description, reproduction steps, or discovery context);
- `info-disclosure` (1 report: sensitive source code, configuration secrets, and production keys exposed on a de-operated subdomain endpoint rather than DNS-level takeover).

Across the 158 on-topic reports, 11 primary variants reached $\ge 3$ reports (covering 76 reports) and form the core procedure above. The remaining 75 distinct variants have $< 3$ on-topic reports (encompassing 82 reports) and are cataloged here for complete transparency:
- **unclaimed CDN distribution hostname** (2 reports: `219205`, `172137`)
- **unclaimed cloud object storage bucket** (2 reports: `918946`, `161428`)
- **dangling CDN CNAME binding** (2 reports: `210188`, `145224`)
- **dangling CNAME external hosting** (2 reports: `952166`, `953719`)
- **unclaimed PaaS custom domain CNAME** (2 reports: `365853`, `163790`)
- **dangling A record to cloud IP** (2 reports: `1182864`, `1179193`)
- **dangling subdomain DNS records** (2 reports: `1966262`, `149679`)
- **trailing dot FQDN routing takeover** (1 report: `1086108`)
- **unclaimed SaaS helpdesk CNAME record** (1 report: `869605`)
- **unclaimed cloud resource DNS record** (1 report: `317005`)
- **unregistered nameserver or referenced domain** (1 report: `1092859`)
- **dangling CNAME to unregistered domain** (1 report: `2499178`)
- **host header routing takeover** (1 report: `2188240`)
- **dangling DNS record to unregistered TLD** (1 report: `1312365`)
- **unclaimed SaaS podcast hosting CNAME** (1 report: `195350`)
- **dangling nameserver delegation zone** (1 report: `746000`)
- **unclaimed A-record third-party host** (1 report: `1034023`)
- **unclaimed CNAME third-party website builder** (1 report: `1717626`)
- **dangling third-party subdomain host** (1 report: `335330`)
- **dangling cloud traffic manager CNAME** (1 report: `383564`)
- **dangling CNAME landing page service** (1 report: `407355`)
- **unclaimed cloud service subdomain** (1 report: `661751`)
- **dangling chained CNAME cloud VM** (1 report: `484420`)
- **dangling object storage bucket reference** (1 report: `1297689`)
- **dangling CNAME cloud webservice** (1 report: `892667`)
- **wildcard custom domain claim bypass** (1 report: `148770`)
- **dangling object storage bucket CNAME** (1 report: `294201`)
- **unclaimed CDN custom domain CNAME** (1 report: `2706358`)
- **unverified static hosting custom domain** (1 report: `2523654`)
- **ephemeral cloud DNS CNAME record** (1 report: `1294492`)
- **unclaimed SaaS brand portal CNAME** (1 report: `1474784`)
- **unclaimed cloud CDN endpoint** (1 report: `900062`)
- **chained dangling cloud app CNAME** (1 report: `325336`)
- **unclaimed third-party API portal domain** (1 report: `275714`)
- **provider API domain claim bypass** (1 report: `202767`)
- **unclaimed cloud app CNAME record** (1 report: `665398`)
- **dangling DNS A record** (1 report: `1296366`)
- **dangling CNAME to external service** (1 report: `49663`)
- **dangling DNS to cloud storage** (1 report: `1406335`)
- **dangling cloud DNS zone delegation** (1 report: `794382`)
- **dangling CNAME to expired service** (1 report: `201796`)
- **dangling DNS to cloud hosting** (1 report: `874482`)
- **dangling DNS subdomain takeover** (1 report: `1715538`)
- **dangling CNAME to hosted service** (1 report: `181665`)
- **dangling CNAME to CDN service** (1 report: `165309`)
- **dangling NS record zone delegation** (1 report: `1342422`)
- **dangling CNAME to landing service** (1 report: `208719`)
- **dangling DNS to site builder** (1 report: `1527405`)
- **dangling CNAME to CDN endpoint** (1 report: `1763817`)
- **unclaimed CDN distribution CNAME** (1 report: `175070`)
- **dangling workspace CNAME record** (1 report: `1354066`)
- **unclaimed static hosting CNAME** (1 report: `1429148`)
- **unregistered typo domain CNAME** (1 report: `2552243`)
- **unclaimed PaaS CNAME record** (1 report: `424669`)
- **unclaimed SaaS helpdesk subdomain** (1 report: `759454`)
- **undisclosed dangling DNS record** (1 report: `1718371`)
- **dangling third-party CDN DNS record** (1 report: `154425`)
- **unclaimed domain mapping DNS alias** (1 report: `295330`)
- **unclaimed third-party CDN DNS record** (1 report: `1963213`)
- **missing domain ownership verification** (1 report: `2523677`)
- **dangling hosting IP DNS record** (1 report: `233402`)
- **dangling SaaS storefront DNS record** (1 report: `416474`)
- **dangling status page subdomain** (1 report: `1570591`)
- **dangling PaaS app DNS record** (1 report: `1379910`)
- **dangling CDN service DNS record** (1 report: `178409`)
- **dangling staging subdomain DNS misconfiguration** (1 report: `1108125`)
- **abandoned SaaS helpdesk subdomain record** (1 report: `1486670`)
- **unclaimed cloud storage bucket DNS** (1 report: `1102537`)
- **dangling API subdomain DNS record** (1 report: `241503`)
- **unclaimed cloud compute instance DNS** (1 report: `276269`)
- **dangling wildcard subdomain DNS records** (1 report: `915649`)
- **unclaimed SaaS custom domain DNS** (1 report: `269109`)
- **dangling mail subdomain DNS record** (1 report: `736863`)
- **dangling development subdomain DNS record** (1 report: `570651`)
- **unclaimed hosted CMS domain DNS** (1 report: `274336`)
