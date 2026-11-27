# GraphQL vulnerabilities (graphQL) — testing playbook

> Built for authorized testing only, from publicly disclosed HackerOne reports. Every claim traces to a report ID; open it for the full original write-up. Sources: classified/graphQL/ (86 reports; 86 largest read, 67 on-topic).

## 1. What this test is trying to learn

Whether any GraphQL operation — schema introspection, root queries, nested field selections, Relay global node ID resolvers, mutations, filter compilers, or subscription channels — permits an unauthenticated caller or lower-privileged user to read unauthorized data, invoke restricted operations, or bypass business policies enforced elsewhere in the application. The end state you are ruling in or out:
- Unauthorized access to restricted objects or confidential fields via missing field-level, query-level, or nested resolver authorization (`409973`, `417170`, `882412`, `818848`, `509574`, `489146`);
- Execution of privileged, administrative, or cross-tenant actions through mutations lacking role or permission validation (`905543`, `917875`, `1102652`, `1350095`, `2203432`, `1102660`, `898528`);
- Relay global node identifier (GID) type confusion, IDOR, or unauthorized object traversal across tenant boundaries (`858671`, `960244`, `447930`, `781150`, `978143`, `1618347`);
- Circumvention of global platform policies, session revocation controls, or deactivated/disabled account restrictions via the GraphQL endpoint (`417382`, `1192460`, `608656`, `1711938`);
- Side-channel inference of private program existence, feature flags, or sensitive fields via sorting oracles, aggregation buckets, boolean indicators, or error denial reasons (`955286`, `1838329`, `715192`, `350964`, `347937`, `645299`);
- Full schema exposure through enabled HTTP/WebSocket introspection or denial of service via circular introspection and rate-limit bucket evasion (`291531`, `1132803`, `862835`, `2048725`, `481518`).

## 2. When to run it

Worth concentrated effort on every web application, mobile backend, or microservice architecture exposing a GraphQL endpoint (such as `/graphql`, `/api/graphql`, `/v1/graphql`, `/query`, or WebSocket subscriptions), especially when the target:
- Enforces granular staff, member, or role permissions where web UI views are restricted but underlying GraphQL queries or mutations resolve fields directly (`417170`, `409973`, `882412`, `917875`, `818848`);
- Implements Relay-compliant global node interfaces (`node(id: ...)`), base64-encoded global IDs, or polymorphic type resolvers (`858671`, `960244`, `447930`, `781150`, `1618347`);
- Provides administrative, stateful, or financial mutations alongside REST APIs (`2203432`, `1102652`, `1102660`, `905543`, `460920`, `813300`);
- Supports deep nested associations where child resolvers traverse across trust boundaries (such as organization integrations, team channels, private notes, or activity feeds as in `509574`, `633001`, `528940`, `343464`);
- Powers mobile native apps (e.g., POS clients or iOS/Android apps) that communicate with the backend via GraphQL operations (`905543`, `917875`);
- Enforces session lifecycles, account deactivations, or token scopes that may be validated in REST or web middleware but bypassed at the GraphQL resolver layer (`1192460`, `608656`, `417382`, `1711938`);
- Uses query cost analysis, rate-limit buckets, or caching layers that can be manipulated through parameter anomalies (`481518`, `996041`, `2048725`).

Skip deep GraphQL hunting only on purely RESTful, static, or non-GraphQL applications that expose no schema, query endpoints, or WebSocket subscription services.

## 3. What you need already

- An intercepting HTTP proxy (such as Burp Suite) configured with GraphQL extensions (such as InQL or GraphQL Raider) to inspect queries, variables, and responses;
- At least two distinct user accounts across differing permission tiers (for example, a user with no assigned store permissions vs. an administrator, or a read-only team member as in `417170`, `409973`, `818848`), plus where scope permits, separate tenant/organization accounts to test cross-tenant isolation (`2203432`, `981472`);
- Schema visibility via enabled introspection (`__schema` / `__type`), client-side JavaScript bundles containing operation definitions, or public API documentation (`291531`, `862835`, `423388`);
- Target object identifiers, including numeric primary keys, UUIDs, and base64-encoded Relay global IDs (`gid://...` as in `858671`, `960244`, `447930`);
- A non-destructive testing environment or authorized sandbox accounts to avoid modifying real customer data or disrupting production availability.

## 4. Where to look — surfaces ranked by how often the corpus supports them

Note: In `graphQL_summary.md`, `GraphQL field authorization bypass` is the sole raw variant label reaching >= 3 reports on its own (4 reports: `409973`, `417170`, `882412`, `818848`). Because 57 of the 58 distinct raw variant labels have `< 3` reports individually, the table below clusters recurring on-topic reports into the 7 primary testing surfaces supported by `>= 3` on-topic reports (preserving the `[MAIN (>=3)]` raw variant), while holding the 5 surface-isolated or concurrency/cache-specific cases (`2216036`, `2357443`, `481518`, `996041`, `885539`, `1064869`) and all 57 `< 3` raw variant labels in Section 9.

| # | Surface | What you inspect | Report(s) that prove it |
|---|---|---|---|
| 1 | Query authorization boundaries, namespace privacy, & cross-account disclosure (14 reports) | Top-level root query connections (`users`, `teams`, `members`), namespace path queries, activity feeds, unauthenticated user collections, and private object exposure across program/tenant boundaries | 489146, 958374, 423388, 1085332, 2382120, 614355, 325594, 350964, 343464, 528940, 310946, 2357012, 2233480, 473742 |
| 2 | Mutations missing authorization, role checks, & state validation (13 reports) | Creation, update, and deletion mutations (`deleteReport`, `createWebhook`, `adjustCash`, `sendReceipt`, `deleteNotification`); test staff accounts lacking assigned permissions, cross-store targets, and invalid workflow state transitions | 905543, 917875, 1102652, 1350095, 2203432, 460920, 981472, 449680, 1102660, 792927, 898528, 952095, 813300 |
| 3 | Field-level authorization, sensitive attributes, & nested query resolvers (11 reports) | Query fields returning sensitive attributes (payment provider credentials, balances, manager PINs, private emails, confidential notes, integration tokens); check whether nested child resolvers inherit parent access controls | 409973, 417170, 882412, 818848, 509574, 633001, 1091303, 715192, 707406, 972355, 316810 |
| 4 | Global object identifiers (GID), Relay node interface, & type confusion (7 reports) | The universal `node(id: ID!)` query and mutations accepting global identifiers; test base64-decoded numeric IDs, cross-tenant object IDs, and substituting IDs of unexpected object types to trigger type confusion | 858671, 960244, 978143, 1618347, 447930, 781150, 877642 |
| 5 | Filter compilers, sorting side channels, aggregations, & scope evaluation flaws (7 reports) | `where` / `filter` arguments with logical `_or` operators, `orderBy` / sort fields leaking restricted values via count differentials, search aggregation buckets, and null-matching user scope evaluation | 645299, 955286, 1838329, 781175, 707433, 342978, 347937 |
| 6 | Session revocation, disabled/deactivated accounts, & scoped token boundaries (5 reports) | Replaying GraphQL queries with revoked session cookies, querying via tokens belonging to deactivated or disabled accounts, bypassing mandatory web reactivation flows, and testing scoped API tokens | 608656, 1192460, 417382, 1711938, 1132606 |
| 7 | Schema introspection, WebSocket GraphQL, & query complexity / DoS (4 reports) | Standard HTTP introspection queries (`__schema`), unauthenticated WebSocket connection subscriptions, deeply circular nested introspection, and query cost calculation checks | 291531, 1132803, 862835, 2048725 |

## 5. Procedure

**Step 1 — discover schema, test introspection, and extract client-side operations.** Send a standard GraphQL introspection query (`__schema { types { name } }`) over HTTP POST and GET to discovered GraphQL endpoints (`291531`, `1132803`). If the HTTP endpoint disables introspection or requires authentication, test WebSocket subscription handshakes (`ws://` / `wss://`) to see if introspection is permitted without authentication over WebSockets (`862835`). If introspection is fully disabled server-side, extract query names, mutation signatures, and field paths from client-side JavaScript bundles and mobile application traffic (`423388`, `917875`). Record the complete type definitions, root query fields, and available mutations. Stop when the available schema operations and types are cataloged or verified inaccessible.

**Step 2 — probe field-level authorization and traverse nested object resolvers.** Using a low-privilege test account (such as a staff account with zero permissions or a read-only team member as in `417170`, `409973`, `818848`), issue queries requesting sensitive fields that the UI hides or restricts:
1. *Store and financial settings*: request store payment provider credentials, gateway balances, payout configurations, or manager PINs (`417170`, `1091303`).
2. *Order and customer boundaries*: append order detail fields to customer-only list queries (`882412`) or request private user emails on user connections (`972355`, `316810`).
3. *Nested relational traversal*: navigate relational fields on permitted root objects down to restricted child associations — such as requesting Slack integration channels on team queries (`509574`) or querying confidential system notes on public issue objects (`633001`). Check whether child resolvers fail to enforce the permissions required by the parent view.
Stop when every sensitive field and nested relational path has a documented authorization verdict.

**Step 3 — audit mutations for missing role checks, cross-tenant isolation, and state validation.** For every mutation in the schema — especially deletion, configuration, notification, and financial operations:
1. *Role and permission gates*: replay administrative mutations (e.g. cash drawer adjustments in `905543`, receipt deliveries in `917875`, webhook creations in `1350095`, or notification subscription management in `1102652`, `1102660`) using tokens from low-privilege staff accounts lacking corresponding permissions.
2. *Cross-tenant / cross-store references*: substitute target object identifiers belonging to an unrelated store, team, or program into mutation inputs (`2203432`, `981472`, `449680`, `952095`). Verify whether the mutation checks caller ownership of the target object.
3. *Workflow state and type bypasses*: invoke mutations against objects in completed or closed lifecycle states to check if state-transition locks hold (`813300`), and test mutations intended for specific program tiers against unsupported account types (`460920`).
Stop when every mutation enforces server-side role validation, tenant ownership, and state integrity.

**Step 4 — inspect Relay global object IDs, type confusion, and the node interface.** Where the application uses Relay-compliant global IDs (GIDs):
1. *Decode and analyze GID format*: base64-decode exposed global IDs (`447930`, `858671`). Identify whether the decoded string follows predictable patterns (e.g. `gid://app/ModelName/12345` wrapping sequential integers or UUIDs).
2. *Node interface IDOR*: query the universal `node(id: ID!)` interface using decoded and incremented numeric IDs or cross-account GIDs (`447930`, `978143`, `1618347`). Check whether the resolver permits unauthenticated or unauthorized enumeration of private records.
3. *Global ID type confusion*: in mutations that accept a global ID to delete or modify an object (such as deleting a snippet or annotation as in `858671`, `960244`), supply a GID referencing an entirely different object type that the caller administers (e.g. passing a project GID to a snippet deletion mutation). Observe whether the lookup helper resolves the underlying database model without verifying that the resolved object matches the expected type class, triggering destructive cross-model actions.
4. *Role-scoped node bypasses*: test whether global node queries grant access to structured scope objects based merely on generic platform roles rather than specific project assignments (`781150`).
Stop when all GID resolvers and node interface lookups enforce strict type checking and object-level authorization.

**Step 5 — test query privilege boundaries, namespace privacy, and cross-account data exposure.** Execute root queries from unauthenticated and low-privilege sessions:
1. *Root query collection exposure*: request root-level collections such as `users` or `teams` directly (`489146`, `423388`), checking for exposure of PII, recovery phone numbers, or credentials.
2. *Namespace path traversal*: query namespaces by full path (`614355`) to verify whether secret groups or private user profiles return metadata that is strictly hidden in web and REST views.
3. *Disabled user and recipient leaks*: query user badge resolvers or bounty history connections to determine whether disabled accounts leak profile metadata (`325594`) or arbitrary recipient private emails (`2382120`).
4. *Private program existence oracles*: query user-level report count fields or team VPN suspension booleans with external handles (`350964`, `715192`) and observe whether numeric/boolean vs. null returns leak private program existence.
Stop when top-level query boundaries, namespace privacy, and existence oracles are mapped.

**Step 6 — test filter compilers, sorting oracles, aggregations, and scope logic.** Audit query filtering, sorting, and aggregate mechanisms:
1. *Logical filter bypasses*: submit queries using `where` or `filter` arguments with `_or` operators containing multiple conditions on protected fields (`645299`). Verify whether the query compiler rewrites all clauses to the secure schema or allows subsequent clauses to bypass visibility filters.
2. *Sorting side-channel oracles*: execute identical queries on private collections while varying the `orderBy` argument between public and restricted fields (`955286`). Compare the returned `totalCount` to determine if join logic leaks restricted attribute states without returning the field value itself.
3. *Search aggregations*: query search endpoints that return aggregation buckets (`1838329`), checking if private resource identifiers appear in aggregate counts.
4. *Null-scope evaluation*: test queries on unclaimed or unassigned resources to check if unauthenticated nil user contexts match database records with `NULL` owner IDs (`781175`).
Stop when filtering, sorting, and aggregation features consistently enforce authorization without leaking metadata.

**Step 7 — verify session revocation, account deactivation gates, and query complexity limits.** Probe session management and server-side resource constraints:
1. *Session revocation and logout*: capture an authenticated GraphQL query, revoke the active session or log out in account settings, and replay the request (`417382`). Confirm whether the GraphQL endpoint validates session validity or continues executing queries.
2. *Deactivated and disabled account gates*: authenticate using credentials or API tokens associated with a deactivated or disabled account (`1192460`, `608656`). Test whether the GraphQL endpoint bypasses mandatory web reactivation flows or global API blocks.
3. *Scoped token boundaries*: test whether scoped API tokens can access endpoints or attachments outside their assigned scope (`1711938`, `1132606`).
4. *Query cost and complexity calculation*: test query cost rate-limiting mechanisms with negative pagination limit arguments to check for bucket credit calculation flaws (`481518`), and test nested introspection query depth limits (`2048725`).
Stop when session lifecycle, deactivation policies, and query resource controls are verified.

## 6. How to prove it

Collect the minimal non-destructive evidence that demonstrates an authorization or boundary failure without extracting bulk data or disrupting system availability:
- **For field/query authorization bypasses**: Provide the baseline query sent from a low-privilege or unauthenticated session, along with the JSON response showing unauthorized fields (such as payment credentials, private emails, or restricted settings) returned without permission errors (`417170`, `489146`, `2382120`). Redact real user PII.
- **For mutation authorization flaws**: Provide the mutation request sent from an unauthorized role (e.g., a no-permissions staff account) and the response confirming execution (such as an empty `userErrors` list or returned modified object identifier) (`905543`, `917875`, `1102660`).
- **For GID type confusion and node IDOR**: Document the decoded GID structure, the request to the target mutation or `node` query with the substituted GID, and the resulting response demonstrating cross-type or cross-tenant impact (`858671`, `960244`, `447930`).
- **For side channels and oracles**: Show the paired queries (e.g. sorting by ID vs. restricted field, or querying valid vs. invalid external handles) demonstrating differential count or boolean outputs that leak state (`955286`, `350964`, `715192`).
Never dump entire user databases, delete real user repositories, or flood production servers with denial-of-service queries.

## 7. False positives and dead ends

- **Introspection enabled without unauthorized data access**: Finding that `__schema` introspection is enabled (`291531`, `1132803`) reveals schema architecture and attack surface, but is a low-severity configuration finding rather than a direct vulnerability unless unauthorized queries or mutations succeed.
- **Field returning `null` mistaken for total security**: A field returning `null` does not guarantee authorization is enforced correctly; testers must verify whether sorting side channels (`955286`), filter compilers (`645299`), or aggregate search buckets (`1838329`) leak the underlying value or existence.
- **Base64-encoded GIDs mistaken for encrypted tokens**: Relay global object IDs are simply base64-encoded strings (`gid://...`). Decoding them is trivial; however, a vulnerability only exists if changing the decoded identifier accesses unauthorized objects (`447930`) or confuses the type resolver (`858671`). If the backend enforces strict authorization on the resolved model, the GID is functioning as designed.
- **UI hiding mistaken for API protection (and vice versa)**: An action hidden in the web interface does not mean the GraphQL API restricts it (`417170`, `528940`); conversely, discovering administrative mutation names in compiled client-side JavaScript only represents a vulnerability if the server fails to enforce authorization upon invocation.
- **Transient network timeouts vs. query complexity DoS**: Probing deep nested queries or negative costs (`481518`, `2048725`) must be verified against actual server resource exhaustion or rate-limit bucket replenishment rather than transient client timeouts or network latency.
- **Off-topic vulnerability reports**: In the reviewed corpus, 19 of 86 reports were off-topic (encompassing general access control, information disclosure, race conditions, and business logic) where the core vulnerability did not involve GraphQL mechanics. Confirm that findings exploit GraphQL-specific resolvers, schemas, or type systems.

## 8. What the read reports teach, in one line each

- 1192460 — GraphQL authorization layers validating API token scopes can fail to enforce global account deactivation policies.
- 417382 — GraphQL endpoints can omit session revocation checks, allowing replayed credentials to access sensitive account data post-logout.
- 417170 — UI-restricted staff accounts can query home-index GraphQL operations to access store payment providers and balances due to missing resolver checks.
- 614355 — unauthenticated GraphQL namespace queries by full path bypass web UI and REST API privacy controls on secret groups and private profiles.
- 325594 — GraphQL node and user badge resolvers fail to restrict or hide records belonging to disabled accounts.
- 858671 — mutation object lookup helpers that resolve global IDs without verifying the expected type let callers delete arbitrary project repositories via snippet mutations.
- 905543 — mobile POS cash-adjustment mutations lacking server-side role authorization let low-privileged staff modify cash drawers under another staff member's ID.
- 917875 — replaying captured mobile POS access tokens from no-permission staff against receipt-sending mutations delivers order access links to arbitrary phone numbers.
- 955286 — varying the `orderBy` field in GraphQL queries creates a side-channel oracle where total count differentials leak restricted integration statuses.
- 781175 — database scope queries matching user IDs can let unauthenticated nil users match database records with NULL owner fields.
- 2382120 — combining a sandbox bounty creation API call with a GraphQL bounty history query discloses private recipient email addresses.
- 447930 — Relay node interfaces wrapping sequential primary keys allow unauthenticated enumeration of submission forms to leak private program UUIDs.
- 960244 — dashboard annotation deletion mutations that resolve global IDs without enforcing object class allow developers to delete entire private repositories.
- 2203432 — analytics report deletion mutations can omit team-level authorization checks even when viewing and editing are strictly blocked in the UI.
- 509574 — traversals to nested Slack integration fields in team queries leak private channel names to invited members stripped of all permissions.
- 481518 — query cost calculators that accept negative pagination limit arguments allow callers to replenish their rate-limit bucket.
- 350964 — requesting remaining report counts on user fields for target handles leaks private program existence via numeric versus null responses.
- 781150 — global node interfaces resolving structured scope objects can grant read access to any user with a pentester role regardless of program assignment.
- 528940 — activity feed resolvers can omit the home permission check enforced by web interfaces, exposing private store activity to unprivileged staff.
- 645299 — filter compilers handling logical `_or` conditions can fail to rewrite subsequent clauses to the secure schema, leaking hidden records.
- 633001 — issue notes resolvers that omit visibility filters expose confidential system notes hidden in web and REST interfaces.
- 715192 — boolean VPN suspension fields on team objects remain non-null for external programs, disclosing private program existence.
- 489146 — top-level root users queries lacking authorization expose confidential user records, MFA backup codes, and VPN credentials.
- 423388 — pivoting across Admin API root queries from an app-restricted account accesses store locations, inventory, and marketing data.
- 1102660 — internal deletion mutations for staff order notification subscriptions accept Settings-only permission instead of enforcing Order permission.
- 347937 — feature-gated permission denial reason arrays returned by GraphQL team objects leak private program existence to unauthorized callers.

Full originals: https://hackerone.com/reports/<id> for each ID above.

## 9. Gaps and honesty

This chapter reflects reading **all 86 reports** in `classified/graphQL/` (**0 smaller reports remain unread**). Of the 86 read, **67 (77.9%) were on-topic GraphQL vulnerabilities** and **19 (22.1%) were off-topic**, broken down as: `access-control` (7), `info-disclosure` (5), `noise` (2), `race-condition` (1), `business-logic` (1), `session-management` (1), `dos` (1), and `input-validation` (1).

Across the 67 on-topic reports, `graphQL_summary.md` recorded **58 distinct variant labels**. Only **1 raw variant (`GraphQL field authorization bypass`, 4 reports: `409973`, `417170`, `882412`, `818848`)** individually meets the `>= 3` threshold, while **57 raw variant labels have `< 3` on-topic reports** (6 with 2 reports; 51 with 1 report). Section 4 clusters recurring on-topic reports into 7 primary testing surfaces with `>= 3` reports each, while holding surface-isolated or specialized cases (`2216036`, `2357443`, `481518`, `996041`, `885539`, `1064869`) and all **57 `< 3` raw variants** in this section rather than as standalone main procedure entries:

- **2-report variants (6 variants, 12 reports):**
  - `GraphQL introspection schema exposure` (`291531`, `1132803`)
  - `GraphQL global ID type confusion` (`858671`, `960244`)
  - `GraphQL mutation missing role authorization` (`905543`, `917875`)
  - `GraphQL mutation missing permission check` (`1102652`, `1350095`)
  - `GraphQL node ID unauthorized disclosure` (`978143`, `1618347`)
  - `GraphQL mutation and REST race condition` (`2216036`, `2357443`)
- **Field & nested attribute disclosure (7 single-report variants):**
  - `GraphQL nested field authorization bypass` (`509574`)
  - `GraphQL field missing authorization filter` (`633001`)
  - `GraphQL sensitive field disclosure` (`1091303`)
  - `GraphQL boolean field state disclosure` (`715192`)
  - `GraphQL field private program disclosure` (`707406`)
  - `GraphQL private email field disclosure` (`972355`)
  - `GraphQL user field IDOR` (`316810`)
- **Mutations, permissions, & state controls (9 single-report variants):**
  - `GraphQL mutation missing object authorization` (`2203432`)
  - `GraphQL mutation program type bypass` (`460920`)
  - `GraphQL mutation missing cross-store authorization` (`981472`)
  - `GraphQL mutation missing access check` (`449680`)
  - `GraphQL mutation ID authorization bypass` (`1102660`)
  - `GraphQL mutation PII disclosure` (`792927`)
  - `GraphQL admin payload authorization bypass` (`898528`)
  - `GraphQL profile image deletion IDOR` (`952095`)
  - `GraphQL workflow state bypass` (`813300`)
- **Global object IDs & node interfaces (3 single-report variants):**
  - `GraphQL node interface IDOR` (`447930`)
  - `GraphQL node interface authorization bypass` (`781150`)
  - `GraphQL node field information disclosure` (`877642`)
- **Root queries, namespaces, & private object exposure (14 single-report variants):**
  - `GraphQL root query missing auth` (`489146`)
  - `GraphQL query unauthorized data exposure` (`958374`)
  - `GraphQL query privilege boundary bypass` (`423388`)
  - `GraphQL query private object exposure` (`1085332`)
  - `GraphQL query private email disclosure` (`2382120`)
  - `GraphQL namespace privacy bypass` (`614355`)
  - `GraphQL disabled user data leak` (`325594`)
  - `GraphQL private program existence leak` (`350964`)
  - `GraphQL team group metadata exposure` (`343464`)
  - `GraphQL activity feed authorization bypass` (`528940`)
  - `GraphQL user invitation count disclosure` (`310946`)
  - `GraphQL endpoint inadequate data redaction` (`2357012`)
  - `GraphQL internal information disclosure` (`2233480`)
  - `GraphQL API integration address disclosure` (`473742`)
- **Filters, sorting, aggregations, & scope logic (7 single-report variants):**
  - `GraphQL filter secure schema bypass` (`645299`)
  - `GraphQL sort field side-channel oracle` (`955286`)
  - `GraphQL search aggregation data exposure` (`1838329`)
  - `GraphQL authorization scope null-match bypass` (`781175`)
  - `GraphQL aggregate count authorization bypass` (`707433`)
  - `GraphQL aggregate count unauthorized disclosure` (`342978`)
  - `GraphQL error reason state disclosure` (`347937`)
- **Session lifecycle, account state gates, & tokens (5 single-report variants):**
  - `GraphQL disabled account gate bypass` (`608656`)
  - `GraphQL deactivated account policy bypass` (`1192460`)
  - `GraphQL session revocation bypass` (`417382`)
  - `GraphQL scoped token authorization bypass` (`1711938`)
  - `GraphQL attachment access control bypass` (`1132606`)
- **Schema, complexity, cache, enumeration, & rate limiting (6 single-report variants):**
  - `Unauthenticated WebSocket GraphQL introspection` (`862835`)
  - `GraphQL nested introspection denial of service` (`2048725`)
  - `GraphQL negative cost rate bypass` (`481518`)
  - `GraphQL unhandled type cache poisoning` (`996041`)
  - `GraphQL predictable ID enumeration` (`885539`)
  - `GraphQL sequential integer IDOR` (`1064869`)

Adjacent folders (`access-control`, `info-disclosure`, `idor`, and `business-logic`) should be cross-referenced in subsequent testing passes to identify additional GraphQL-mediated vulnerabilities, particularly where object-level or role authorization checks fail across hybrid REST and GraphQL architectures.
