# GraphQL vulnerabilities (graphQL) — testing playbook

> Built for authorized testing only, from publicly disclosed HackerOne reports. Every claim traces to a report ID; open it for the full original write-up.
> **Corpus stats:** 86 reports in `classified/graphQL/`, 86 read (100%), 67 on-topic (77.9%). **Top variants:** `GraphQL field authorization bypass` (4), `GraphQL introspection schema exposure` (2), `GraphQL global ID type confusion` (2), `GraphQL mutation missing role authorization` (2), `GraphQL mutation missing permission check` (2). **Top surfaces:** Query authorization boundaries (14), Mutations missing authorization (13), Field-level authorization (11), Global object IDs / Relay node (7), Filter compilers & sorting oracles (7).

## 1. What this test is trying to learn

Determine whether any GraphQL operation—schema introspection, root queries, nested fields, Relay global node ID resolvers, mutations, filter compilers, or subscriptions—lets an unauthenticated or low-privileged caller read unauthorized data, invoke restricted actions, or bypass business policies. The end state you are ruling in or out:
- Unauthorized access to restricted objects or confidential fields via missing field-level, query-level, or nested resolver authorization (`409973`, `417170`, `882412`, `818848`, `509574`, `489146`);
- Execution of privileged, administrative, or cross-tenant actions through mutations lacking role or permission validation (`905543`, `917875`, `1102652`, `1350095`, `2203432`, `1102660`, `898528`);
- Relay global node identifier (GID) type confusion, IDOR, or unauthorized object traversal across tenant boundaries (`858671`, `960244`, `447930`, `781150`, `978143`, `1618347`);
- Circumvention of global platform policies, session revocation controls, or deactivated/disabled account restrictions via the GraphQL endpoint (`417382`, `1192460`, `608656`, `1711938`);
- Side-channel inference of private program existence, feature flags, or sensitive fields via sorting oracles, aggregation buckets, boolean indicators, or error denial reasons (`955286`, `1838329`, `715192`, `350964`, `347937`, `645299`);
- Full schema exposure through enabled HTTP/WebSocket introspection or denial of service via circular introspection and rate-limit bucket evasion (`291531`, `1132803`, `862835`, `2048725`, `481518`).

## 2. When to run it

Run this chapter on any web application, mobile backend, or microservice exposing a GraphQL endpoint (such as `/graphql`, `/api/graphql`, `/v1/graphql`, `/query`, or WebSocket subscriptions). Prioritize it when the target:
- Enforces granular staff, member, or role permissions where web UI views are restricted but underlying GraphQL queries or mutations resolve fields directly (`417170`, `409973`, `882412`, `917875`, `818848`);
- Implements Relay-compliant global node interfaces (`node(id: ...)`), base64-encoded global IDs, or polymorphic type resolvers (`858671`, `960244`, `447930`, `781150`, `1618347`);
- Provides administrative, stateful, or financial mutations alongside REST APIs (`2203432`, `1102652`, `1102660`, `905543`, `460920`, `813300`);
- Supports deep nested associations where child resolvers traverse across trust boundaries (such as organization integrations, team channels, private notes, or activity feeds as in `509574`, `633001`, `528940`, `343464`);
- Powers mobile native apps (e.g., POS clients or iOS/Android apps) that communicate with the backend via GraphQL operations (`905543`, `917875`);
- Enforces session lifecycles, account deactivations, or token scopes that may be validated in REST or web middleware but bypassed at the GraphQL resolver layer (`1192460`, `608656`, `417382`, `1711938`);
- Uses query cost analysis, rate-limit buckets, or caching layers that can be manipulated through parameter anomalies (`481518`, `996041`, `2048725`).

Skip deep GraphQL hunting only on purely RESTful, static, or non-GraphQL applications that expose no schema, query endpoints, or WebSocket subscription services.

Related chapters: [access-control.md](access-control.md) (for missing role and permission checks), [idor.md](idor.md) (for global node IDs and cross-tenant object references), and [info-disclosure.md](info-disclosure.md) (for schema leaks and field-level data exposure).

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

### How hunters actually found these

- **Replaying restricted UI and mobile operations with low-privilege tokens**: Researchers provisioned zero-permission staff accounts (`409973`, `417170`, `509574`) or intercepted mobile POS traffic (`905543`, `917875`), then replayed admin queries and mutations or appended restricted fields to permitted queries (`882412`).
- **Comparing GraphQL responses against web UI and REST API restrictions**: Hunters tracked features migrating to GraphQL (`528940`), compared web or REST privacy controls on profiles, secret groups, issue notes, or analytics reports against direct GraphQL queries (`614355`, `633001`, `2203432`), or paired REST calls with GraphQL history queries (`2382120`).
- **Testing lifecycle gates after account or session state changes**: Researchers verified whether GraphQL enforced session revocation after logout (`417382`), mandatory web reactivation flows for disabled accounts (`608656`), or deactivated-account API blocks documented in changelogs (`1192460`).
- **Decoding Relay global IDs and auditing resolver type checks**: Hunters base64-decoded GIDs to spot sequential primary keys (`447930`, `1064869`) and inspected mutation helpers or database scopes for missing type-class checks (`858671`, `960244`) and nil-user `NULL` owner matches (`781175`).
- **Probing sorting, filtering, and aggregation side channels**: Researchers varied `orderBy` fields (`955286`), tested `_or` operators in `where` filters (`645299`), inspected search aggregation buckets (`1838329`), and passed negative pagination limits to query-cost calculators (`481518`).

## 5. Procedure

**Step 1 — Discover schema, test introspection, and extract client-side operations.** Send a standard GraphQL introspection query (`__schema` / `__type`) over HTTP POST and GET to discovered GraphQL endpoints (`291531`, `1132803`). If HTTP introspection is disabled or authenticated, test WebSocket subscription handshakes (`ws://` / `wss://`) for unauthenticated introspection (`862835`). If introspection is disabled everywhere, extract query names, mutations, and field paths from client-side JavaScript bundles and mobile traffic (`423388`, `917875`). Expected outcome: a complete inventory of accessible type definitions, root queries, and mutations. Stop when the available schema operations and types are cataloged or verified inaccessible.

**Step 2 — Probe field-level authorization and traverse nested object resolvers.** Issue queries requesting UI-hidden or restricted fields from a low-privilege test account (such as a zero-permission staff account or read-only team member as in `417170`, `409973`, `818848`):
1. *Store and financial settings*: Request store payment provider credentials, gateway balances, payout configurations, or manager PINs (`417170`, `1091303`).
2. *Order and customer boundaries*: Append order detail fields to customer-only list queries (`882412`), or request private user emails on user connections (`972355`, `316810`).
3. *Nested relational traversal*: Navigate relational fields on permitted root objects down to restricted child associations, such as Slack integration channels on team queries (`509574`) or confidential system notes on public issues (`633001`).
Expected outcome: confirmation of whether child and field resolvers enforce the parent view's permissions. Stop when every sensitive field and nested relational path has a documented authorization verdict.

**Step 3 — Audit mutations for missing role checks, cross-tenant isolation, and state validation.** Test every mutation in the schema—especially deletion, configuration, notification, and financial operations:
1. *Role and permission gates*: Replay administrative mutations (such as cash drawer adjustments in `905543`, receipt deliveries in `917875`, webhook creations in `1350095`, or notification subscription changes in `1102652`, `1102660`) using low-privilege staff tokens.
2. *Cross-tenant / cross-store references*: Substitute object identifiers belonging to an unrelated store, team, or program into mutation inputs (`2203432`, `981472`, `449680`, `952095`). Verify whether the mutation enforces caller ownership of the target object.
3. *Workflow state and type bypasses*: Invoke mutations on objects in completed or closed states to test state-transition locks (`813300`), and test tier-specific mutations against unsupported account types (`460920`).
Expected outcome: verification that mutations reject unauthorized roles, cross-tenant IDs, and invalid state transitions. Stop when every mutation enforces server-side role validation, tenant ownership, and state integrity.

**Step 4 — Inspect Relay global object IDs, type confusion, and the node interface.** Audit Relay-compliant global IDs (GIDs) and polymorphic lookups:
1. *Decode and analyze GID format*: Base64-decode exposed global IDs (`447930`, `858671`). Check whether the decoded string follows predictable patterns (e.g. `gid://app/ModelName/<id>` wrapping sequential integers or UUIDs).
2. *Node interface IDOR*: Query the universal `node(id: ID!)` interface using incremented numeric IDs or cross-account GIDs (`447930`, `978143`, `1618347`). Check whether the resolver permits unauthorized enumeration of private records.
3. *Global ID type confusion*: In mutations that accept a GID to delete or modify an object (`858671`, `960244`), supply a GID for a different object type that the caller administers (such as passing a project GID to a snippet deletion mutation). Check whether the lookup helper resolves the model without verifying the expected type class.
4. *Role-scoped node bypasses*: Test whether global node queries grant access to structured scope objects based on generic platform roles rather than specific project assignments (`781150`).
Expected outcome: proof of whether GID lookups enforce both object ownership and strict type-class validation. Stop when all GID resolvers and node interface lookups enforce strict type checking and object-level authorization.

**Step 5 — Test query privilege boundaries, namespace privacy, and cross-account data exposure.** Execute root queries from unauthenticated and low-privilege sessions:
1. *Root query collection exposure*: Request root-level collections such as `users` or `teams` directly (`489146`, `423388`), checking for PII, recovery phone numbers, or credentials.
2. *Namespace path traversal*: Query namespaces by full path (`614355`) to verify whether secret groups or private user profiles return metadata hidden in web and REST views.
3. *Disabled user and recipient leaks*: Query user badge resolvers or bounty history connections to test whether disabled accounts leak profile metadata (`325594`) or arbitrary recipient emails (`2382120`).
4. *Private program existence oracles*: Query user-level report count fields or team VPN suspension booleans with external handles (`350964`, `715192`). Observe whether numeric or boolean values versus `null` leak private program existence.
Expected outcome: a clear boundary map showing which root queries, namespaces, and existence oracles are exposed. Stop when top-level query boundaries, namespace privacy, and existence oracles are mapped.

**Step 6 — Test filter compilers, sorting oracles, aggregations, and scope logic.** Audit query filtering, sorting, and aggregate mechanisms:
1. *Logical filter bypasses*: Submit queries using `where` or `filter` arguments with `_or` operators containing conditions on protected fields (`645299`). Verify whether the query compiler rewrites all clauses to the secure schema.
2. *Sorting side-channel oracles*: Execute identical queries on private collections while varying `orderBy` between public and restricted fields (`955286`). Compare `totalCount` to see if join logic leaks restricted attribute states.
3. *Search aggregations*: Query search endpoints returning aggregation buckets (`1838329`) to check whether private resource identifiers appear in aggregate counts.
4. *Null-scope evaluation*: Test queries on unclaimed or unassigned resources to check if unauthenticated nil user contexts match database records with `NULL` owner IDs (`781175`).
Expected outcome: confirmation of whether filters, sorts, and aggregations leak hidden records or counts. Stop when filtering, sorting, and aggregation features consistently enforce authorization without leaking metadata.

**Step 7 — Verify session revocation, account deactivation gates, and query complexity limits.** Probe session management and server-side resource constraints:
1. *Session revocation and logout*: Capture an authenticated GraphQL query, revoke the active session or log out in settings, and replay the request (`417382`). Confirm whether the GraphQL endpoint rejects the revoked session.
2. *Deactivated and disabled account gates*: Authenticate using credentials or API tokens from a deactivated or disabled account (`1192460`, `608656`). Test whether GraphQL bypasses mandatory web reactivation flows or global API blocks.
3. *Scoped token boundaries*: Test whether scoped API tokens can access endpoints or attachments outside their assigned scope (`1711938`, `1132606`).
4. *Query cost and complexity calculation*: Test query-cost rate limiting with negative pagination limits to check for bucket credit flaws (`481518`), and verify nested introspection depth limits (`2048725`).
Expected outcome: verification that session revocation, deactivation gates, token scopes, and cost limits hold on GraphQL endpoints. Stop when session lifecycle, deactivation policies, and query resource controls are verified.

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

| Report ID | Severity | Variant | One-line lesson |
|---|---|---|---|
| 2382120 | critical | GraphQL query private email disclosure | The REST API permits awarding bounties to arbitrary users without consent while the GraphQL bounty history query exposes the recipient's private email address. |
| 489146 | critical | GraphQL root query missing auth | The GraphQL endpoint lacks object-level and field-level authorization controls on the root users query and its sensitive attributes. |
| 858671 | high | GraphQL global ID type confusion | The GraphQL mutation's object lookup helper fails to verify that the object resolved from a global ID matches the expected snippet type. |
| 960244 | high | GraphQL global ID type confusion | The GraphQL deletion mutation resolved an arbitrary global identifier without enforcing that the target object matched the expected annotation class. |
| 447930 | high | GraphQL node interface IDOR | The GraphQL node interface permits unauthenticated enumeration of submission forms by sequential primary key and exposes sensitive program fields when given the resulting UUID. |
| 781150 | high | GraphQL node interface authorization bypass | The structured scope protector granted read access to any user with the pentester role without verifying assignment to a pentest for the target program. |
| 781175 | medium | GraphQL authorization scope null-match bypass | The authorization scope queries for matching user IDs without guarding against nil requesters matching NULL database values. |
| 1192460 | medium | GraphQL deactivated account policy bypass | The GraphQL authorization layer validates API token scope without enforcing the global policy restricting deactivated accounts from API access. |
| 645299 | medium | GraphQL filter secure schema bypass | The GraphQL filter compiler fails to rewrite subsequent conditions inside logical `_or` operators to query through the secure schema. |
| 2203432 | medium | GraphQL mutation missing object authorization | The GraphQL analytics report deletion mutation omitted the team-level authorization check enforced on report viewing and editing. |
| 917875 | medium | GraphQL mutation missing role authorization | The GraphQL receipt-sending mutation fails to enforce store staff permission checks on the authenticated token. |
| 614355 | medium | GraphQL namespace privacy bypass | The GraphQL namespace resolver fails to enforce user profile privacy and secret group visibility checks. |
| 528940 | low | GraphQL activity feed authorization bypass | The GraphQL activity feed resolver failed to enforce the home permission check required by the web admin interface. |
| 325594 | low | GraphQL disabled user data leak | GraphQL user and badge resolvers do not restrict or hide records belonging to disabled accounts. |
| 417170 | low | GraphQL field authorization bypass | The GraphQL query resolver returns store payment provider and balance fields without verifying staff settings permissions. |
| 633001 | low | GraphQL field missing authorization filter | The GraphQL issue notes resolver omits the visibility check that hides confidential system notes in the REST API and web UI. |
| 1102660 | low | GraphQL mutation ID authorization bypass | The GraphQL mutation for deleting staff order notification subscriptions permits callers with Settings permission instead of enforcing Order permission. |
| 905543 | low | GraphQL mutation missing role authorization | The GraphQL cash-tracking mutation lacks server-side role authorization and staff-identity validation. |
| 481518 | low | GraphQL negative cost rate bypass | The GraphQL query cost calculator accepted negative pagination arguments without lower-bound validation, allowing callers to credit capacity back to their rate-limit bucket. |
| 509574 | low | GraphQL nested field authorization bypass | The GraphQL resolver for Slack integration channels lacked authorization checks verifying the caller's team permissions or channel membership. |
| 423388 | low | GraphQL query privilege boundary bypass | Multiple GraphQL Admin API resolvers fail to enforce granular staff permission boundaries consistent with the web UI. |
| 417382 | low | GraphQL session revocation bypass | The GraphQL endpoint does not validate whether the incoming session credential has been revoked via session management. |
| 955286 | low | GraphQL sort field side-channel oracle | The GraphQL sorting mechanism applies different filtering or join logic on restricted fields without enforcing consistent authorization on the count. |
| 715192 | none | GraphQL boolean field state disclosure | The GraphQL team object exposes the VPN suspension boolean without gating it behind private program visibility permissions. |
| 347937 | none | GraphQL error reason state disclosure | The GraphQL team object exposes internal feature-gating metadata inside permission-denial reason arrays to unauthorized callers. |
| 350964 | none | GraphQL private program existence leak | The GraphQL remaining-reports field leaked private program existence metadata for external program handles without authorization checks. |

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
