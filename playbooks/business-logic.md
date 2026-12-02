# Business logic flaws (business-logic) — testing playbook

> Built for authorized testing only, from publicly disclosed HackerOne reports. Every claim traces to a report ID; open it for the full original write-up. Sources: classified/business-logic/ (85 reports; 85 largest read, 50 on-topic).
>
> **Stats:** 85 reports in folder | 85 read | 50 on-topic (58.8%) | Top variants: concurrent voting race condition (2), concurrent credit transfer balance bypass (1), concurrent team invitation duplicate action (1), subscription tier limit API bypass (1), concurrent voting limit race bypass (1) | Top surfaces: financial operations/credits/payouts (11), resource quotas/tier gates/trials (11), engagement metrics/voting/gamification (11), e-commerce pricing/checkout (5), multi-user collaboration/invitations (5).

## 1. What this test is trying to learn

Whether an application's business domain rules, transaction state machines, mathematical/financial computations, concurrency constraints, or multi-step validation workflows can be manipulated to produce outcomes that violate fundamental business assumptions—even when every individual HTTP request strictly adheres to expected schemas, types, and perimeter access-control rules. The end state you are ruling in or out:
- Unauthorized price manipulation, negative line-item adjustments, or arithmetic integer overflow in order calculations (`682344`, `364843`, `1562515`, `218748`, `1677155`);
- Uncontrolled discount stacking, infinite promotional credit redemption, single-use coupon reuse, unearned gift card balance depletion, or token faucet drainage (`157996`, `1717650`, `1849626`, `759247`, `165570`, `331940`, `1438052`);
- Double-spending, duplicate monetary disbursements, retest reward duplication, or uncommitted balance transfers (`974892`, `220445`, `429026`, `240083`);
- Circumvention of commercial subscription tiers, feature gates, resource quotas, seat licensing limits, or free trial restrictions (`672487`, `1087188`, `3104355`, `1460373`, `1913309`, `413759`, `1418419`, `395351`, `2616045`, `1037430`, `2682392`);
- Artificial inflation or corruption of social metrics, voting tallies, user reactions, review counters, or gamification challenge points (`146845`, `152717`, `183837`, `1566017`, `1409913`, `927384`, `474021`, `996141`, `109485`, `1132171`, `454949`);
- Duplicate team membership records, phantom collaboration seats, or unremovable group joins (`1540969`, `604534`, `1285538`, `1108291`, `176127`);
- Account collision, cross-identity linking confusion, or duplicate registrations via un-normalized email subaddressing (`224072`, `246302`, `2110030`, `488985`);
- Out-of-order state transitions, authorization nonce mismatches, or challenge token reuse (`404323`, `280914`, `67562`).

## 2. When to run it

Worth concentrated effort on any application handling stateful multi-step interactions, financial transactions, quota allocations, or collaborative workflows, especially when the target exposes:
- E-commerce shopping carts, order submission endpoints, checkout workflows, and external payment gateway redirects (`682344`, `364843`, `1562515`, `218748`, `1677155`);
- Coupon redemption forms, referral reward links, promotional onboarding credits, loyalty bonus claim APIs, and gift card redemption endpoints (`157996`, `1717650`, `1849626`, `759247`, `165570`, `331940`, `1438052`);
- Tier-restricted SaaS features, commercial hosting trials, file/folder storage quotas, email monitoring limits, and team seat provisioning (`672487`, `1087188`, `3104355`, `1460373`, `1913309`, `413759`, `1418419`, `395351`, `2616045`, `1037430`);
- Organization-to-organization balance transfers, wallet withdrawals, retest confirmation rewards, and payout method updates (`974892`, `220445`, `429026`, `240083`);
- Community voting buttons, like/reaction counters, follower graphs, feedback submissions, and CTF/challenge flag validation engines (`146845`, `152717`, `183837`, `1566017`, `1409913`, `927384`, `474021`, `996141`, `109485`, `1132171`, `454949`);
- Team invitation workflows, workspace join links, organization member onboarding, and collaboration sharing (`1540969`, `604534`, `1285538`, `1108291`, `176127`);
- Identity registration, email address updates, third-party OAuth account linking, and single-use credential claim mutations (`224072`, `246302`, `2110030`, `488985`);
- Multi-phase form wizards, post-creation nonces, workflow approval transitions, and CAPTCHA challenge validations (`404323`, `280914`, `67562`).

Skip deep business logic hunting on purely stateless, static informational websites with no transactional ledgers, user accounts, stateful workflows, quota allocations, or financial operations.

Related chapters: check [access-control.md](access-control.md) for tier and privilege enforcement boundaries, [auth-bypass.md](auth-bypass.md) for OAuth and account-linking state transitions, and [idor.md](idor.md) when object ownership overlaps with collaboration or balance transfers.

## 3. What you need already

- An intercepting HTTP proxy (such as Burp Suite Professional or OWASP ZAP) to inspect, modify, and replay HTTP requests.
- Concurrency testing tools capable of synchronized, parallel request bursts (such as Burp Repeater parallel send groups, Turbo Intruder with single-packet attack support, or multithreaded Python/`curl` scripts).
- At least two distinct user accounts across differing subscription tiers or roles: non-premium vs. premium tiers (`672487`), multiple independent organization accounts (`974892`), and group creator alongside invitee accounts (`604534`, `1540969`).
- Active test promotional codes, single-use vouchers, gift card tokens, referral links, or test invitation invites (`157996`, `759247`, `1460373`, `1540969`).
- Test payment methods or sandbox merchant credentials where checkout testing is permitted (`682344`, `364843`).
- Browser developer tools to inspect client-side state transitions, hidden DOM inputs, and parameter serialization before network dispatch (`682344`, `218748`).

## 4. Where to look — surfaces ranked by how often the corpus supports them

Note: In `business-logic_summary.md`, 0 raw variants reach `>= 3` on-topic reports individually (the highest individual variant label is `concurrent voting race condition` with 2 reports: `146845`, `152717`; all other 48 raw variant labels have 1 report each). Because raw variant labels are sparse, the table below groups the 50 on-topic reports into the 7 primary testing surfaces supported by `>= 3` on-topic reports each (as established in `auth-bypass.md` and `access-control.md`), while holding all 49 sparse raw variant labels in Section 9.

| # | Surface | What you inspect | Report(s) that prove it |
|---|---|---|---|
| 1 | Financial operations, credits, discounts, payouts, & balance transfers (11 reports) | Balance deduction logic, promo code redemption counts, gift card balances, loyalty bonuses, onboarding survey rewards, inter-organization credit transfers, token faucet limits, retest payouts, and payout profile security controls | 157996, 1717650, 1849626, 759247, 974892, 1438052, 331940, 165570, 220445, 429026, 240083 |
| 2 | Resource quotas, subscription tier gates, seat limits, & trial provisioning (11 reports) | Subscription plan limits, commercial trial provisioning, folder/location quotas, email monitoring allowances, team seat counts, subdomain creation limits, and deletion-retention promotional extensions | 672487, 1087188, 3104355, 1460373, 1913309, 413759, 1418419, 395351, 2682392, 2616045, 1037430 |
| 3 | Engagement metrics, voting counters, social reactions, & gamification points (11 reports) | Upvote/downvote endpoints, article helpfulness feedback, comment and profile likes, follower additions, reaction toggles, report feedback forms, and CTF/challenge flag submission scoring | 146845, 152717, 183837, 1566017, 1409913, 927384, 474021, 996141, 109485, 1132171, 454949 |
| 4 | E-commerce pricing, currency arbitrage, quantity calculations, & checkout tampering (5 reports) | Item quantity parameters, line-item price fields in cart/order payloads, external payment gateway redirect parameters, integer bounds in order totals, and fixed multi-currency conversion rates | 682344, 364843, 1562515, 218748, 1677155 |
| 5 | Multi-user collaboration, invitations, memberships, & group joins (5 reports) | Group and team invitation acceptance links, duplicate membership records, team addition actions, and membership seat constraint enforcement | 1540969, 604534, 1285538, 1108291, 176127 |
| 6 | Identity uniqueness, email subaddress normalization, & credential claims (4 reports) | Primary vs. OAuth email uniqueness checks, subaddressing/plus-alias normalization during registration, pending verification state checks, and GraphQL single-use credential claiming mutations | 224072, 246302, 2110030, 488985 |
| 7 | Workflow state transitions, nonce-to-type bindings, & challenge token reuse (3 reports) | Multi-step workflow state validation, authorization nonce bindings across resource types, and single-use CAPTCHA challenge token consumption under parallel execution | 404323, 280914, 67562 |

### How hunters actually found these

- **Replaying single-use or quota-gated requests concurrently:** Hunters intercepted one-time actions—such as promo redemptions (`157996`, `331940`), onboarding surveys (`165570`), challenge flags (`454949`), GraphQL credential claims (`488985`), retest payouts (`429026`), group joins (`1540969`, `604534`), and voting or likes (`183837`, `146845`, `152717`, `1566017`)—and fired parallel bursts with Turbo Intruder, Intruder, or `curl` to beat non-atomic state updates.
- **Depleting a quota to its ceiling, freeing one slot, and racing creations:** Rather than testing from zero, hunters filled a resource cap (such as the ten-folder limit in `3104355`), deleted or cancelled one item (`3104355`, `1460373`), and immediately issued concurrent creation or invitation requests to exceed the ceiling.
- **Inspecting mobile API traffic and checkout payloads for client-trusted fields:** Hunters proxied Android app traffic (`672487`), order submission JSON (`364843`), and external payment gateway redirects (`682344`) to spot negative quantities, untrusted price parameters, or missing server-side tier checks hidden by the UI.
- **Comparing parallel account flows and cross-currency rates for inconsistent rules:** Hunters compared payout-method creation against standard payment updates (`240083`), checked fixed EUR/USD prices against live FX rates (`1677155`), and tested email plus-addressing (`246302`) or OAuth linking across two accounts (`224072`) to expose mismatched uniqueness or verification checks.

## 5. Procedure

**Step 1 — Map business invariants, transactional ledgers, and trust boundaries.** Walk through normal business interactions while proxying traffic: place orders, apply promotional discounts, register test accounts, invite collaborators, adjust quotas, submit votes, and request payouts (`682344`, `157996`, `672487`, `1540969`, `146845`). Identify core business invariants:
1. *Financial non-negativity*: order totals and line-item prices must remain strictly positive (`364843`, `1562515`).
2. *Single-use constraints*: coupons, gift cards, credential claims, and verification tokens must execute once per qualifying event (`157996`, `759247`, `488985`, `67562`).
3. *Quota and tier ceilings*: free or lower-tier accounts must never exceed configured resource caps (`672487`, `1087188`, `3104355`).
4. *Identity and relationship uniqueness*: an account, group membership, vote, or reaction must exist at most once per user entity (`224072`, `1540969`, `146845`).
Expected outcome: a complete inventory of transactional endpoints and their governing business rules. Stop once every transactional endpoint and its governing business constraint are documented.

**Step 2 — Test e-commerce pricing math, quantity parameters, and checkout integrity.** Intercept cart updates, order creation payloads, and checkout submission requests:
1. *Negative quantities*: supply negative integer quantities (e.g. `-1`) on secondary items alongside full-price items in the cart JSON payload (`364843`). Check whether the server-side pricing engine subtracts the negative value from the order total.
2. *Quantity integer overflow*: submit large quantity values near integer boundary limits (`1562515`) to check whether arithmetic overflow wraps the total to zero or a minimal payable amount.
3. *Client-side price parameter tampering*: inspect order submission and payment initialization payloads for client-supplied price or total fields (`218748`). Tamper with item amounts to verify whether the backend recalculates authoritative catalog prices.
4. *External payment gateway redirect tampering*: intercept the HTTP redirect or form POST forwarding the customer to an external payment processor (`682344`). Modify item price, shipping fees, or currency parameters before forwarding to verify whether the server signs payment parameters.
5. *Static multi-currency pricing arbitrage*: compare product prices across supported checkout currencies against live foreign exchange rates (`1677155`) to check whether static conversion tables allow unintended discounts.
Expected outcome: confirmation of whether pricing and payment amounts are computed and signed strictly server-side. Stop when the backend recalculates all order totals from authoritative catalog prices and enforces signed payment parameters.

**Step 3 — Probe promotional discounts, gift cards, loyalty rewards, and financial balance transfers.** Test financial balance and promotional discount endpoints for atomicity and limit enforcement:
1. *Single-use promo codes and fee discounts*: apply a valid promo code or fee waiver (`157996`, `1717650`, `1849626`). Replay the redemption request concurrently across parallel threads to test whether the discount applies multiple times before committing.
2. *Gift card and token faucet redemption*: capture requests redeeming gift cards or claiming token faucet credit (`759247`, `1438052`). Fire synchronized parallel requests to test whether the balance can be drawn down multiple times before being marked exhausted.
3. *Promotional credits and loyalty bonus claims*: test onboarding surveys, email-based loyalty rewards, or free domain entitlements (`165570`, `331940`, `2616045`). Replay the claim request concurrently to check for excess credit accumulation.
4. *Inter-organization credit transfers and financial payouts*: test transferring balance between controlled organization accounts (`974892`) or requesting payouts (`220445`, `429026`). Execute parallel transfer requests with insufficient balance for multiple transfers to test whether concurrent requests bypass the balance check.
5. *Payout profile workflow consistency*: compare payout method creation against standard payment-method updates (`240083`), checking whether re-authentication or notification emails are omitted.
Expected outcome: verification that financial operations use atomic deductions, idempotency, and consistent verification controls. Stop when every promo, gift card, credit transfer, and payout workflow enforces strict transactional locking and atomic deductions.

**Step 4 — Audit subscription tier limits, resource quotas, seat limits, and trial provisioning.** Test boundary conditions on paid feature gates and capacity ceilings:
1. *Mobile and direct API tier bypasses*: inspect mobile app traffic or backend REST endpoints for features restricted in the web UI (`672487`). Send direct API updates from a non-premium account to verify server-side tier entitlement checks.
2. *Concurrent free trial provisioning*: initiate a free trial on an eligible account (`1087188`). Replay the trial creation request in parallel to test whether multiple concurrent trials multiply quota allocations.
3. *Quota race conditions via create-delete-create cycling*: fill resources up to the quota ceiling (e.g. ten folders in `3104355`, store locations in `413759`, or subdomains in `395351`). Delete one item to free a slot, then send parallel creation requests to test whether the ceiling can be exceeded.
4. *Seat limit concurrency*: test adding team members or allocating seats (`1418419`, `176127`). Fire parallel seat-allocation requests when one seat remains to test whether capacity can be exceeded.
5. *Invitation quota refund bypass*: on systems granting invitation quotas, send parallel invitations using one remaining slot (`1460373`). Cancel sent invitations to check whether cancellation refunds unearned quota credits.
6. *Account deletion retention promotions*: initiate an account deletion flow offering retention incentives (e.g. three free premium days in `1037430`). Send parallel claim requests to test whether promotional extensions stack.
Expected outcome: verification that quotas, seat counts, and tier entitlements hold under direct API calls and concurrent requests. Stop when all creation, seat allocation, and trial endpoints enforce atomic locks against authoritative quotas.

**Step 5 — Audit multi-user collaboration, invitations, and group membership concurrency.** Test multi-user onboarding and membership boundaries:
1. *Concurrent group invitation joins*: generate a valid group or team invitation link (`1540969`, `604534`). Intercept the join request from a secondary test account and replay it across parallel connections.
2. *Duplicate membership verification*: inspect group rosters to check whether the user account appears multiple times within the same group or team (`1540969`, `604534`).
3. *Removal and state corruption*: attempt to remove the duplicate membership as an administrator (`604534`). Check whether duplicate records trigger errors, render the user unremovable, or corrupt permissions.
4. *Concurrent team invitation creation*: test team invitation actions under concurrency (`1285538`, `1108291`) to verify whether duplicate pending invitations can be dispatched to the same recipient.
Expected outcome: confirmation of whether membership and invitation handlers prevent duplicate records per user and team. Stop when membership handlers enforce strict database uniqueness constraints and atomic locking.

**Step 6 — Evaluate voting controls, social engagement counters, and gamification challenge submissions.** Test counters and scoring mechanisms for race conditions and integrity flaws:
1. *Single-vote concurrency bypass*: identify voting, upvoting, or rating endpoints (`146845`, `183837`). Replay the vote request concurrently from one account to test whether multiple votes register before state persists.
2. *Vote toggle and state reset manipulation*: on systems allowing vote toggling (e.g. switching between upvote and downvote in `152717`), submit an opposite vote to reset eligibility, then fire parallel duplicate votes to test for negative or corrupted totals.
3. *Social likes, follows, and feedback counters*: test comment likes (`1409913`), directory likes (`1566017`), user follows (`927384`), reaction buttons (`474021`, `996141`), and article helpfulness feedback (`109485`, `1132171`) under concurrency.
4. *Gamification challenge flag scoring*: solve a challenge (`454949`), intercept the flag submission request, and replay it concurrently to test whether points credit repeatedly.
Expected outcome: verification that voting, reaction, and scoring counters enforce one-action-per-user invariants. Stop when every engagement and scoring endpoint enforces atomic check-and-mark transitions and uniqueness constraints.

**Step 7 — Test identity uniqueness, email subaddressing canonicalization, and credential claims.** Audit account lifecycle and credential distribution boundaries:
1. *Cross-identity and OAuth email collisions*: create two test accounts (`224072`). Link a third-party OAuth provider sharing an email to the first account, remove the original primary address, and repeat linking on the second account to test for shared-email collisions.
2. *Email subaddressing and alias canonicalization*: register accounts using email plus-addressing (e.g. `user+alias@target.com` as in `246302`). Check whether the app treats aliases as distinct accounts while downstream services treat them as identical.
3. *Concurrent credential claims*: on platforms distributing access credentials (such as GraphQL mutations in `488985`), replay the claim mutation concurrently to test whether multiple credential sets can be claimed from one invitation.
4. *Pending verification check races*: test multi-step registration or verification workflows (`2110030`) with concurrent requests during verification checks to bypass intermediate gatekeeping.
Expected outcome: confirmation that identity records enforce canonicalized uniqueness and single-use claim synchronization. Stop when primary and federated identities enforce global canonicalized uniqueness and claim workflows are synchronized.

**Step 8 — Probe multi-step workflow transitions, nonce-type bindings, and challenge token invalidation.** Review state machines and authorization bindings:
1. *Authorization nonce and resource type binding*: test endpoints accepting an authorization nonce alongside an item type (`404323`). Generate a nonce for a low-privileged resource type, then swap the type parameter to a restricted type in the final request.
2. *Workflow state privilege escalation*: trace multi-phase approval or provisioning workflows (`280914`). Invoke intermediate or terminal state transitions out of sequence to test whether prerequisites are verified.
3. *CAPTCHA challenge token concurrency*: complete a CAPTCHA challenge and intercept the submission containing the solved token (`67562`). Replay the request concurrently to test whether the token is atomically invalidated on first use.
Expected outcome: verification that workflow state machines bind nonces to target types, enforce prerequisite states, and invalidate tokens atomically. Stop when all nonces, state transitions, and challenge tokens enforce strict server-side binding and atomic invalidation.

**Step 9 — Verify business impact, state persistence, and financial reconciliation before reporting.** Confirm that any observed anomaly represents a persistent violation of business rules:
1. *Verify database state*: reload the affected resource, cart, or profile in a clean browser session to confirm that the manipulated state persisted on the server (`1540969`, `604534`, `3104355`).
2. *Test reversibility and lifecycle impacts*: check whether the manipulated state causes unrecoverable errors, such as an unremovable group member (`604534`) or negative vote totals (`152717`).
3. *Evaluate business risk*: document the concrete business loss (monetary theft, unpaid feature consumption, reputation inflation, or account confusion).
Expected outcome: verified, non-theoretical proof of persistent business rule violation and its concrete impact. Stop once you have confirmed persistent server-side state corruption and documented the concrete business impact.

## 6. How to prove it

Collect the minimal, non-destructive proof that demonstrates an unhandled business logic flaw without disrupting production services, depleting inventory, or generating unauthorized financial charges:
- **Pricing and checkout tampering:** capture the original cart/order request, the tampered request showing modified quantities or prices, and the resulting order confirmation or payment gateway redirect confirming the server accepted the manipulated amount (`682344`, `364843`, `1562515`, `218748`). Never complete an unauthorized transaction for real physical goods or third-party digital assets.
- **Concurrency race conditions (quotas, votes, discounts, balance transfers):** provide the synchronized parallel request configuration and the resulting server responses demonstrating multiple successful status codes (e.g. two `200 OK` or `201 Created` responses with identical or near-identical timestamps for an operation restricted to one execution as in `157996`, `974892`, `429026`, `3104355`, `146845`), followed by a screenshot of the resulting account state showing the exceeded quota, duplicate vote tally, or stacked discount.
- **Group membership and identity state corruption:** document the before-and-after membership list or account profile state across your controlled test accounts, highlighting duplicate records or shared email addresses (`1540969`, `604534`, `224072`).
- **Workflow and token binding flaws:** provide the request sequence demonstrating that an authorization nonce generated for one action succeeded when applied to a different resource type or state transition (`404323`, `280914`, `67562`).

## 7. False positives and dead ends

- **Client-side UI disabling mistaken for server-side enforcement (and vice versa)** — modifying disabled form inputs or hidden DOM elements in the browser is only a business logic vulnerability if the backend API actually processes the altered values without validation; conversely, a restricted UI menu does not imply backend authorization (`672487`). Always verify backend persistence.
- **Cosmetic counter inflation without functional impact** — in concurrency testing, a frontend counter (such as an upvote tally or like counter) may temporarily increment in response to parallel requests, but if the backend database reconciles the count asynchronously or fails to grant functional privileges (such as reputation bonuses or program invites), the finding may be deemed informative or low severity. Demonstrating functional escalation (such as flag points unlocking private programs as in `454949`) proves true impact.
- **Network jitter or connection drops mistaken for race execution** — parallel requests failing due to rate-limiting or network saturation can return varying HTTP status codes that mimic state corruption. Always verify that multiple requests actually persisted state changes in the backend ledger.
- **Strict database serialization and atomic locks** — applications utilizing database table locks, `SELECT ... FOR UPDATE`, or distributed mutexes (e.g. Redis locks) will safely serialize concurrent requests, resulting in sequential execution where only the first request succeeds and subsequent attempts fail cleanly.
- **Non-business-logic bugs misfiled in `business-logic`** — **35 of 85 (41.2%)** read reports in `classified/business-logic/` were off-topic, dominated by `memory-corruption` (8), `race-condition` (6), `dos` (4), `info-disclosure` (3), `denial-of-service` (2), `noise` (2), `access-control` (1), `improper-input-validation` (1), `vulnerable-dependency` (1), `integer-overflow` (1), `content-injection` (1), `idor` (1), `integer-underflow` (1), `auth-bypass` (1), `improper-file-handling` (1), and `improper-error-handling` (1). Distinguish technical flaws (such as buffer overflows or network denial-of-service) from genuine violations of business domain invariants.

## 8. What the read reports teach, in one line each

| Report ID | Severity | Variant | One-line lesson |
|---|---|---|---|
| 364843 | critical | negative item quantity price manipulation | Missing server-side validation rejecting non-positive item quantities and verifying order totals independently. |
| 429026 | medium | concurrent retest confirmation duplicate payout | Missing idempotency or atomic state-transition locking when confirming retests and issuing payouts. |
| 3104355 | medium | parallel folder limit bypass race | Missing atomic locking or transactional quota enforcement during folder creation. |
| 488985 | low | concurrent GraphQL credential claim | Missing synchronization or atomic uniqueness enforcement on the credential-claiming mutation per user and program. |
| 1540969 | low | concurrent group invitation join | Missing database uniqueness constraint or concurrency lock to prevent duplicate group membership records for the same user. |
| 454949 | low | duplicate flag submission race condition | Missing atomic check-and-mark or database uniqueness enforcement on per-user flag submissions. |
| 1087188 | low | parallel free trial quota bypass | Missing atomic locking or per-account uniqueness check during trial provisioning. |
| 604534 | low | parallel group join race condition | Missing atomicity and uniqueness enforcement when adding a user to a group. |
| 224072 | none | account email uniqueness logic flaw | Missing global email uniqueness enforcement across primary email records and third-party OAuth identity associations during account updates. |
| 682344 | n/a | client-side payment parameter tampering | Missing server-side integrity verification or signed payment parameters before redirecting the user to the external payment processor. |
| 146845 | n/a | concurrent voting race condition | Missing atomic locking or database uniqueness constraint to prevent concurrent vote requests from the same account. |
| 152717 | n/a | concurrent voting race condition | Missing atomic transaction locking or server-side uniqueness checks on per-user vote state updates. |
| 157996 | n/a | coupon redemption race condition | The coupon redemption handler lacked atomic locking or transactional uniqueness checks to prevent concurrent redemptions of the same code. |
| 165570 | n/a | promotional credit race condition | Missing atomic locking or idempotency check to ensure onboarding survey credit is awarded only once per team. |

Full originals: https://hackerone.com/reports/<id> for each ID above.

## 9. Gaps and honesty

This chapter deep-read 85 of 85 reports in `classified/business-logic/` (100% of the folder). 35 of 85 reports (41.2%) were off-topic and belonged to other vulnerability classes:
- memory-corruption: 8
- race-condition: 6
- dos: 4
- info-disclosure: 3
- denial-of-service: 2
- noise: 2
- access-control: 1
- improper-input-validation: 1
- vulnerable-dependency: 1
- integer-overflow: 1
- content-injection: 1
- idor: 1
- integer-underflow: 1
- auth-bypass: 1
- improper-file-handling: 1
- improper-error-handling: 1

All 49 distinct raw variant labels in `business-logic_summary.md` had fewer than 3 on-topic reports individually (`concurrent voting race condition` was the highest with 2 reports; all other 48 variants had 1 report each). Because raw variant labels were highly fragmented, the main methodology grouped them into 7 functional surfaces with >= 3 reports each, while preserving all 49 sparse variants here:
- concurrent voting race condition: 2 (IDs: 146845, 152717)
- concurrent credit transfer balance bypass: 1 (IDs: 974892)
- concurrent team invitation duplicate action: 1 (IDs: 1285538)
- subscription tier limit API bypass: 1 (IDs: 672487)
- concurrent voting limit race bypass: 1 (IDs: 183837)
- concurrent invitation quota refund bypass: 1 (IDs: 1460373)
- concurrent promotional offer redemption: 1 (IDs: 1037430)
- concurrent GraphQL credential claim: 1 (IDs: 488985)
- quantity integer overflow price manipulation: 1 (IDs: 1562515)
- client-side payment parameter tampering: 1 (IDs: 682344)
- concurrent token faucet credit claim: 1 (IDs: 1438052)
- concurrent gift card redemption: 1 (IDs: 759247)
- concurrent report feedback submission: 1 (IDs: 1132171)
- concurrent group invitation join: 1 (IDs: 1540969)
- concurrent loyalty bonus claim: 1 (IDs: 331940)
- negative item quantity price manipulation: 1 (IDs: 364843)
- parallel group join race condition: 1 (IDs: 604534)
- parallel free trial quota bypass: 1 (IDs: 1087188)
- email monitoring limit race condition: 1 (IDs: 1913309)
- duplicate user follow race condition: 1 (IDs: 927384)
- parallel folder limit bypass race: 1 (IDs: 3104355)
- duplicate flag submission race condition: 1 (IDs: 454949)
- concurrent retest confirmation duplicate payout: 1 (IDs: 429026)
- promotion code redemption limit bypass: 1 (IDs: 1717650)
- fee discount multiple redemption flaw: 1 (IDs: 1849626)
- free entitlement race condition: 1 (IDs: 2616045)
- account email uniqueness logic flaw: 1 (IDs: 224072)
- static multi-currency pricing arbitrage: 1 (IDs: 1677155)
- promotional credit race condition: 1 (IDs: 165570)
- inconsistent payout verification workflow: 1 (IDs: 240083)
- coupon redemption race condition: 1 (IDs: 157996)
- concurrent like count manipulation: 1 (IDs: 1566017)
- email alias uniqueness bypass: 1 (IDs: 246302)
- plan quota race condition: 1 (IDs: 413759)
- post type nonce mismatch: 1 (IDs: 404323)
- seat limit race condition: 1 (IDs: 1418419)
- reaction removal race condition: 1 (IDs: 996141)
- team invitation race condition: 1 (IDs: 1108291)
- verification check race condition: 1 (IDs: 2110030)
- concurrent reaction state race condition: 1 (IDs: 474021)
- client-side price parameter tampering: 1 (IDs: 218748)
- captcha validation race condition bypass: 1 (IDs: 67562)
- workflow state privilege escalation flaw: 1 (IDs: 280914)
- concurrent financial payout race condition: 1 (IDs: 220445)
- concurrent resource quota limit bypass: 1 (IDs: 395351)
- concurrent feedback counter race condition: 1 (IDs: 109485)
- concurrent comment like race condition: 1 (IDs: 1409913)
- concurrent API resource creation race: 1 (IDs: 2682392)
- concurrent team membership addition race: 1 (IDs: 176127)

What remains unread: 0 smaller reports unread in the `classified/business-logic/` folder. However, this dataset is restricted to reports explicitly categorized under business-logic; adjacent attack classes such as `race-condition`, `access-control`, and `payment-processing` in broader bug bounty corpora contain additional business logic variants that should be incorporated in future synthesis passes.
