# Insecure deserialization (deserialization) — testing playbook

> Built for authorized testing only, from publicly disclosed HackerOne reports. Every claim traces to a report ID; open it for the full original write-up. Sources: classified/deserialization/ (61 reports; 61 largest read, 54 on-topic).

## 1. What this test is trying to learn

Whether any client-controlled or untrusted data — supplied via HTTP parameters, request bodies, file uploads, filesystem path arguments, headers, cookies, session storage, XML/RPC packets, or cross-task data pipelines — reaches an object deserialization routine or stream wrapper without strict type allowlisting, cryptographic verification, or safe parser restrictions. The end state you are ruling in or out:
- Remote code execution (RCE) via Property-Oriented Programming (POP) gadget chains or dynamic object instantiation (`921288`, `1063039`, `838196`, `1174185`, `1189419`, `1842674`, `210741`);
- Arbitrary file manipulation, deletion, or writing through deserialized file handlers and stream wrappers (`921288`, `838196`);
- Out-of-band network interaction or remote class loading via deserialization endpoints (`728614`);
- Arbitrary class or object instantiation in dynamic runtime environments like Ruby, Python, or Node.js (`1189419`, `1702859`, `2071554`, `2334460`, `350401`, `350418`);
- Denial of service or memory corruption (use-after-free, null dereference, buffer over-read) in runtime deserialization engines (`175982`, `182474`, `198732`, `195688`, `161198`, `161216`, `161217`, `283644`, `170144`, `146233`, `152266`, `261335`, `261338`, `261336`);
- State tampering, privilege escalation, or session injection via unvalidated session deserialization handlers (`159946`, `152267`, `308489`).

## 2. When to run it

Worth concentrated effort on any application, API, microservice, or backend integration that handles serialized data formats, processes uploaded files, interacts with language-native serialization formats, or relies on complex data interchange protocols, especially when the target:
- Exposes endpoints accepting PHP serialized strings (`O:`, `a:`), Java serialized objects, .NET binary/XML formatters, Python pickles, or Ruby Marshalling payloads (`185907`, `185909`, `512076`, `542670`, `728614`, `838196`, `1174185`, `2334460`);
- Accepts user-controlled filesystem paths that reach stream-wrapper-aware PHP filesystem functions (e.g., `file_exists()`, `is_dir()`, `unlink()`, `include()`), allowing `phar://` stream wrapper deserialization (`921288`, `1063039`);
- Exposes legacy or modern RPC endpoints, such as XML-RPC, WDDX, or AMF message brokers (`1189419`, `512076`, `542670`, `728614`, `195688`, `161198`);
- Incorporates third-party UI components, file upload handlers, or administrative plugins (such as Telerik UI async upload or Nexus repository plugins) (`838196`, `1174185`, `917843`);
- Uses JSON parsing libraries with dynamic class casting or polymorphic type loaders (e.g., `JSON.load` in Ruby, funcster/cryo in Node.js) (`1702859`, `2071554`, `350401`, `350418`);
- Stores unauthenticated user inputs into cached database transients or session stores that are later unserialized upon retrieval (`308489`, `159946`, `1842674`);
- Manages cross-task or inter-process communication pipelines (such as Apache Airflow XComs) (`2334460`);
- Runs on legacy or unpatched language runtime interpreters where native deserializers are vulnerable to memory corruption or lifecycle bugs (`175982`, `182474`, `198732`, `146233`, `152266`, `261335`, `261338`).

Skip deep deserialization hunting on simple static web pages or modern REST APIs that process strictly validated JSON primitives without dynamic type coercion, object instantiation hooks, or filesystem stream wrapper evaluation.

## 3. What you need already

- An intercepting HTTP proxy (such as Burp Suite) configured to capture HTTP requests, multipart file uploads, RPC method calls, and serialized parameters;
- Serialization format inspection tools and extensions (such as Burp's Java Deserialization Scanner, Freddy, or custom scripts for AMF, WDDX, PHP, Python pickle, and .NET formats);
- An authorized, out-of-band network callback listener (such as Burp Collaborator or a controlled DNS/HTTP logging server) to detect blind execution or out-of-band DNS lookups non-destructively (`728614`);
- Test accounts across differing privilege tiers (e.g., unauthenticated vs. administrative roles to test restricted storage or logging settings as in `921288`, `1063039`);
- Where source code, whitebox access, or open-source dependencies are available, local runtime environments (e.g., PHP, Ruby, Python, Java, .NET) to audit type casting, custom deserialization hooks, and gadget availability safely before sending payloads (`921288`, `1189419`, `1702859`, `159946`).

## 4. Where to look — surfaces ranked by how often the corpus supports them

Note: In `deserialization_summary.md`, `native object deserialization use-after-free` is the sole raw variant label reaching >= 3 reports on its own (3 reports: `175982`, `182474`, `198732`). Because 47 of the 48 distinct raw variant labels have `< 3` reports individually, the table below clusters recurring on-topic reports into the 6 primary testing surfaces supported by `>= 3` on-topic reports (preserving the `[MAIN (>=3)]` raw variant), while holding all 47 `< 3` raw variant labels in Section 9.

| # | Surface | What you inspect | Report(s) that prove it |
|---|---|---|---|
| 1 | Native object deserialization & runtime memory management (20 reports) | Language runtime deserializer routines (`unserialize()`), memory allocation, garbage collection lifecycles, array/object wrappers, and destructor/wakeup hooks | 175982, 182474, 198732, 146233, 152266, 146235, 672245, 261335, 261338, 261336, 200909, 167931, 180909, 245956, 167977, 114079, 114078, 198733, 159943, 198723 |
| 2 | Structured XML, WDDX, & XML-RPC packet parsers (14 reports) | WDDX packet tags (`<dateTime>`, `<binary>`, `<struct>`, `<boolean>`), element stack handlers, XML-RPC method parameters, and dynamic class marshaling flags | 195688, 161198, 161216, 283644, 161217, 170144, 180908, 108683, 114339, 108681, 116372, 1189419, 512076, 542670 |
| 3 | Web UI upload handlers, async endpoints, & AMF/RPC middleware (7 reports) | Outdated UI component async upload handlers, encrypted type parameters, AMF message broker endpoints, plugin package parsers, and client SDKs | 838196, 1174185, 728614, 917843, 1739099, 1842674, 453791 |
| 4 | Filesystem paths, stream wrappers (PHAR), & transient application sinks (6 reports) | File storage locations, logging path parameters, unauthenticated AJAX transients, and direct request-body unserialize calls | 921288, 1063039, 308489, 185907, 185909, 210741 |
| 5 | JSON dynamic class instantiation, function parsers, & prototype manipulation (4 reports) | Custom JSON type-casting setters, JSON schema decoders with class-instantiation hooks (`json_class`), function deserializers, and prototype pollution keys | 1702859, 2071554, 350401, 350418 |
| 6 | Session serialization handlers & cross-task data exchange pipelines (3 reports) | Session serialization delimiters, disallowed session variable name skips, session re-parsing routines, and distributed workflow task-output serialization settings | 159946, 152267, 2334460 |

## 5. Procedure

**Step 1 — inventory serialization endpoints, exposed handlers, and middleware components.** Scan web applications, admin portals, and API endpoints for serialization technologies and third-party components. Inspect endpoints accepting binary formats (AMF message brokers at `/messagebroker/amf` in `728614`), legacy XML-RPC endpoints (`adxmlrpc.php`, `dxmlrpc.php`, or Ruby XML-RPC libraries in `512076`, `542670`, `1189419`), outdated UI upload handlers (such as Telerik `WebResource.axd?type=rau` in `838196`, `1174185`), repository plugin parsers (`917843`), and workflow coordination engines (`2334460`). Also check mobile client network traffic and local storage for serialized object exchange (`453791`). Stop when every exposed handler, RPC endpoint, and third-party UI component has a documented serialization profile.

**Step 2 — probe filesystem path inputs for stream wrapper (PHAR) deserialization.** Audit every feature that accepts a filesystem path or filename string—especially administrative settings, storage location configuration forms (`921288`), and logging configuration controllers (`1063039`). Test whether user-supplied paths reach filesystem validation calls (such as `is_dir()`, `file_exists()`, `is_writable()`, or `file_get_contents()`). Supply paths with stream wrapper prefixes (such as `phar://`) referencing harmless or local archive structures. Verify whether handlers attempt to restrict schemes or rely merely on trailing file extensions (e.g. validating only that a path ends with `.log` as in `1063039` while passing the full wrapper path to filesystem functions). Stop when all path-accepting parameters enforce scheme allowlists or reject stream wrapper protocols.

**Step 3 — test XML-RPC, WDDX, and structured packet parsers.** On interfaces processing XML-RPC or WDDX packets:
1. *XML-RPC class resolution*: submit XML-RPC requests containing class marker attributes (such as the `___class___` key in `1189419`) while checking if marshaling configurations dynamically allocate arbitrary classes rather than enforcing module restrictions. Test RPC method arguments (such as parameter fields in `512076`, `542670`) to verify if string parameters flow directly into native `unserialize()` calls.
2. *WDDX packet structure and element handling*: submit structured WDDX packets with varied data types (`<dateTime>`, `<binary>`, `<boolean>`, `<struct>`). Test whether the parser validates element initialization before merging properties (`195688`), safely handles malformed date/time strings (`283644`), checks return statuses on decoding routines (`161216`), and maintains pointer safety during element popping and tag closing (`161198`, `161217`, `170144`, `108683`, `114339`, `180908`).
Stop when XML-RPC and WDDX parser validation, class allowlists, and error-handling routines are fully cataloged.

**Step 4 — audit asynchronous file upload handlers and multi-stage deserialization chains.** For endpoints providing asynchronous file upload functionality paired with deserialization (such as `838196`, `1174185`):
1. *Upload phase*: upload a test payload through the asynchronous handler. Observe server response metadata and directory storage behavior. Check whether the server appends temporary suffixes (such as `.tmp` as documented in `838196`) to uploaded files.
2. *Deserialization phase*: test the secondary request that triggers deserialization against the uploaded file path. Adjust the target path to account for any server-appended extensions. Use non-destructive probes (such as a benign execution delay like `Sleep(10)` as in `838196`) to confirm code execution via response timing differentials without altering persistent system state.
Stop when the upload-and-deserialization execution chain is validated or blocked by server-side controls.

**Step 5 — audit AMF message brokers and binary RPC endpoints with out-of-band callbacks.** On endpoints handling binary messaging protocols (such as Flex/BlazeDS AMF endpoints in `728614`):
1. *Establish baseline probe*: send an initial, unserialized request containing a unique out-of-band callback host to verify that the server does not generate false-positive network interactions simply by parsing strings in the POST body (`728614`).
2. *Serialized probe*: send a structured serialized AMF message containing a reference to your controlled callback listener. Inspect callback logs to confirm whether the AMF parser deserializes the payload and initiates a remote class lookup or DNS query (`728614`).
Stop when the AMF broker either blocks untrusted binary objects or triggers a verified out-of-band deserialization pingback.

**Step 6 — test JSON parsers for unsafe type casting, function evaluation, and prototype manipulation.** In applications parsing JSON (such as Ruby on Rails services, Node.js applications, or custom caching layers):
1. *Ruby JSON class creation*: test custom JSON value setters with hash payloads containing class metadata keys (such as `json_class` as in `1702859`, `2071554`). Check whether the backend relies on `JSON.load` instead of `JSON.parse`, allowing untrusted input to instantiate arbitrary Ruby classes (such as `Regexp` or core objects) via `json_create` hooks.
2. *JavaScript function deserialization*: inspect Node.js serialization modules (such as `funcster` in `350401`) to verify if serialized JSON structures evaluate or reconstruct executable function code.
3. *Prototype manipulation*: test whether JSON deserializers allow modifying object prototypes via `__proto__` properties (`350418`).
Stop when JSON parsers strictly enforce static schema decoding without dynamic class instantiation or prototype pollution.

**Step 7 — audit session handlers, transient storage, and cross-task pipelines.**
1. *Session deserialization delimiters*: test how session serialization engines (such as PHP's `php` and `php_binary` session handlers in `159946`) process unvalidated session variable names. Write serialized object syntax under restricted session keys and check whether the parser skips invalid variable names without discarding trailing content, leading to arbitrary session data injection or use-after-free states (`159946`, `152267`).
2. *Database-backed transients*: inspect unauthenticated AJAX endpoints that cache user input into database transients or session stores (`308489`, `1842674`). Trace whether stored records are subsequently unserialized without class restrictions upon retrieval.
3. *Cross-task data serialization*: in distributed task runners (such as Apache Airflow in `2334460`), audit cross-task communication mechanisms (such as XComs) to verify whether disabled pickling configurations (`enable_xcom_pickling=False`) are strictly enforced or can be bypassed by poisoned task outputs.
Stop when session storage boundaries, transient caching, and cross-task serialization settings are verified.

**Step 8 — audit native deserializer memory lifecycle and garbage collector safety.** When conducting whitebox reviews or evaluating application security against specific runtime versions:
1. *Runtime lifecycle checks*: inspect how native `unserialize()` implementations manage memory allocations, array sizes (`261335`), nested structures (`261336`), and type inspection (`261338`, `198733`).
2. *Garbage collection and destructor interactions*: check whether garbage collector invocations during deserialization prematurely free memory referenced by active objects (`146233`, `152266`, `146235`, `672245`), or whether destructor execution corrupts memory states (`167931`, `180909`).
3. *Wakeup hook enforcement*: verify whether the deserializer guarantees that `__wakeup()` methods are called on instantiated objects, and whether bypasses can cause type confusion or memory corruption (`159943`, `198723`).
Stop when native runtime deserialization routines, object lifecycles, and destructor safety mechanisms are documented.

## 6. How to prove it

The smallest evidence set that demonstrates an insecure deserialization vulnerability without disrupting system availability or damaging production data:
- **For out-of-band blind deserialization (AMF / Java)**: Supply the negative baseline request showing no network callback, the serialized request containing the callback hostname, and the listener log displaying the timestamped DNS or HTTP lookup from the target server (`728614`);
- **For filesystem stream wrapper (PHAR) deserialization**: Supply the HTTP request setting the storage or logging path with the `phar://` stream wrapper, the server response indicating successful configuration or validation, and error/log evidence confirming the filesystem check processed the wrapper (`921288`, `1063039`);
- **For file upload chained deserialization**: Document the upload request that staged the file, the trigger request specifying the path (including server-appended extensions), and the response timing differential demonstrating controlled execution (e.g., an exact 10-second sleep delay) (`838196`);
- **For XML-RPC or JSON class instantiation**: Provide the structured request containing the class instantiation key (`___class___` or `json_class`), and the response or application state demonstrating that the unexpected object was instantiated without invoking harmful gadget chains (`1189419`, `1702859`);
- **For session delimiter injection**: Demonstrate that writing serialized strings under an unvalidated session variable name results in altered session variables or injected object structures upon re-reading the session (`159946`).

Never execute destructive payloads, never delete arbitrary application files, and never deploy persistent backdoors on production environments.

## 7. False positives and dead ends

- **Out-of-band pingbacks from general network handling**: In `728614`, the researcher explicitly sent an unserialized callback host first to prove the pingback was a direct consequence of AMF deserialization and not a reaction to external hostnames in POST bodies; always establish a negative baseline before claiming deserialization.
- **Server-appended upload temporary extensions**: In `838196`, public exploit scripts failed because the server appended a `.tmp` extension to uploaded files before passing them to the deserialization routine; adjusting the target path to account for temporary server suffixes resolved the issue.
- **JSON endpoints reflecting structured objects**: A JSON response returning keys matching user input is standard serialization behavior; it is only vulnerable if the parser uses an unsafe loader (like `JSON.load` in Ruby or funcster in Node.js) that instantiates unexpected classes or executes functions (`1702859`, `350401`).
- **Static file extensions mistaken for adequate validation**: In `1063039`, verifying only that a file path ended with `.log` failed to prevent stream wrapper execution because PHP's `file_exists()` and `is_dir()` process the `phar://` protocol regardless of file extension; do not assume extension allowlists protect filesystem sinks.
- **Interpreter crashes vs. exploitable object injection**: In native C runtimes, null pointer dereferences or out-of-bounds reads during malformed packet deserialization (e.g. WDDX date/time or element parsing in `195688`, `161198`, `283644`) often cause interpreter denial of service rather than reliable object injection; distinguish crash bugs from exploitable object lifecycles.
- **Off-topic classifications in bounty archives**: In the reviewed folder, 7 of 61 reports were off-topic (6 memory-corruption flaws in standalone utilities or blockchain importers, and 1 Electron context-isolation access control issue); verify that findings exploit actual object serialization boundaries.

## 8. What the read reports teach, in one line each

- 921288 — filesystem validation functions like `is_dir()` trigger PHAR deserialization when user-controlled paths omit scheme restrictions.
- 1189419 — XML-RPC parsers enforcing class limits during serialization can still allocate arbitrary classes during deserialization when marshalling is enabled.
- 1063039 — verifying that a path ends with `.log` fails to prevent PHAR deserialization if stream-wrapper-aware filesystem checks process the path.
- 838196 — server-appended temporary extensions must be factored into deserialization target paths when chaining upload vulnerabilities to RCE.
- 728614 — sending an unserialized baseline request rules out false positives before verifying AMF deserialization via out-of-band DNS callbacks.
- 1702859 — using `JSON.load` instead of `JSON.parse` permits untrusted input to instantiate arbitrary Ruby classes via `json_create` hooks.
- 159946 — session deserializers that skip disallowed variable names without clearing remaining data enable arbitrary session data injection.
- 195688 — missing return status validation on object initialization helpers in WDDX parsers leads to null pointer dereferences during property merging.

Full originals: https://hackerone.com/reports/<id> for each ID above.

## 9. Gaps and honesty

This chapter reflects reading **all 61 reports** in `classified/deserialization/` (**0 smaller reports remain unread**). Of the 61 read, **54 (88.5%) were on-topic insecure deserialization vulnerabilities** and **7 (11.5%) were off-topic**, broken down as: `memory-corruption` (6 reports) and `access-control` (1 report).

Across the 54 on-topic reports, `deserialization_summary.md` recorded **48 distinct variant labels**. Only **1 raw variant (`native object deserialization use-after-free`, 3 reports: `175982`, `182474`, `198732`)** individually meets the `>= 3` threshold, while **47 raw variant labels have `< 3` on-topic reports** (4 with 2 reports; 43 with 1 report). Section 4 clusters recurring on-topic reports into 6 primary testing surfaces with `>= 3` reports each, while holding all **47 `< 3` raw variants** in this section rather than as standalone main procedure entries:

- **2-report variants (4 variants, 8 reports):**
  - `unsafe JSON class instantiation` (`1702859`, `2071554`)
  - `unrestricted object unserialize sink` (`185907`, `185909`)
  - `deserialization wakeup hook bypass` (`159943`, `198723`)
  - `structured packet deserialization type confusion` (`108683`, `114339`)
- **Filesystem paths & application sinks (6 single-report variants):**
  - `filesystem path stream wrapper deserialization` (`921288`)
  - `logging path stream wrapper deserialization` (`1063039`)
  - `unauthenticated transient input unserialization` (`308489`)
  - `untrusted object deserialization callback invocation` (`210741`)
  - `database-backed insecure object deserialization` (`1842674`)
  - `untrusted data deserialization advisory` (`1739099`)
- **RPC, packet parsers, & middleware endpoints (7 single-report variants):**
  - `unrestricted class instantiation via XMLRPC` (`1189419`)
  - `XML-RPC parameter object unserialization` (`512076`)
  - `XML-RPC parameter untrusted deserialization` (`542670`)
  - `AMF endpoint unsafe object deserialization` (`728614`)
  - `file upload chained object deserialization` (`838196`)
  - `encrypted handler insecure deserialization` (`1174185`)
  - `plugin parser unsafe object deserialization` (`917843`)
- **JSON dynamic instantiation & prototype manipulation (2 single-report variants):**
  - `unsanitized JSON function deserialization` (`350401`)
  - `JSON prototype manipulation deserialization` (`350418`)
- **Session handling, pipelines, & client models (3 single-report variants):**
  - `session handler delimiter injection` (`159946`)
  - `pickle deserialization config bypass` (`2334460`)
  - `mobile client unsafe object deserialization` (`453791`)
- **WDDX packet parser flaws (7 single-report variants):**
  - `deserializer unchecked object init` (`195688`)
  - `WDDX parser null pointer dereference` (`161198`)
  - `WDDX binary decode null dereference` (`161216`)
  - `WDDX datetime out-of-bounds read` (`283644`)
  - `WDDX element pop null dereference` (`161217`)
  - `WDDX packet deserialization use-after-free` (`170144`)
  - `database row WDDX deserialization null-deref` (`180908`)
- **Native runtime memory management & object lifecycles (18 single-report variants):**
  - `unserializer garbage collector use-after-free` (`146233`)
  - `deserialization garbage collection use-after-free` (`152266`)
  - `archive class GC deserialization UAF` (`146235`)
  - `destructor GC deserialization use-after-free` (`672245`)
  - `invalid array size deserialization UAF` (`261335`)
  - `type inspection deserialization use-after-free` (`261338`)
  - `nested data deserialization over-read` (`261336`)
  - `untrusted input deserialization over-read` (`200909`)
  - `deserialized object destruction memory corruption` (`167931`)
  - `array wrapper deserialization use-after-free` (`180909`)
  - `untrusted input deserialization use-after-free` (`245956`)
  - `collection deserialization missing type check` (`167977`)
  - `session object deserialization use-after-free` (`152267`)
  - `object storage deserialization use-after-free` (`114079`)
  - `array object deserialization use-after-free` (`114078`)
  - `object deserialization type confusion flaw` (`198733`)
  - `structured packet deserialization use-after-free` (`108681`)
  - `structured packet deserialization memory corruption` (`116372`)

Subsequent testing passes should cross-reference `rce` and `file-upload` chapters for additional gadget chains, archive upload techniques, and deserialization sinks across hybrid application architectures.
