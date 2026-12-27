# Production rules and verification

The default CLI loads **78 rules** across 31 YAML files. The five certified domains cover concurrency, frameworks, leaks, logic traps and security (58 rules). Six learned files add 20 rules. `--include-prototypes` adds seven experimental rules for 85 total in a separate compiled directory.

```powershell
python zeronit.py rules
python zeronit.py verify
python -m unittest discover -s tests -v
python zeronit.py scan <repository> --scope backend --json
python zeronit.py scan <repository> --scope all --json
```

`verify` checks every prescribed before/after pair in the certified directories through live ast-grep 0.51.0. Missing paired examples fail verification. This is fixture certification, not proof that a matcher has no false positives on arbitrary applications.

Backend scope excludes directory segments named app, pages, ui, views, frontend, tests and other configured test/build directories. An explicit file or excluded subtree target is scanned. Use all scope to include Next.js App Router, Pages Router and UI code. All scope still respects supported extensions, dependency/hidden exclusions, Git discovery and .zeronitignore. There is no automatic Next.js profile.

Both scan stages share an explicit file inventory. Compiler batches filter rules by file language and use at most two compiler threads; the complete 78-rule catalog remains compiled. This reduces startup/compilation work without dropping another domain's applicable rules. The resolver checks the actual local compiler version and does not install a package implicitly. Set ZERONIT_AST_GREP to a native 0.51.0 executable if necessary.

The engine uses YAML catalogs directly. SQLite remains a separately tested store. The explicit memory workflow now connects A pre-generation recall, C bounded command trials and B verified full-catalog admission. Native normalization is used for B verification; admission preserves complete catalog documents. Read-only scans do not arm snapshots or execute repairs. Factory promotion still requires its existing certification. Learned admission now preserves complete catalog documents, verifies every fixture pair and publishes atomically into rules/learned, which the compiler loads automatically. The explicit memory_orchestrator.py workflow connects recall, bounded execution and admission/signature recording. See E:/code rabbit/Error book/memory_engine/README.md. No code or AST-rule synthesis is implied.

The November 19 integration manifest is at E:/code rabbit/Error book/plans to build/production-integration-2026-11-19/EXECUTION_MANIFEST.md. It records known full-scope FRAME-3 false positives and measured performance misses. The 45-rule fixture certification must not be presented as a zero-noise or universal sub-60 MB certificate. The App Router subset was clean, but broader repository scans contain findings requiring context review.


## Framework guard and cache verification

Server-action authentication candidates recognize early session email guards, including named getServerSession imports and aliases from next-auth. This rule checks authentication syntax, not resource ownership for every data model.

Redirect candidates require an imported next/navigation redirect binding. Bounded String, nullish and string-type ternary wrappers are supported. Literal path allowlists may terminate with a trusted literal redirect, return or throw. Post-call guards and slash-only checks do not establish safety.

Exported async GET handlers may use standard Web Response without a next/* import. Cache candidates follow up to three same-block const bindings, including derived payloads. The production scanner verifies literal Vary header lists with a bounded AST proof. It conservatively requires every request header read in that handler to appear in Vary, compares names case-insensitively and retains candidates on opaque header APIs. This proof uses the resolved response options or a same-block const headers object. Standalone native matching can therefore retain Vary candidates that the production scanner proves partitioned.

## Completion and resource limits

On Windows, the CLI enforces a shared 60,000,000-byte process-tree commit limit and a 25,000,000-byte native process limit for scanner batches. Directory scans collect Git paths before compiling the catalog. Git output goes to temporary files that close after discovery. Full `scan` has a 300-second analysis budget and `diff` has 60 seconds. Supply `--timeout` to override the analysis deadline. Time budgets must be finite and positive. Startup and Git discovery have separate costs.

For `scan` and `diff`, exit 0 means clean, 1 means findings and 2 means incomplete. A successful `report` returns 0 even with findings. Incomplete scans fail the report with exit 2. JSON on stdout includes the error and skipped files for incomplete scan results. Always check the exit code before consuming an output file.

### Verification and pull requests

The Windows reliability workflow runs `python zeronit.py verify` with ast-grep 0.51.0 and selected regression suites on pull requests and pushes to main. The complete local suite also uses the separate episodic memory engine. A missing domain, empty rule file, malformed production document or duplicate mapping key or rule ID stops catalog loading.

Range reports apply the checkout rule policy to Git snapshot paths. A revision-pinned policy also requires the requested head commit to match that revision. The existing 192 KiB combined context cap still applies. An oversized or unsupported range fails explicitly. The PR workflow only posts and uploads after successful report generation.

## Episodic and learned memory

`scan` and `diff` support --episodic and --episodic-vault PATH. Default scans do not call recall. Requested guidance appears alongside promptbox/human packets; JSON stdout keeps its previous keys and annotations use stderr. Corrupt requested memory is an operational error. Learned files support .yaml/.yml, multiple language documents, safe learned-* IDs, and full catalog diagnostics/options. Native-only or malformed learned files fail loading rather than disappearing. `load_catalog(include_learned=False)` measures the static 58-rule baseline; normal catalog loads are additive. `zeronit verify` includes learned bundles. Supplied fixtures certify examples, not universal outage-only correctness.

Native scan parallelism is bounded to two workers (one on a single-core host), and final findings are sorted by normalized path, source range and rule ID. Private Class B and importer probes remain single-threaded. Recognized Next.js app/pages route trees retain findings because the literal importer graph omits framework entry points.


## Precision and startup hardening (2026-11-20)

Warm scanner startup reuses a complete catalog sidecar only after ordered source YAML size, nanosecond modification time and SHA-256 fingerprints match. Compiler identity, native output bytes, configuration and state are checked too. Both recursive YAML extensions and per-language native bundles are inventoried. Corruption or missing/changed files rebuilds the cache. Native scans use their language bundle; the default config retains 58 certified and 20 learned rules. No daemon is required.

The CLI checks pinned-revision policy before loading the catalog and consumes that snapshot once. Later API scans recheck policy. A working checkout is not an atomic source snapshot.

FRAME-3 recognizes supported false-initialized React state gates, including TypeScript generic useState calls, with imported hooks, binding checks and deferred setters. A bounded repository importer check handles relative paths, inherited tsconfig aliases and workspace packages for supported next/dynamic ssr:false callers. Static callers, ambiguous resolution, loader escapes, opaque loads, exhausted budgets and framework route trees retain findings. This is a bounded syntax/import proof, not a general JavaScript call graph. If an importer check times out, hits the probe limit or fails to return a valid native result, the scanner keeps the candidates and marks the scan incomplete (exit 2). An unsupported configuration conservatively keeps candidates for that repository. Sources include test/hidden/MTS/CTS importers outside existing dependency/toolchain exclusions; uppercase suffixes remain unclassified by the proof. Limits: 10,000 sources, 100 MB total, 1 MB per source/configuration, 2,048 configuration locations, eight inheritance levels and 128 native probes. Importer verification inherits the caller's remaining finite analysis budget; it has no separate fixed 15-second cutoff. Multiple repositories and native queries share that remaining deadline.

ruleSuppressedFindings includes both repository-policy and proven client-only context suppression. Scope all still includes browser test harness code; no production scope or filename exemption was added. See the November 20 execution manifest for measurements and adjudication limits.

Catalog publishers use a bounded OS file lock and publish complete native files with atomic replacement. Windows sharing denials during replacement retry for at most two seconds while retaining the previous file; persistent denial remains an explicit error. Identical-catalog rebuilds keep existing language bundles available to active readers. Obsolete bundles are removed only after replacement bundles are written. No watcher or lock service is required. The publication tests cover concurrent rebuilds of fixed inputs; a coherent snapshot across concurrent source-rule edits is not certified.

Commit-range deterministic reports allow at most 2 MiB of combined patch and source context; AI review context remains capped at 192 KiB. Reports retain AST and added-line secret checks and return an explicit incomplete error above their limit. The CLI and native memory limits remain unchanged.

Domain 3 precision recognizes two additional native TypeScript AST shapes. A complete local checkout/false-flag/try-finally block may release through the exact idempotent guard when the work body cannot reference or escape that flag through supported syntax. A module-constant Map<string, V> may use the exact oldest-key eviction loop with a positive module-constant capacity and a string key parameter, or reinsert only an existing key for recency. Binding, escaped-name and direct mutation checks conservatively retain uncertain cases. These are narrow idioms under ordinary built-in Map and provider ownership contracts; they do not establish general alias, callback, prototype, type-soundness or inter-procedural lifetime proofs.

### Same-file stream ownership

The production scanner extends the existing TypeScript LEAK-2 family across one direct local function call. It verifies a unique named `createReadStream` import from `fs` or `node:fs` (including a named alias), a first-statement const acquisition, and a final handoff to a unique named function. The helper must consist entirely of supported error/close listeners followed by one raw `source.pipe(res)` call. The destination must be a caller parameter with a directly imported `Writable` or `ServerResponse` type. A supported destination-close listener destroying that exact source before handoff, in either function, prevents this additional finding. Diagnostics point to the concrete handoff and include helper/acquisition coordinates. Existing native findings are never removed by this stage; direct ast-grep matching alone does not include the extension.

This stage assumes ordinary Node built-ins and truthful destination types. Acquisition accepts a simple path and only an optional literal `highWaterMark` option; custom `fs`, externally owned `fd` and other options are excluded. TypeScript files over 64,000 bytes, nested functions, external helpers, aliases of helpers, deeper call paths, conditional/late cleanup, unknown callbacks, mismatched cleanup identities and ambiguous bindings are outside this extension. Silence on these shapes is not evidence of safe ownership. Pipeline helpers remain silent without a generalized pipeline proof. Operational failures, source changes, deadlines and malformed native output make the scan explicitly incomplete. Native AST output is bounded at 2,000,000 bytes and 2,048 rows per query, with a 15-second per-file deadline inside the existing scan deadline and unchanged process memory caps. The public catalog stays at 78 rules.

The FRAME-3 inventory prefilter selects a word-bounded `require` token instead of matching every `required`/`requires` substring. Escaped identifiers/module names, `createRequire`, module access, dynamic imports and target-name checks still independently select native probes. This changes work selection, not importer proof semantics.

### Private shared-emitter listener ownership

An additive LEAK-3 scanner stage recognizes a private module-level const created by a unique named `EventEmitter` import from `node:events` or `events` (including a named alias). Only zero-argument construction and direct first-argument handoffs to one unique module-level helper are admitted; exported emitters, aliases and opaque consumers are excluded. A supported helper binds an anonymous callback to a const, registers it with a literal event using `on`/`addListener`, and either has no further statement or returns a direct zero-argument callback removing that exact event/handler from that emitter. Self-referencing callbacks and other helper bodies are excluded.

The caller must have one directly imported `Writable` or `ServerResponse` parameter and a complete supported body. Discarding the helper's disposer, leaving it in an unused local binding, or only ending the response/adding an empty close callback produces a lead at the concrete handoff. Wiring that exact disposer (directly or through a supported zero-argument callback) to the same response's close event owns cleanup. Other continuations are unsupported. Helper-owned cleanup examples remain silent without a general helper-cleanup proof.

These are leads under ordinary Node built-ins, truthful destination types and repeated caller operation; bounded development runs demonstrate retention rather than a production OOM. This stage does not classify every standalone helper as defective or turn Helium's externally driven cases into automatic misses. Type-only constructors, local non-escaping emitters, subclasses/custom packages, conditional/late/opaque cleanup, wrong-reference removals, returned object handles, cross-file/deeper helpers and signal/cancellation semantics remain outside this extension. Silence does not certify them safe. Native matching alone does not include this additive stage. Existing findings/policy and the 78-rule catalog are preserved. Stream/listener stages share bounded native syntax; 64,000-byte source, 2,000,000-byte/2,048-row per-query and 15-second per-file bounds remain inside unchanged scan and process limits. Operational failures fail explicitly as incomplete.

### Listener disposers across caller exits

The additive LEAK-3 stage also follows a first-statement const receipt from one unique same-file synchronous helper. A supported helper registers one callback that appends to a typed string array and returns exact-event/exact-handler cleanup, optionally with the initialized-true idempotent guard. The emitter is either the private constructor above or a caller parameter annotated with a directly imported Node `EventEmitter` type. Supplied parameters use the ordinary Node API/type contract; externally supplied subclasses, monkey patches and deceptive types are not proven away. Visible provider escapes/subclasses are excluded. The caller must explicitly invoke this receipt somewhere outside nested callbacks, establishing finite-lifetime intent.

Supported blocks, typed unmodified boolean branches, literal conditions, concrete throws, early returns, catches and finally blocks are interpreted with correlated branch choices. A pending returned receipt transfers ownership only if the return survives finally. Known zero-argument local throwing functions preserve synchronous versus awaited-async behavior. Literal-argument `emit` calls and ordinary zero-argument `Promise.resolve` are handled narrowly. An exit that still owns an active listener yields a handoff diagnostic with helper, registration and exit coordinates. A finally cleanup on every reachable supported path stays silent.

These are scoped retention leads, not universal lifetime or OOM proofs. Opaque calls/effects, unknown conditions, loops, aliases, unsupported callback bodies, cross-file helpers, signal semantics and object/registry handles are not certified. In particular, silence on unsupported paths is not a safety verdict. Native catalog findings remain intact. Path/depth limits (512 states, 32 nesting levels) raise an explicit incomplete-scan error instead of silently trimming analysis. Existing source/output/deadline and current process settings remain unchanged; they are operational settings, not permanent limits on product capability. The published catalog remains 78 rules.

Stream/listener proofs share immutable per-file indexes for exact spans, containment, parent blocks and bindings. Required native call shapes select possible helpers and callers; global bindings, mutations and escapes remain visible across the whole file. Row order, duplicates and ambiguous imports retain their original meaning. Index construction and cached queries obey the analysis deadline, and completed analyses release source/index state without waiting for cyclic garbage collection. This changes proof lookup cost within the documented admission boundaries.
