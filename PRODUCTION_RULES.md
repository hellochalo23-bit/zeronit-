# Production rules and verification

The default CLI loads a 45-rule factory baseline, plus admitted rules from rules/learned. Factory directories are: Domain 1 concurrency, Domain 2 frameworks, Domain 3 leaks, and Domain 5 security. These comprise 20 family YAML files. `--include-prototypes` additionally loads seven experimental documents (52 total), using a separate compiled output.

```powershell
python zeronit.py rules
python zeronit.py verify
python -m unittest discover -s tests -v
python zeronit.py scan <repository> --scope backend --json
python zeronit.py scan <repository> --scope all --json
```

`verify` checks every prescribed before/after pair in the certified directories through live ast-grep 0.51.0. Missing paired examples fail verification. This is fixture certification, not proof that a matcher has no false positives on arbitrary applications.

Backend scope excludes directory segments named app, pages, ui, views, frontend, tests and other configured test/build directories. An explicit file or excluded subtree target is scanned. Use all scope to include Next.js App Router, Pages Router and UI code. All scope still respects supported extensions, dependency/hidden exclusions, Git discovery and .zeronitignore. There is no automatic Next.js profile.

Both scan stages share an explicit file inventory. Compiler batches filter rules by file language and use at most two compiler threads; the complete 45-rule catalog remains compiled. This reduces startup/compilation work without dropping another domain's applicable rules. The resolver checks the actual local compiler version and does not install a package implicitly. Set ZERONIT_AST_GREP to a native 0.51.0 executable if necessary.

The engine uses YAML catalogs directly. SQLite remains a separately tested store. The explicit memory workflow now connects A pre-generation recall, C bounded command trials and B verified full-catalog admission. Native normalization is used for B verification; admission preserves complete catalog documents. Read-only scans do not arm snapshots or execute repairs. Factory promotion still requires its existing certification. Learned admission now preserves complete catalog documents, verifies every fixture pair and publishes atomically into rules/learned, which the compiler loads automatically. The explicit memory_orchestrator.py workflow connects recall, bounded execution and admission/signature recording. See E:/code rabbit/Error book/memory_engine/README.md. No code or AST-rule synthesis is implied.

The November 19 integration manifest is at E:/code rabbit/Error book/plans to build/production-integration-2026-11-19/EXECUTION_MANIFEST.md. It records known full-scope FRAME-3 false positives and measured performance misses. The 45-rule fixture certification must not be presented as a zero-noise or universal sub-60 MB certificate. The App Router subset was clean, but broader repository scans contain findings requiring context review.


## Episodic and learned memory

`scan` and `diff` support --episodic and --episodic-vault PATH. Default scans do not call recall. Requested guidance appears alongside promptbox/human packets; JSON stdout keeps its previous keys and annotations use stderr. Corrupt requested memory is an operational error. Learned files support .yaml/.yml, multiple language documents, safe learned-* IDs, and full catalog diagnostics/options. Native-only or malformed learned files fail loading rather than disappearing. `load_catalog(include_learned=False)` measures the static 45-rule baseline; normal catalog loads are additive. `zeronit verify` includes learned bundles. Supplied fixtures certify examples, not universal outage-only correctness.

Native scan parallelism is bounded to two workers (one on a single-core host), and final findings are sorted by normalized path, source range and rule ID. Private Class B and importer probes remain single-threaded. Recognized Next.js app/pages route trees retain findings because the literal importer graph omits framework entry points.


## Precision and startup hardening (2026-11-20)

Warm scanner startup reuses a complete catalog sidecar only after ordered source YAML size, nanosecond modification time and SHA-256 fingerprints match. Compiler identity, native output bytes, configuration and state are checked too. Both recursive YAML extensions and per-language native bundles are inventoried. Corruption or missing/changed files rebuilds the cache. Native scans use their language bundle; the full config retains all 45 certified documents. No daemon is required.

The CLI checks pinned-revision policy before loading the catalog and consumes that snapshot once. Later API scans recheck policy. A working checkout is not an atomic source snapshot.

FRAME-3 recognizes supported false-initialized React state gates with imported hooks, binding checks and deferred setters. A bounded repository importer check handles relative paths, inherited tsconfig aliases and workspace packages for supported next/dynamic ssr:false callers. Static callers, ambiguous resolution, loader escapes, opaque loads, exhausted budgets and framework route trees retain findings. This is a bounded syntax/import proof, not a general JavaScript call graph. Sources include test/hidden/MTS/CTS importers outside existing dependency/toolchain exclusions; uppercase suffixes remain unclassified by the proof. Limits: 10,000 sources, 100 MB total, 1 MB per source/configuration, 2,048 configuration locations, eight inheritance levels, 128 native probes and 15 seconds.

ruleSuppressedFindings includes both repository-policy and proven client-only context suppression. Scope all still includes browser test harness code; no production scope or filename exemption was added. See the November 20 execution manifest for measurements and adjudication limits.
