> **Current update:** The historical 36-rule integration and initial deduplication are followed by a risk-remediation section. The current catalog contains 31 rules.

# Execution Manifest: Domain 1 and Domain 5 CLI Integration

Date: 2026-10-28. Working directory: `E:\Website\Plans\Code Rabbit`.

## Backup and provenance

No active `.guard` directory was found. Pre-change backup and SHA-256 inventory: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\zeronit-engine-integration-2026-10-28\before` and `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\zeronit-engine-integration-2026-10-28\before-inventory.json`. Source and copied files have matching SHA-256 hashes (rechecked after verification).

| Source | Target | SHA-256 |
|---|---|---|
| `E:\code rabbit\Error book\Rules\ca-1-asyncio-state.yaml` | `E:\Website\Plans\Code Rabbit\rules\domain-1-concurrency\ca-1-asyncio-state.yaml` | `26397a454cecf4b842d4ba1afc5430aaeb81971f83f29419fcd37edc1a5497f9` |
| `E:\code rabbit\Error book\Rules\ca-2-foreach-async.yaml` | `E:\Website\Plans\Code Rabbit\rules\domain-1-concurrency\ca-2-foreach-async.yaml` | `225081d2c6742c7ab7268e89b4c9f1370ad3da8a98a4905e7c66dab74c04a4fa` |
| `E:\code rabbit\Error book\Rules\ca-3-event-loop-blocking.yaml` | `E:\Website\Plans\Code Rabbit\rules\domain-1-concurrency\ca-3-event-loop-blocking.yaml` | `c62b4f4be794e12fb979b7f2646b125e63ab51b7c79b5479af8b86b998214d22` |
| `E:\code rabbit\Error book\Rules\ca-4-floating-promise.yaml` | `E:\Website\Plans\Code Rabbit\rules\domain-1-concurrency\ca-4-floating-promise.yaml` | `81181acd775d31ec70b00b1b39972f07f3b1c64fbbb85df056c60fa2d5d62882` |
| `E:\code rabbit\Error book\Rules\ca-5-worker-thread-race.yaml` | `E:\Website\Plans\Code Rabbit\rules\domain-1-concurrency\ca-5-worker-thread-race.yaml` | `17f60f783205468d6e669b96c45d4229b98ea3c6317272f25f7de94e93be1883` |
| `E:\code rabbit\Error book\Rules\sec-1-sql-injection.yaml` | `E:\Website\Plans\Code Rabbit\rules\domain-5-security\sec-1-sql-injection.yaml` | `b8eeffb0b90c3f92e60524cf6ee0b8b9467fc2d2ea35b2d9b5d218d0e8ee4e96` |
| `E:\code rabbit\Error book\Rules\sec-2-ssrf-dynamic-url.yaml` | `E:\Website\Plans\Code Rabbit\rules\domain-5-security\sec-2-ssrf-dynamic-url.yaml` | `b6a6537005188cdd5d1321244814a3832a8ba3a5ff3247eaac520505517533b5` |
| `E:\code rabbit\Error book\Rules\sec-3-insecure-jwt.yaml` | `E:\Website\Plans\Code Rabbit\rules\domain-5-security\sec-3-insecure-jwt.yaml` | `35ef50b57191a610b17a4b6593db689c2f39ac48236a6a08c11b7d4081b62b27` |
| `E:\code rabbit\Error book\Rules\sec-4-command-injection.yaml` | `E:\Website\Plans\Code Rabbit\rules\domain-5-security\sec-4-command-injection.yaml` | `18b39f6a5e5935a714712f74dc1bea73ec0bc0c223925b5a91e97138eea2f230` |
| `E:\code rabbit\Error book\Rules\sec-5-insecure-random.yaml` | `E:\Website\Plans\Code Rabbit\rules\domain-5-security\sec-5-insecure-random.yaml` | `498a77b3a54f13d1167a270d9cf001f69cd742bd245ada259fdf96b129aa4ae3` |

## Modified engine files

- `src/cli/compiler.py`: discover directories under `rules/` by default; explicit directory selection retained.
- `zeronit.py`: display all four languages and additional discovered languages.
- `src/cli/scanner.py`: include Ruby and Node module extensions in diff scans; dispatch snippets by language.
- `src/cli/diagnostic_packet.py`: use nested verification directives and Ruby comments.
- `tests/test_cli_scanner.py`: 36-rule catalog assertion and additional discovery, Ruby/JavaScript and diff controls.

Generated `sgconfig.yml` and 36 individual `.compiled_rules/*.yml` files:

- `.compiled_rules\ca-1-asyncio-state.yml`
- `.compiled_rules\ca-2-foreach-async-javascript.yml`
- `.compiled_rules\ca-2-foreach-async.yml`
- `.compiled_rules\ca-4-floating-promise-typescript.yml`
- `.compiled_rules\ca-4-floating-promise.yml`
- `.compiled_rules\ca-5-worker-thread-race.yml`
- `.compiled_rules\ca3-event-loop-blocking-javascript.yml`
- `.compiled_rules\ca3-event-loop-blocking-python.yml`
- `.compiled_rules\ca3-event-loop-blocking-typescript.yml`
- `.compiled_rules\py-concurrency-001.yml`
- `.compiled_rules\py-leak-003.yml`
- `.compiled_rules\py-trap-002.yml`
- `.compiled_rules\sec-1-sql-injection-python.yml`
- `.compiled_rules\sec-1-sql-injection-ruby.yml`
- `.compiled_rules\sec-1-sql-injection-typescript.yml`
- `.compiled_rules\sec-2-ssrf-dynamic-url-python.yml`
- `.compiled_rules\sec-2-ssrf-dynamic-url-typescript.yml`
- `.compiled_rules\sec-3-insecure-jwt-python.yml`
- `.compiled_rules\sec-3-insecure-jwt-typescript.yml`
- `.compiled_rules\sec-4-command-injection-javascript.yml`
- `.compiled_rules\sec-4-command-injection-python.yml`
- `.compiled_rules\sec-4-command-injection-ruby.yml`
- `.compiled_rules\sec-5-insecure-random-python.yml`
- `.compiled_rules\sec-5-insecure-random-typescript.yml`
- `.compiled_rules\sec-auth-004.yml`
- `.compiled_rules\sec-cors-008.yml`
- `.compiled_rules\sec-jwt-005.yml`
- `.compiled_rules\sec-sqli-004.yml`
- `.compiled_rules\sec-sqli-007.yml`
- `.compiled_rules\sec-ssrf-010.yml`
- `.compiled_rules\ts-async-002.yml`
- `.compiled_rules\ts-concurrency-001.yml`
- `.compiled_rules\ts-db-005.yml`
- `.compiled_rules\ts-error-009.yml`
- `.compiled_rules\ts-leak-003.yml`
- `.compiled_rules\ts-promise-006.yml`

## Catalog

| Language | Documents |
|---|---:|
| TypeScript | 17 |
| Python | 12 |
| JavaScript | 4 |
| Ruby | 3 |
| Total | 36 |

## Commands and observed results

### Baseline before edits

Command: `python -m unittest tests/test_cli_scanner.py`
Exit code: `0`.
Captured stdout: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\zeronit-engine-integration-2026-10-28\baseline-tests.stdout.txt`; stderr: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\zeronit-engine-integration-2026-10-28\baseline-tests.stderr.txt`.

Observed test runner stderr:
```text
................
----------------------------------------------------------------------
Ran 16 tests in 7.944s

OK
```

### Forced compilation

Command: `python -c "from src.cli.compiler import compile_rules; cat, cdir, sgp = compile_rules(force=True); print(f'COMPILED_TOTAL={len(cat)}')"`
Exit code: `0`.
Captured stdout: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\zeronit-engine-integration-2026-10-28\compile.stdout.txt`; stderr: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\zeronit-engine-integration-2026-10-28\compile.stderr.txt`.

Observed stdout: `COMPILED_TOTAL=36`.

### CLI catalog

Command: `python zeronit.py rules`
Exit code: `0`.
Captured stdout: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\zeronit-engine-integration-2026-10-28\rules.stdout.txt`; stderr: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\zeronit-engine-integration-2026-10-28\rules.stderr.txt`.

Observed 36 entries: TypeScript 17, Python 12, JavaScript 4, Ruby 3.

### Unit tests

Command: `python -m unittest tests/test_cli_scanner.py`
Exit code: `0`.
Captured stdout: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\zeronit-engine-integration-2026-10-28\tests.stdout.txt`; stderr: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\zeronit-engine-integration-2026-10-28\tests.stderr.txt`.

Observed test runner stderr:
```text
...................
----------------------------------------------------------------------
Ran 19 tests in 17.873s

OK
```

### Dogfood human output

Command: `python zeronit.py scan "E:\code rabbit\Error book\Code error hard"`
Exit code: `1`.
Captured stdout: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\zeronit-engine-integration-2026-10-28\dogfood.stdout.txt`; stderr: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\zeronit-engine-integration-2026-10-28\dogfood.stderr.txt`.

Observed 7 candidate matches; process completed without stderr. JSON output includes a diagnostic packet for each match.

### Dogfood JSON and diagnostic packets

Command: `python zeronit.py scan "E:\code rabbit\Error book\Code error hard" --json`
Exit code: `1`.
Captured stdout: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\zeronit-engine-integration-2026-10-28\dogfood-json.stdout.txt`; stderr: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\zeronit-engine-integration-2026-10-28\dogfood-json.stderr.txt`.

Observed 7 candidate matches; process completed without stderr. JSON output includes a diagnostic packet for each match.

## Dogfood matches

| Rule ID | Fixture | Line |
|---|---|---:|
| `sec-2-ssrf-dynamic-url-python` | `E:\code rabbit\Error book\Code error hard\sec-2-ssrf-dynamic-url\sec2_ssrf_python.py` | 15 |
| `sec-1-sql-injection-ruby` | `E:\code rabbit\Error book\Code error hard\sec-1-sql-injection\sec1_sqli_rails.rb` | 19 |
| `sec-1-sql-injection-python` | `E:\code rabbit\Error book\Code error hard\sec-1-sql-injection\sec1_sqli_python.py` | 6 |
| `sec-sqli-004` | `E:\code rabbit\Error book\Code error hard\sec-1-sql-injection\sec1_sqli_python.py` | 6 |
| `sec-1-sql-injection-typescript` | `E:\code rabbit\Error book\Code error hard\sec-1-sql-injection\sec1-sqli-node.ts` | 5 |
| `ca-1-asyncio-state` | `E:\code rabbit\Error book\Code error hard\ca-1-asyncio-race\ca1_asyncio_lost_update.py` | 10 |
| `ca-5-worker-thread-race` | `E:\code rabbit\Error book\Code error hard\ca-5-rails-thread-leak\ca5_rails_class_variable_leak.rb` | 12 |

Two rules (`sec-1-sql-injection-python` and `sec-sqli-004`) report the same statement and line, producing duplicate alerts. The existing banner claims a 100% silence guarantee; these tests do not establish it.

## Verification boundary and risks

Class A: 36 rule documents compiled and the ast-grep-backed CLI scan executed successfully. This establishes integration and the recorded fixture behavior, not soundness or complete coverage.

Class B reachability/taint analysis and Class C semantic verification are deferred; neither was implemented or verified in this integration. Rule findings are candidates requiring validation, and missed defects remain possible. Existing factory controls demonstrated that an SSRF equality guard can suppress a dangerous destination and that JWT/random matches can include non-security contexts. The reference fixes are patterns, not verified patches for the reported code.

The 19-test count includes the original 16 tests plus three new integration controls. Existing factory rules were copied without modification; their factory regression gates were not rerun as part of this engine integration.

---

# Update: Prototype Archive and Line-Span Deduplication (2026-10-28)

## Snapshot

Command: `python "E:\Website\Plans\Python checker\guard.py" --root "E:\Website\Plans\Code Rabbit" save "Pre-deduplication-and-prototype-archive"`.
Exit 0; snapshot `E:\Website\Plans\Python checker\.guard\snaps\snap_20261028_165008.zip` contains 170 files, including all five moved rules and the changed source/tests. The rolling cap pruned the older shared snapshot `snap_20261023_143459.zip`.

## Archived files

| Previous location | Archive location | SHA-256 |
|---|---|---|
| `E:\Website\Plans\Code Rabbit\rules\volume-1-typescript\ts-async-002.yaml` | `E:\Website\Plans\Code Rabbit\archive\superseded-prototypes\ts-async-002.yaml` | `3fe2d55ab532bb93bbc1a5720002f03b0abbcff147386a21d37960861365d5d0` |
| `E:\Website\Plans\Code Rabbit\rules\volume-1-typescript\sec-sqli-007.yaml` | `E:\Website\Plans\Code Rabbit\archive\superseded-prototypes\sec-sqli-007.yaml` | `741fc4df510af2e095e2857dc3fbf65411cdf746cff62a2793e120b65d365a49` |
| `E:\Website\Plans\Code Rabbit\rules\volume-1-typescript\sec-ssrf-010.yaml` | `E:\Website\Plans\Code Rabbit\archive\superseded-prototypes\sec-ssrf-010.yaml` | `f0c3ad1d8e0ecf9dd8b87bfeb6b476c18cdf7d9cbddf2bfd8d432613ac5fd936` |
| `E:\Website\Plans\Code Rabbit\rules\volume-2-python\sec-sqli-004.yaml` | `E:\Website\Plans\Code Rabbit\archive\superseded-prototypes\sec-sqli-004.yaml` | `750527a5464f265199ba50ff20cfe0f43b0660fa8850da69fa8bf8fb3c0e4f0e` |
| `E:\Website\Plans\Code Rabbit\rules\volume-2-python\sec-jwt-005.yaml` | `E:\Website\Plans\Code Rabbit\archive\superseded-prototypes\sec-jwt-005.yaml` | `355cbc223f02c158f9fb1bb60e6f6dc916fc43e296e472c8d63dad96dbc506eb` |

The remaining active Volume 1 documents are `sec-auth-004`, `sec-cors-008`, `ts-concurrency-001`, `ts-db-005`, `ts-error-009`, `ts-leak-003`, and `ts-promise-006`. Volume 2 contains `py-concurrency-001`, `py-leak-003`, and `py-trap-002`.

## Commands and evidence

All command logs are under `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\zeronit-dedup-2026-10-28`. Commands were executed from `E:\Website\Plans\Code Rabbit`.

### compile

Command: `python -c "from src.cli.compiler import compile_rules; cat, cdir, sgp = compile_rules(force=True); print(f'COMPILED_TOTAL={len(cat)}')"`
Exit: `0`. Full stdout: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\zeronit-dedup-2026-10-28\compile.stdout.txt`; stderr: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\zeronit-dedup-2026-10-28\compile.stderr.txt`.

```text
COMPILED_TOTAL=31
```

### rules

Command: `python zeronit.py rules`
Exit: `0`. Full stdout: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\zeronit-dedup-2026-10-28\rules.stdout.txt`; stderr: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\zeronit-dedup-2026-10-28\rules.stderr.txt`.

Catalog observed: TypeScript 14, Python 10, JavaScript 4, Ruby 3; total 31.

### tests

Command: `python -m unittest tests/test_cli_scanner.py`
Exit: `0`. Full stdout: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\zeronit-dedup-2026-10-28\tests.stdout.txt`; stderr: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\zeronit-dedup-2026-10-28\tests.stderr.txt`.

```text
....................
----------------------------------------------------------------------
Ran 20 tests in 17.143s

OK
```

### dogfood

Command: `python zeronit.py scan "E:\code rabbit\Error book\Code error hard"`
Exit: `1`. Full stdout: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\zeronit-dedup-2026-10-28\dogfood.stdout.txt`; stderr: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\zeronit-dedup-2026-10-28\dogfood.stderr.txt`.

Six candidate matches, exit 1, no stderr; the Python SQL line is reported only by `sec-1-sql-injection-python`.

### dogfood-json

Command: `python zeronit.py scan "E:\code rabbit\Error book\Code error hard" --json`
Exit: `1`. Full stdout: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\zeronit-dedup-2026-10-28\dogfood-json.stdout.txt`; stderr: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\zeronit-dedup-2026-10-28\dogfood-json.stderr.txt`.

### adversarial

Command: `python "E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\zeronit-dedup-2026-10-28\adversarial_controls.py"`; `PYTHONPATH=E:\Website\Plans\Code Rabbit`
Exit: `0`. Full stdout: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\zeronit-dedup-2026-10-28\adversarial.stdout.txt`; stderr: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\zeronit-dedup-2026-10-28\adversarial.stderr.txt`.

```text
SAME_LINE_RAW_COUNT 2 RAW_IDS ['sec-1-sql-injection-python', 'sec-4-command-injection-python']
SAME_LINE_EMITTED_COUNT 1 EMITTED_IDS ['sec-1-sql-injection-python'] EXIT 1
SSRF archived EXIT 1 MATCHES 1 STDERR 'Error: 1 error(s) found in code.\nHelp: Scan succeeded and found error level diagnostics in the codebase.\n\n'
SSRF replacement EXIT 0 MATCHES 0 STDERR ''
```

## Dogfood findings

| Rule | Fixture | Line |
|---|---|---:|
| `ca-1-asyncio-state` | `E:\code rabbit\Error book\Code error hard\ca-1-asyncio-race\ca1_asyncio_lost_update.py` | 10 |
| `sec-2-ssrf-dynamic-url-python` | `E:\code rabbit\Error book\Code error hard\sec-2-ssrf-dynamic-url\sec2_ssrf_python.py` | 15 |
| `sec-1-sql-injection-ruby` | `E:\code rabbit\Error book\Code error hard\sec-1-sql-injection\sec1_sqli_rails.rb` | 19 |
| `sec-1-sql-injection-typescript` | `E:\code rabbit\Error book\Code error hard\sec-1-sql-injection\sec1-sqli-node.ts` | 5 |
| `sec-1-sql-injection-python` | `E:\code rabbit\Error book\Code error hard\sec-1-sql-injection\sec1_sqli_python.py` | 6 |
| `ca-5-worker-thread-race` | `E:\code rabbit\Error book\Code error hard\ca-5-rails-thread-leak\ca5_rails_class_variable_leak.rb` | 12 |

## Limitations

The six-versus-seven result is observed for this fixture scan; it does not establish global uniqueness, perfect precision, or production readiness. Match selection preserves the first raw result, whose order is not guaranteed by this change. Grouping by file and line span can discard independent issues on the same line; the adversarial control demonstrates a Python SQL-injection candidate and a command-injection candidate reduced from two raw matches to one emitted alert. Same line-span grouping also ignores columns and may combine unrelated multiline matches. Lowercasing paths can conflate case-distinct paths on case-sensitive filesystems.

Archival changes detection coverage. On `http.get(req.query.url)`, archived `sec-ssrf-010` produced 1 match (exit 1) while its Domain 5 replacement produced 0 (exit 0). The five replacement rules have not been established as strictly superior or equivalent to the archived rules. Previously documented SSRF false negatives and JWT/random false positives remain. Class B/C dataflow and semantic verification are not implemented.

Before the fix, the focused real SQL-fixture check exited 1 with an AssertionError because two matches occurred on line 6. A newly added regression test also failed with `AssertionError: 2 != 1` before archival and deduplication; it passed in the final 20-test run.

---

# Update: Same-Line and Node HTTP Risk Remediation (2026-10-28)

The scanner deduplicates by normalized file, start and end line, and rule ID. Different rules can emit findings on the same line; same-rule findings on the same line span collapse. Both TypeScript SSRF YAML copies now include the requested HTTP, HTTPS and generic receiver patterns, plus single-argument request forms identified by testing. The Python document is semantically unchanged.

Both updated YAML copies are byte-identical with SHA-256 `556f2795604f2b082ec106a5d9fb542af365ddc47402ab3c55093fc88c457f7a`:

- `E:\Website\Plans\Code Rabbit\rules\domain-5-security\sec-2-ssrf-dynamic-url.yaml`
- `E:\code rabbit\Error book\Rules\sec-2-ssrf-dynamic-url.yaml`

The requested Guardian command exited 0 and created `E:\Website\Plans\Python checker\.guard\snaps\snap_20261028_171351.zip` (165 files). The shared rolling cap pruned `snap_20261023_144331.zip`; a hash-verified copy was saved first at `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\zeronit-risk-remediation-2026-10-28\preserved-oldest-guardian.zip`. The factory YAML and previous verification outputs were also backed up in that folder.

Command argument arrays and complete stdout/stderr are in `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\zeronit-risk-remediation-2026-10-28`. Final physical results:

| Check | Exit | Output |
|---|---:|---|
| Forced compilation | 0 | `COMPILED_TOTAL=31` |
| User's two adversarial controls | 0 | Same-line: 2 distinct rule IDs; native HTTP: 1 SSRF match; `ALL_RISK_CHECKS_PASSED=True` |
| `python -m unittest tests/test_cli_scanner.py` | 0 | `Ran 21 tests in 38.894s` / `OK` |
| Hard-fixture scan | 1 | Six candidate matches |
| Domain 5 factory gate | 0 | `COMPLETE docs=12 runtime=24/24 ast=24/24 edges=9/9 combined_exit=0 combined_findings=0 passed=True` |

The suite contains 21 tests because a separate SSRF regression test was added. Before the fixes the two focused tests exited 1 with seven failures. An initial logging wrapper hit `UnicodeEncodeError` while printing a previously captured successful test output; the final commands were rerun, and initial and final logs were preserved separately.

Limitations reproduced with physical controls: the generic receiver pattern also reports `cache.get(req.query.url)` even when `cache` is not an HTTP client; the existing equality exclusion still suppresses a metadata-address example; and two distinct same-rule calls on one line still collapse to one finding. Lowercasing paths may conflate case-distinct files on a case-sensitive filesystem. Distinct overlapping rules may also report the same issue. These controls restore the tested direct HTTP forms, not complete equivalence to the archived rule. Request taint, receiver bindings, dataflow, validation, and exploitability are not established. Class B/C verification remains unimplemented; previously documented JWT/random false positives remain.

---

# Update: TypeScript SSRF Wildcard Removal (2026-10-28)

Removed the four generic `$HTTP.get` and `$HTTP.request` patterns from both SSRF YAML copies, leaving explicit `http`, `https`, `fetch`, and `axios` forms. The CLI test now includes `cache`, `store`, and `map` negative controls. Both YAML files have SHA-256 `120e402ec2d2ccb1adf3bd2a38ae88990f33b62d768e970dd1113dcc11672ea9`:

- `E:\Website\Plans\Code Rabbit\rules\domain-5-security\sec-2-ssrf-dynamic-url.yaml`
- `E:\code rabbit\Error book\Rules\sec-2-ssrf-dynamic-url.yaml`

## Physical verification

Complete command argument arrays, stdout and stderr are in `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\zeronit-ssrf-wildcard-purge-2026-10-28`. Checks were run from the engine directory except the factory gate, which ran from the factory root.

| Check | Exit | Observed result |
|---|---:|---|
| Forced compilation | 0 | `COMPILED_TOTAL=31` |
| Cache/HTTP control | 0 | `CACHE_GET_MATCHES: 0`; `HTTP_GET_MATCHES: 1`; `WILDCARD_PURGE_VERIFIED=True` |
| `python -m unittest tests/test_cli_scanner.py` | 0 | `Ran 21 tests in 41.944s` / `OK` |
| YAML SHA-256 parity | 0 | `PARITY: True` |
| Domain 5 factory gate | 0 | `COMPLETE docs=12 runtime=24/24 ast=24/24 edges=9/9 combined_exit=0 combined_findings=0 passed=True` |

Before deletion, the new negative controls failed for `cache`, `store`, and `map` (three failures, exit 1). The focused HTTP import alias `import * as net from "node:http"; net.get(req.query.url);` matched before deletion and did not match afterwards. Literal receiver names do not prove bindings: `const http = cache; http.get(req.query.url);` produced one SSRF candidate on retry. The existing equality exclusion still suppressed the metadata-address control. These results do not establish universal silence or full HTTP coverage; other aliases, request overloads, taint, and binding identity remain unverified.

The first shadowing control returned scanner exit 2 because ast-grep timed out after 60 seconds; a separate rerun completed and returned one match. Both results are preserved in `limits` and `shadow-retry` logs. Existing same-rule same-line deduplication limitations remain.

The requested Guardian snapshot exited 0 and created `E:\Website\Plans\Python checker\.guard\snaps\snap_20261028_234613.zip` (165 files). Its rolling cap pruned `snap_20261023_145402.zip`; a hash-verified copy was saved first in the evidence directory as `preserved-snap_20261023_145402.zip`. The original factory rule and previous factory verification outputs were separately backed up there as well.

---

# SSRF variable indirection, equality guards and banner (2026-10-29)

Modified source files:
- `E:\code rabbit\Error book\Rules\sec-2-ssrf-dynamic-url.yaml`
- `E:\Website\Plans\Code Rabbit\rules\domain-5-security\sec-2-ssrf-dynamic-url.yaml`
- `E:\Website\Plans\Code Rabbit\zeronit.py`
- `E:\Website\Plans\Code Rabbit\tests\test_cli_scanner.py`

Both YAML copies are byte-identical: SHA-256 `edcf4eab967fadba6ab00a950d529700416345ef8247e86ca361577c57751e8c`.

TypeScript assignment correlation now covers the seven requested literal sink names; Python adds six query-source forms and six literal sink names. Equality exclusions retain candidates whose captured string literal contains one of the three requested dangerous host strings (case insensitive). The banner uses the exact requested text. Class B/C components remain deferred despite the Tri-Hybrid branding.

## Physical evidence

Complete command arguments, cwd, exit codes, stdout and stderr: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\ssrf-indirection-2026-10-29`. Final engine checks use a PATH prefix containing the cached native ast-grep binary; native-version.json records ast-grep 0.51.0.

### pre
Command arguments: `["python", "E:\\Website\\Plans\\Python checker\\guard.py", "--root", "E:\\Website\\Plans\\Code Rabbit", "save", "Pre-SSRF variable indirection implementation"]`
Exit code: 0.
```text
🛡️ [GUARD] Snapshot saved: snap_20261029_174800.zip
   Message   : "Pre-SSRF variable indirection implementation"
   Files     : 165 files (545.2 KB) in 4444.2 ms
   Vault Cap : 10/10 snapshots active (pruned 1 oldest)
```

### compile
Command arguments: `["python", "-c", "from src.cli.compiler import compile_rules; compile_rules(force=True)"]`
Exit code: 0.
```text
(empty stdout)
```

### count
Command arguments: `["python", "-c", "from src.cli.compiler import load_catalog; print(f'COMPILED_TOTAL={len(load_catalog())}')"]`
Exit code: 0.
```text
COMPILED_TOTAL=31
```

### native-version
Command arguments: `["C:\\Users\\Shinra\\AppData\\Local\\npm-cache\\_npx\\ba9c252e6628a0eb\\node_modules\\@ast-grep\\cli-win32-x64-msvc\\ast-grep.exe", "--version"]`
Exit code: 0.
```text
ast-grep 0.51.0
```

### compile-final
Command arguments: `["python", "-c", "from src.cli.compiler import compile_rules; c,_,_=compile_rules(force=True); print(f'COMPILED_TOTAL={len(c)}')"]`
Exit code: 0.
```text
COMPILED_TOTAL=31
```

### tests-final
Command arguments: `["python", "-m", "unittest", "tests/test_cli_scanner.py"]`
Exit code: 0.
```text
.........................
----------------------------------------------------------------------
Ran 25 tests in 5.442s

OK
```

### dogfood-final
Command arguments: `["python", "zeronit.py", "scan", "E:\\code rabbit\\Error book\\Code error hard"]`
Exit code: 1.
```text
Six candidate findings; six unique file/span/rule keys; stderr empty.
```

### factory-final
Command arguments: `["python", "plans to build\\domain-5-verification\\verify_domain5.py"]`
Exit code: 0.
```text
COMPLETE docs=12 runtime=24/24 ast=24/24 edges=9/9 combined_exit=0 combined_findings=0 passed=True
```

### post
Command arguments: `["python", "E:\\Website\\Plans\\Python checker\\guard.py", "--root", "E:\\Website\\Plans\\Code Rabbit", "save", "Post-SSRF variable indirection & banner hardening"]`
Exit code: 0.
```text
🛡️ [GUARD] Snapshot saved: snap_20261029_175159.zip
   Message   : "Post-SSRF variable indirection & banner hardening"
   Files     : 165 files (546.3 KB) in 128.3 ms
   Vault Cap : 10/10 snapshots active (pruned 1 oldest)
```

## Additional checks and limits

The first Python matrix found 0/36 expected indirection matches, exposing a missing expression_statement wrapper in the preceding-assignment matcher. After correction, matrix-final.json records 36/36 matches. Final CLI tests pass 25/25, including all four requested regression categories and reversed dangerous equality checks.

A prior assignment followed by reassignment to a constant still produces a candidate; the matcher correlates sibling syntax without tracking writes. A numeric loopback URL (`2130706433`) remains suppressed by the existing equality exclusion. Substring matching of dangerous host text is conservative and is not hostname parsing, private-range classification or DNS validation. Aliases, wrappers, other HTTP call overloads and cross-scope dataflow remain unsupported. Same-rule same-line findings still collapse.

The initial npx-based suite took 128.922 seconds; the final pinned-native suite completed 25 tests in 5.442 seconds. A version-probe wrapper initially raised WinError 2 when given only the binary name; rerunning with its absolute path succeeded. No correctness claim relies on that failed invocation.

Guardian commands explicitly selected the engine root, rather than the default broader Plans root in the supplied commands. Both snapshots succeeded and each pruned one oldest shared snapshot. The two oldest snapshot ZIPs were copied into the evidence directory beforehand. Factory YAML was backed up separately.

Obsidian inspected: 00_INDEX.md (opening section), CURRENT_STATE.md (opening/current section), RADICAL_TRUTH_AND_INTEGRITY_PROTOCOL.md and spec-zeronit-master-error-book-formula.md. No claim of rereading the whole vault is made.

---

# SSRF multi-argument sink update (2026-10-30)

Added thirteen explicit trailing-argument patterns to each SSRF YAML copy (six Python, seven TypeScript), retaining single-argument patterns. Added three dedicated test methods for the five requested positive examples and two negative examples.

Files modified:
- `E:\code rabbit\Error book\Rules\sec-2-ssrf-dynamic-url.yaml`
- `E:\Website\Plans\Code Rabbit\rules\domain-5-security\sec-2-ssrf-dynamic-url.yaml`
- `E:\Website\Plans\Code Rabbit\tests\test_cli_scanner.py`

Both YAML files are byte-identical. SHA-256: `611f1aba5d71839944715b32d9c2c696682408c9b280e22cc1b0fe9b101821f3`.

Full command arguments, stdout, stderr and return codes are preserved in `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\ssrf-multiarg-2026-10-30`. Engine tests and scans prepend the cached ast-grep directory to PATH; version check returned ast-grep 0.51.0.

## pre
Command arguments:
```json
[
  "python",
  "E:\\Website\\Plans\\Python checker\\guard.py",
  "--root",
  "E:\\Website\\Plans\\Code Rabbit",
  "save",
  "Pre-SSRF multi-arg sink update"
]
```
Exit code: 0. Full output record: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\ssrf-multiarg-2026-10-30\pre.json`.
Stdout:
```text
🛡️ [GUARD] Snapshot saved: snap_20261030_192204.zip
   Message   : "Pre-SSRF multi-arg sink update"
   Files     : 165 files (548.2 KB) in 4522.4 ms
   Vault Cap : 3/10 snapshots active
```
Stderr:
```text
(empty)
```

## version
Command arguments:
```json
[
  "C:\\Users\\Shinra\\AppData\\Local\\npm-cache\\_npx\\ba9c252e6628a0eb\\node_modules\\@ast-grep\\cli-win32-x64-msvc\\ast-grep.exe",
  "--version"
]
```
Exit code: 0. Full output record: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\ssrf-multiarg-2026-10-30\version.json`.
Stdout:
```text
ast-grep 0.51.0
```
Stderr:
```text
(empty)
```

## compile
Command arguments:
```json
[
  "python",
  "-c",
  "from src.cli.compiler import compile_rules; compile_rules(force=True)"
]
```
Exit code: 0. Full output record: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\ssrf-multiarg-2026-10-30\compile.json`.
Stdout:
```text
(empty)
```
Stderr:
```text
(empty)
```

## count
Command arguments:
```json
[
  "python",
  "-c",
  "from src.cli.compiler import load_catalog; from pathlib import Path; c=load_catalog(); print(f'CATALOG={len(c)} COMPILED={len(list(Path(\".compiled_rules\").glob(\"*.yml\")))}'); assert len(c)==31"
]
```
Exit code: 0. Full output record: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\ssrf-multiarg-2026-10-30\count.json`.
Stdout:
```text
CATALOG=31 COMPILED=31
```
Stderr:
```text
(empty)
```

## tests
Command arguments:
```json
[
  "python",
  "-m",
  "unittest",
  "tests/test_cli_scanner.py"
]
```
Exit code: 0. Full output record: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\ssrf-multiarg-2026-10-30\tests.json`.
Stdout:
```text

[1m[38;5;51m⚡ ZeroNit CLI v1.0.0[0m [2m(Local-First AST Code Review Engine)[0m
[2m   Tri-Hybrid Code Sentinel | Deterministic AST Core | Outage-Only Signal[0m

usage: zeronit [-h] {scan,diff,rules,verify} ...

ZeroNit: Local-First, Zero-Noise Code Review Engine ($0.00 CPU)

positional arguments:
  {scan,diff,rules,verify}
                        ZeroNit commands
    scan                Scan files, directories, or active git diff for
                        defects
    diff                Scan git modified / staged files only
    rules               List active Master Error Book defect rules
    verify              Run live compiler self-test verification suite

options:
  -h, --help            show this help message and exit
```
Stderr:
```text
............................
----------------------------------------------------------------------
Ran 28 tests in 10.180s

OK
```

## dogfood
Command arguments:
```json
[
  "python",
  "zeronit.py",
  "scan",
  "E:\\code rabbit\\Error book\\Code error hard"
]
```
Exit code: 1. Full output record: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\ssrf-multiarg-2026-10-30\dogfood.json`.
Stdout:
```text
Six candidate matches; six distinct file/span/rule keys. Full diagnostic stdout is preserved in dogfood.json and structured findings in dogfood-json.json.
```
Stderr:
```text
(empty)
```

## factory
Command arguments:
```json
[
  "python",
  "plans to build\\domain-5-verification\\verify_domain5.py"
]
```
Exit code: 0. Full output record: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\ssrf-multiarg-2026-10-30\factory.json`.
Stdout:
```text
COMPILED documents=12 catalog=12
RUNTIME sec1_sqli_python.py exit=1 pass=True
AST sec-1-sql-injection-python sec1_sqli_python.py exit=1 matches=1 pass=True
RUNTIME sec1_sqli_python_clean.py exit=0 pass=True
AST sec-1-sql-injection-python sec1_sqli_python_clean.py exit=0 matches=0 pass=True
RUNTIME sec1-sqli-node.mjs exit=1 pass=True
AST sec-1-sql-injection-typescript sec1-sqli-node.mjs exit=1 matches=1 pass=True
RUNTIME sec1-sqli-node-clean.mjs exit=0 pass=True
AST sec-1-sql-injection-typescript sec1-sqli-node-clean.mjs exit=0 matches=0 pass=True
RUNTIME sec1_sqli_rails.rb exit=1 pass=True
AST sec-1-sql-injection-ruby sec1_sqli_rails.rb exit=1 matches=1 pass=True
RUNTIME sec1_sqli_rails_clean.rb exit=0 pass=True
AST sec-1-sql-injection-ruby sec1_sqli_rails_clean.rb exit=0 matches=0 pass=True
RUNTIME sec2_ssrf_python.py exit=1 pass=True
AST sec-2-ssrf-dynamic-url-python sec2_ssrf_python.py exit=1 matches=1 pass=True
RUNTIME sec2_ssrf_python_clean.py exit=0 pass=True
AST sec-2-ssrf-dynamic-url-python sec2_ssrf_python_clean.py exit=0 matches=0 pass=True
RUNTIME sec2-ssrf-node.mjs exit=1 pass=True
AST sec-2-ssrf-dynamic-url-typescript sec2-ssrf-node.mjs exit=1 matches=1 pass=True
RUNTIME sec2-ssrf-node-clean.mjs exit=0 pass=True
AST sec-2-ssrf-dynamic-url-typescript sec2-ssrf-node-clean.mjs exit=0 matches=0 pass=True
RUNTIME sec3_jwt_python.py exit=1 pass=True
AST sec-3-insecure-jwt-python sec3_jwt_python.py exit=1 matches=1 pass=True
RUNTIME sec3_jwt_python_clean.py exit=0 pass=True
AST sec-3-insecure-jwt-python sec3_jwt_python_clean.py exit=0 matches=0 pass=True
RUNTIME sec3-jwt-node.mjs exit=1 pass=True
AST sec-3-insecure-jwt-typescript sec3-jwt-node.mjs exit=1 matches=1 pass=True
RUNTIME sec3-jwt-node-clean.mjs exit=0 pass=True
AST sec-3-insecure-jwt-typescript sec3-jwt-node-clean.mjs exit=0 matches=0 pass=True
RUNTIME sec4_cmd_python.py exit=1 pass=True
AST sec-4-command-injection-python sec4_cmd_python.py exit=1 matches=1 pass=True
RUNTIME sec4_cmd_python_clean.py exit=0 pass=True
AST sec-4-command-injection-python sec4_cmd_python_clean.py exit=0 matches=0 pass=True
RUNTIME sec4-cmd-node.mjs exit=1 pass=True
AST sec-4-command-injection-javascript sec4-cmd-node.mjs exit=1 matches=1 pass=True
RUNTIME sec4-cmd-node-clean.mjs exit=0 pass=True
AST sec-4-command-injection-javascript sec4-cmd-node-clean.mjs exit=0 matches=0 pass=True
RUNTIME sec4_cmd_rails.rb exit=1 pass=True
AST sec-4-command-injection-ruby sec4_cmd_rails.rb exit=1 matches=1 pass=True
RUNTIME sec4_cmd_rails_clean.rb exit=0 pass=True
AST sec-4-command-injection-ruby sec4_cmd_rails_clean.rb exit=0 matches=0 pass=True
RUNTIME sec5_random_python.py exit=1 pass=True
AST sec-5-insecure-random-python sec5_random_python.py exit=1 matches=1 pass=True
RUNTIME sec5_random_python_clean.py exit=0 pass=True
AST sec-5-insecure-random-python sec5_random_python_clean.py exit=0 matches=0 pass=True
RUNTIME sec5-random-node.mjs exit=1 pass=True
AST sec-5-insecure-random-typescript sec5-random-node.mjs exit=1 matches=1 pass=True
RUNTIME sec5-random-node-clean.mjs exit=0 pass=True
AST sec-5-insecure-random-typescript sec5-random-node-clean.mjs exit=0 matches=0 pass=True
EDGE jwt-decoded-claims-auth.ts exit=1 matches=1 pass=True
EDGE jwt-decode-not-auth.ts exit=0 matches=0 pass=True
EDGE jwt-non-auth-assignment.ts exit=0 matches=0 pass=True
EDGE random-password-reset-nonce.py exit=1 matches=1 pass=True
EDGE random-color-code.py exit=0 matches=0 pass=True
EDGE random-discount-code.py exit=0 matches=0 pass=True
EDGE random-nonsecurity-code.ts exit=0 matches=0 pass=True
EDGE ssrf-exact-allowlisted-url.ts exit=0 matches=0 pass=True
EDGE ssrf-decoupled-variable.ts exit=1 matches=1 pass=True
SUPPLEMENTAL_RUNTIME sec5-random-node.ts exit=1 pass=True
COMPLETE docs=12 runtime=24/24 ast=24/24 edges=9/9 combined_exit=0 combined_findings=0 passed=True
```
Stderr:
```text
(empty)
```

## post
Command arguments:
```json
[
  "python",
  "E:\\Website\\Plans\\Python checker\\guard.py",
  "--root",
  "E:\\Website\\Plans\\Code Rabbit",
  "save",
  "Post-SSRF multi-arg sink update verified"
]
```
Exit code: 0. Full output record: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\ssrf-multiarg-2026-10-30\post.json`.
Stdout:
```text
🛡️ [GUARD] Snapshot saved: snap_20261030_192336.zip
   Message   : "Post-SSRF multi-arg sink update verified"
   Files     : 165 files (548.6 KB) in 136.2 ms
   Vault Cap : 4/10 snapshots active
```
Stderr:
```text
(empty)
```

## Regression evidence and boundaries

Before patching, all five new positive examples returned zero matches: focused tests exited 1 with five failures; negatives passed. See red.json. Final suite: 28 tests, exit 0. Matrix: all 46 expected counts passed (36 Python source/sink combinations, seven TypeScript sinks, three non-HTTP negatives); ast-grep exited 1 because positive controls matched. The matrix stores code files, exact scan argv and full native output for reproduction.

This patch adds trailing-argument syntax only. Existing reassignment and receiver-binding false positives, aliases, unsupported scopes/overloads, numeric address encoding exclusions and same-rule same-line deduplication limits remain; it does not establish complete SSRF detection or safe URL validation.

Guardian saved snap_20261030_192204.zip and snap_20261030_192336.zip, each with 165 files. Neither save pruned an entry. The factory YAML was backed up separately; the engine Guardian snapshot does not cover the factory.

Obsidian source sections inspected: 00_INDEX.md opening map, CURRENT_STATE.md current status, RADICAL_TRUTH_AND_INTEGRITY_PROTOCOL.md opening laws, and spec-zeronit-master-error-book-formula.md opening specification. No claim of a full vault reread is made. No requested verification gate was simulated or skipped.


# Domain 3 LEAK-1 (2026-10-30)

COMPLETE docs=2 runtime=4/4 ast=4/4 edges=9/9 combined_exit=0 combined_findings=0 regressions=2/2 engine_docs=33 passed=True

Full commands, stdout/stderr and SHA-256 inventory: `E:\code rabbit\Error book\plans to build\domain-3-verification\EXECUTION_MANIFEST.md`. Rule copies agree: `9949863c2410ab6fbed84eb95e4c3bc17f3b82044923c7649403eb1bd6c2751b`. Offline mock pools only. Engine integration has 33 rule documents and passes 28 CLI tests. Existing ts-db-005 duplicates the new TypeScript broken-checkout report; no clean fixture alert was observed. See the Domain 3 manifest for the conservative syntax scope and unresolved ownership/binding limitations.


# LEAK-1 refinement (2026-10-30)

COMPLETE docs=2 runtime=4/4 ast=4/4 edges=16/16 combined_exit=0 combined_findings=0 regressions=2/2 engine_docs=32 passed=True

LEAK-1 copies: SHA-256 `6c71e3f6d2715afb270bb84c8d89903c603f1c457a35217c786ee55bad108653`. Archive ts-db-005 at `E:\Website\Plans\Code Rabbit\archive\superseded-prototypes\ts-db-005.yaml`. Final gate logs, hashes and remaining multi-statement-cleanup false negatives are in `E:\code rabbit\Error book\plans to build\domain-3-verification\EXECUTION_MANIFEST.md`.


# LEAK-1 catch/finally refinement (2026-10-30)

COMPLETE docs=2 runtime=4/4 ast=4/4 edges=20/20 combined_exit=0 combined_findings=0 regressions=2/2 engine_docs=32 passed=True

Rule SHA-256 `44e3808e0d6b96003b6b788d092149296de12ff66b3a8c3e6e72e8d17ef5e330`. Full command output and known limitations: `E:\code rabbit\Error book\plans to build\domain-3-verification\EXECUTION_MANIFEST.md`.


# LEAK-1 await/optional release (2026-10-31)

COMPLETE docs=2 runtime=4/4 ast=4/4 edges=22/22 combined_exit=0 combined_findings=0 regressions=2/2 engine_docs=32 passed=True

Rule SHA-256 `3653b5f2a99bf3fd12e0792a5293fb79b18331a74b8c71e1d1f5805c778fd75d`. Python document unchanged; matrix 52/52. Evidence and boundaries: `E:\code rabbit\Error book\plans to build\domain-3-verification\EXECUTION_MANIFEST.md`.


# LEAK-1 destructuring (2026-10-31)

COMPLETE docs=2 runtime=4/4 ast=4/4 edges=26/26 combined_exit=0 combined_findings=0 regressions=2/2 engine_docs=32 passed=True

Both YAML copies SHA-256 `277e07214035b084455443b97696b63496e96b77ccbe6895de42992d342a226d`; Python bytes unchanged. Detailed lines, commands, output and limits: `E:\code rabbit\Error book\plans to build\domain-3-verification\EXECUTION_MANIFEST.md`.


# LEAK-1 aliased destructuring (2026-10-31)

COMPLETE docs=2 runtime=4/4 ast=4/4 edges=29/29 combined_exit=0 combined_findings=0 regressions=2/2 engine_docs=32 passed=True

Rule copies SHA-256 `470d5ed291209f5b308db74c412b9244b8b5b70c62843f00186b3325e9430e60`; Python bytes unchanged. Full provenance and limitations: `E:\code rabbit\Error book\plans to build\domain-3-verification\EXECUTION_MANIFEST.md`.


## 2026-10-31 — LEAK-1 Python async checkout

LEAK-1 Python adds direct await pool.acquire() checkout detection and awaited/synchronous pool.release(conn) suppression, retaining all eight legacy putconn patterns and adding sixteen release variants. Both rule copies SHA-256 6d4ba1f4bfd317d32aa6d4b7fbbe94476d7fd65464de51e14420099ca8dbf879; TypeScript document bytes unchanged. Physical gate: 32/32 edges, 4/4 mock runtimes, 4/4 paired AST scans, zero combined-clean findings over 25 inputs, Domain 1 (14 runtimes/133 scans), Domain 5 (24 runtimes/24 scans/9 edges), engine collision 2 broken-only findings, and CLI 115 tests passed. Extra native matrix: 30/30 expected counts. Driver identity/release-await contracts, inter-procedural ownership and exception safety remain unproven; synchronous release suppression and API mismatches can hide unsafe code.

The three new asyncpg-named controls are AST-only syntax controls: no asyncpg/aiopg installation, live database or driver-specific runtime test was executed. The four runtime fixtures still use in-memory legacy mocks. Synchronous pool.release(conn) suppression does not establish that release is synchronous for a particular driver. The two acquisition alternatives share all 24 finalizer alternatives: await acquire followed by putconn is suppressed even if that pairing is invalid for the provider (observed boundary exit 0, []). Context managers remain outside direct checkout matching (observed exit 0, []). Ownership, binding, cancellation and exception-safe completion are not proven; cleanup before release can throw. TypeScript alias/destructuring support and its known complex-destructuring limits are unchanged. One simple Python try/except/finally control suppresses (exit 0); corresponding wrong-pool and conditional-release controls each match once (exit 1); this does not certify all except forms.

Full exact commands, streams and source hashes: `E:\code rabbit\Error book\plans to build\domain-3-verification\EXECUTION_MANIFEST.md`. Supplementary evidence: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\leak1-asyncpg-2026-10-31`.


## 2026-10-31 — LEAK-1 typed checkout

LEAK-1 now detects explicitly typed TypeScript const/let/var await pool.connect() declarations and Python annotated pool.getconn()/await pool.acquire() assignments. All five new colon-containing patterns are single-quoted. Both YAML copies SHA-256 0a8fbac24a9a8a51a115be576461be2a6e8e957c8dec7f10aed5f718cb3f2002; existing untyped/destructuring acquisitions and all suppression bytes preserved. Physical gate: 36/36 edges, 4/4 mock runtimes, 4/4 paired AST scans; Domain 1 14 runtimes/133 scans; Domain 5 24 runtimes/24 scans/9 edges; combined clean exit 0 / [] over 25 inputs; engine collision two broken-only findings; CLI 115 tests passed. Supplementary typed matrix 92/92 expected counts and correct variable captures; two engine typed-checkout smoke scans each returned one finding / exit 1.

Typed controls and the 92-case matrix verify structural matching, not TypeScript type-checking or live database behavior. The four runtime fixtures remain in-memory legacy mocks; no asyncpg/aiopg or live driver runtime was exercised. Detection does not establish receiver/driver identity, inter-procedural ownership, cancellation safety or exception-safe completion. Existing suppression can accept a synchronous release for an asynchronous driver, a mismatched acquisition/release API, or cleanup before release that can throw. Context-manager forms remain outside direct checkout matching. Complex typed destructuring, type assertions/satisfies expressions and untested scope/binding forms are not certified by these checks.

Full commands, raw outputs and hashes: `E:\code rabbit\Error book\plans to build\domain-3-verification\EXECUTION_MANIFEST.md`. Supplementary evidence: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\leak1-typed-2026-10-31`.


## 2026-10-31 — LEAK-1 typed destructuring

LEAK-1 typed destructuring false positives fixed: six single-quoted const/let/var shorthand and aliased acquisition patterns precede generic typed declarations. Both YAML copies SHA-256 f6cc369215f6be5440bb54b3bec2f3335866e21fee0a4ec23915310f5b4adc8f; Python document and all existing suppression bytes unchanged (48 TypeScript, 24 Python alternatives). Gate exited 0: 40/40 edges, 4/4 mock runtimes, 4/4 paired AST scans; Domain 1 14 runtimes/133 scans and Domain 5 24 runtimes/24 scans/9 edges passed; combined clean exit 0 / [] over 25 inputs; engine CLI 115 tests passed. Native syntax matrix 600/600 expected counts; engine smoke returns only the two broken-control findings.

The new controls and matrix establish AST matching and captured variable names for single-property typed shorthand/aliased destructuring; they do not establish TypeScript type-checking, actual pool return shape, driver identity or live database behavior. All four runtimes still exercise existing in-memory legacy mocks. Defaulted, nested, multi-property, rest/computed/string-key destructuring and untested ownership/binding forms remain outside this verification. Existing inter-procedural, cancellation and exception-safety limits remain: cleanup before release can throw, and syntactic release suppression does not establish the correct driver API or whether release must be awaited. No universal false-positive rate or defect-rate target was measured.

Full commands and output: `E:\code rabbit\Error book\plans to build\domain-3-verification\EXECUTION_MANIFEST.md`; supplementary evidence: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\leak1-typed-destruct-2026-10-31`.


## 2026-10-31 — LEAK-1 tuple unpack and TypeScript assertions

LEAK-1 adds Python first-element tuple checkout patterns before generic assignments and all 12 TypeScript const/let/var as/satisfies checkout forms (with/without parentheses). The new assertion branch requires variable_declarator.name kind identifier to avoid reproducing whole-destructuring capture false positives. Both YAML copies SHA-256 9c23615aa40bc1c8854a91c032e8dc4861674f01e6a748f8597812b0f5f2be20; all old acquisition patterns and suppression bytes retained (48 TypeScript, 24 Python alternatives). Gate exit 0: 50/50 edges (8 requested plus 2 additional clean regression controls), 4/4 mock runtimes, 4/4 paired AST scans; Domain 1 14 runtimes/133 scans; Domain 5 24 runtimes/24 scans/9 edges; combined clean exit 0 / [] over 25 inputs; original engine collision two broken-only findings; CLI 115 tests passed. Supplementary target matrix 88/88 expected counts; engine smoke four broken-only findings.

The TypeScript assertion branch deliberately supports identifier declarations only. Across 48 supplemental wrapped-destructuring controls, all 24 clean and 24 broken examples were silent: this avoids the observed clean false positives while leaving broken assertion-wrapped destructuring as known false negatives. These excluded controls are not counted as successful leak detections in the 88-case target matrix. Python tuple matching assumes the first unpacked value is the connection; actual provider return shapes are not established. The new controls are AST-only; the four runtimes still use existing in-memory legacy mocks. Type-checking, live driver behavior, inter-procedural ownership, cancellation and guaranteed cleanup are not verified. Existing synchronous-release/API-mismatch suppression and cleanup-before-release exception limits remain; complex nested/defaulted/rest/multi-property patterns and other syntax combinations are not certified. No universal silence or defect-rate measurement is claimed.

Full commands, outputs and source hashes: `E:\code rabbit\Error book\plans to build\domain-3-verification\EXECUTION_MANIFEST.md`; supplemental evidence: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\leak1-tuples-assertions-2026-10-31`.


## 2026-10-31 — Independent LEAK-1 forensic audit

LEAK-1 forensic audit: NOT COMPLETE. Supplied gate 50/50 and CLI 115 tests pass; adversarial evidence demonstrates defaulted/nested clean false positives, 12 missed assertion-wrapped destructuring leaks, and missed TypeScript/Python cleanup-before-release mock outages. Literal schema/runbook instructions also differ from the operative catalog/compiler pipeline. Rule sources unchanged: 9c23615aa40bc1c8854a91c032e8dc4861674f01e6a748f8597812b0f5f2be20.

Full audit: `E:\code rabbit\Error book\plans to build\domain-3-verification\LEAK1_FORENSIC_AUDIT_2026-10-31.md`; exact ordered command records and input inventory: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\leak1-forensic-audit-2026-10-31`. No rule, verifier or original fixture source changes were made. The bounded factory gate remains green while the overall audit verdict is incomplete.


## 2026-11-01 — LEAK-1 specified Checkpoint 4 remediation

LEAK-1 specified Checkpoint 4 matrix remediated: 28/42 -> 42/42, including 12/12 wrapped destructuring detections and both defaulted/nested clean controls silent. Added 42 acquisition patterns with a local wrapped-capture guard and corrected nested-alias precedence; four counterexamples promoted through the actual cases list (54 total). Python document and all existing TypeScript suppression bytes unchanged. YAML copies SHA-256 f891122cb4ec61da67d7b929e7752e6c35123e0afb40a5936657d4252ce01b73. Final factory exit 0: 54/54 edges, 4/4 mock runtimes, 4/4 paired AST scans, zero combined findings over 25 clean inputs, both domain regressions, engine catalog 32. Supplementary matrix 168/168; actual CLI 42-file outcomes correct (26 findings), runtime-clean proof directory silent; explicit CLI suite 115 tests passed. Overall LEAK-1 is not locked: cleanup-before-release outages are still missed and mixed defaulted/nested assertion forms remain outside detection.

Only the specified unchanged 42-case matrix is fully resolved in this sprint. The preserved suppression still misses both runtime-backed cleanup-throws.ts/.py outages: runtime exit 1 / FATAL_POOL_EXHAUSTED, native scan exit 0 / []. The wrapped guard avoids introducing false positives but deliberately excludes compound defaulted/aliased-defaulted/nested destructuring combined with as; three corresponding broken controls remain exit 0 / []. No live driver, TypeScript type-checking, inter-procedural ownership, cancellation safety or exhaustive syntax/exception analysis was established. Existing schema/runbook drift is outside this patch. The supplied Domain 1/5 script paths under domain-3-verification do not exist (observed exit 2); the actual sibling-domain verifier paths passed with exit 0. These results do not justify an unrestricted official lock.

Full stdout/stderr, all per-file matrix results, source hashes, and intermediate failure records: `E:\code rabbit\Error book\plans to build\domain-3-verification\LEAK1_COMPOSITE_REMEDIATION_2026-11-01.md`; raw JSON/native artifacts: `E:\Codex Productless chat\2026-10-24\you-are-my-dedicated-partner-master\work\leak1-composite-remediation-2026-11-01`.


## 2026-11-01 — Domain 3 LEAK-2 implementation

LEAK-2 implemented and bounded-verified: two CRITICAL/RESOURCE_EXHAUSTION rule documents, four real-file fixtures, 4/4 required runtimes, 4/4 paired AST scans and 32/32 LEAK-2 edge controls. Integrated Domain 3: 8/8 runtimes, 8/8 scans, 86/86 edges including unchanged LEAK-1 54/54; combined clean exit 0 / [] over 67 inputs. Domain 1 (14 runtimes/133 scans), Domain 5 (24 runtimes/24 scans/9 edges), catalog 34 and CLI 115 tests pass. Additional callback/ownership permutations 204/204. BackgroundTask-only cleanup is flagged after a physical send-error counterexample; whole-response finally ownership or FileResponse is required. Mock transports and simulated two-descriptor capacity are explicit; legacy py-leak-003 also reports the broken Python acquisition. LEAK-1 YAML bytes remain f891122cb4ec61da67d7b929e7752e6c35123e0afb40a5936657d4252ce01b73.

These are real temporary file/descriptor tests with simulated Writable/ASGI response lifecycles and a two-descriptor model budget, not real OS EMFILE exhaustion or a live FastAPI/Starlette/socket integration. The Python fixture owns whole response execution and closes after errors; a route returning a deferred response must not close its file prematurely. Background-only cleanup was physically shown unsafe and its former quiet control was promoted to a positive detection. Queries remain syntactic: aliases/import identity, arbitrary helpers, reassignment, registration ordering/conditions, complex callback bodies, full path/cancellation analysis and socket constructors are not proved. The generic py-leak-003 overlap is recorded; no deduplication or whole-book zero-noise guarantee is claimed. LEAK-1 known semantic limits are outside this patch.

Full modified-path inventory, source hashes, exact commands, raw stdout/stderr and probe results: `E:\code rabbit\Error book\plans to build\domain-3-verification\LEAK2_IMPLEMENTATION_2026-11-01.md`. New state note: `E:\Obsidian memory\Antigravity memory\Antigravity memory\03_Progress\eisen-domain3-leak2-2026-11-01.md`.

## Codex bridge — 2026-11-21

- Source: `codex_bridge.py`; the four protected core files match Guardian snapshot `snap_20261121_140558.zip`.
- Obsidian inspected: index, current state, radical-truth protocol, ZeroNit engine and surgical packet specifications; output of the large index/state reads was truncated, so inspection was partial. State template and second-brain standard were also consulted. Other vault notes were not audited.
- Baseline: default environment 180 tests with one UTF-8 decode error; `PYTHONUTF8=1` rerun 180 tests passed, 145.466s.
- Live stateless review: one fixture finding, valid structured response including founder_view; verdict FALSE_POSITIVE because production impact not established.
- Live scratch heal: 1 -> 0 findings, patch applied, clean rescan. Node v24.20.0: CLEAN_POOL_REUSED, exit 0.
- MCP JSON-RPC initialize, tool listing and broken-fixture call succeeded; no registered-client integration test. Clean review skipped Codex; invalid target returned exit 2. Diff mode is unverified.
- Normal completed subprocesses cleaned temporary directories. Reconnection interrupted earlier runs and left three temp directories: `zeronit-codex-3_21cefc`, `zeronit-codex-fsxh_fnz`, `zeronit-context-56lq3eg_` under user TEMP; cleanup command rejected by automatic approval review.
- `--stateless` is context minimization, not a filesystem sandbox. Heal is an autonomous write and scan cleanliness is not proof of correctness. No commit, purge, or registered MCP server was performed.

## Bridge hardening sprint — 2026-11-21

Implemented in `E:\Website\Plans\Code Rabbit\codex_bridge.py`:
- Review diff context now carries `tracked_git_diff`, labeled `UNTRACKED_FILE_TEXT` previews, and explicit skip reasons. Git listing is NUL-delimited and scoped to target. UTF-8 previews skip binary/NUL data, invalid UTF-8, files over 256 KiB, symlink/junction entries and paths outside target; total untracked preview budget is 1 MiB. Tracked Git patch size is not capped.
- Scanner children receive `PYTHONUTF8=1` and `PYTHONIOENCODING=utf-8`, without changing the parent environment.
- Stateless prompt explicitly forbids tools and file exploration beyond supplied JSON; remains context minimization, without an OS read boundary.
- MCP metadata advertises non-destructive, closed-world local scanning, with readOnlyHint=false because compiler caches may be written. No approval policy overrides were used.

Commands and observed results (working directory `E:\Website\Plans\Code Rabbit`):
```powershell
python 'E:\Website\Plans\Python checker\guard.py' --root 'E:\Website\Plans\Code Rabbit' save 'bridge diff UTF8 MCP hardening'
# Saved snap_20261121_174738.zip, 358 files.
E:\Website\Python\python.exe audit\bridge-hardening\verify_local.py
# Unicode/spaces, scope, binary/size skipping, child UTF-8 environment: pass.
# All four protected files byte-identical to snapshot.
E:\Website\Python\python.exe audit\bridge-hardening\verify_live.py
# Created TEMP repo, committed clean tracked.ts, then wrote broken tracked.ts + untracked.ts.
# Runs exact bridge commands below. Review/heal receipts satisfy assertions.
E:\Website\Python\python.exe codex_bridge.py 'C:\Users\Shinra\AppData\Local\Temp\zeronit-bridge-sprint-5f_m9mlc' --mode review --diff --stateless
# exit 0, two findings, two schema-validated semantic responses; both change contents present.
E:\Website\Python\python.exe codex_bridge.py 'C:\Users\Shinra\AppData\Local\Temp\zeronit-bridge-sprint-5f_m9mlc' --mode heal --diff
# exit 0: initial_defects=2, patch_applied=true, post_scan_clean=true, re-scan_defect_count=0.
node --experimental-strip-types 'C:\Users\Shinra\AppData\Local\Temp\zeronit-bridge-sprint-5f_m9mlc\tracked.ts'
node --experimental-strip-types 'C:\Users\Shinra\AppData\Local\Temp\zeronit-bridge-sprint-5f_m9mlc\untracked.ts'
# Both exit 0: CLEAN_POOL_REUSED.
codex mcp add zeronit -- 'E:\Website\Python\python.exe' 'E:\Website\Plans\Code Rabbit\codex_bridge.py' --mode mcp
codex mcp list
codex mcp get zeronit --json
# Added global server; enabled=true, exact requested command/args confirmed.
$env:PYTHONUTF8='1'; E:\Website\Python\python.exe -m unittest discover -s tests
# Ran 180 tests in 130.870s, OK, exit 0.
```
Live MCP: prompt passed on stdin to `codex exec -s read-only --ephemeral --skip-git-repo-check -C <scratch> --json -o <absolute-receipt> -`, asking for exactly one zeronit_scan call on tracked.ts. First attempt failed with `MCP tool call requires approval, but approval policy is never`; after accurate tool annotations were added, retry recorded a real completed MCP call with error=null, clean=true, defectCount=0. Exact prompt, arguments and response are in `audit/bridge-hardening/mcp-live-retry-events.jsonl`; initial rejection is preserved separately. Registration and engine logs, raw review/heal output, local check scripts and runtime assertions are retained in `audit/bridge-hardening/`.

Cleanup: verified the resolved TEMP scratch directory before requesting recursive removal. Automatic approval review rejected the exact `Remove-Item -LiteralPath ... -Recurse -Force` action as `blocked by policy`, without further reason. Scratch remains at `C:\Users\Shinra\AppData\Local\Temp\zeronit-bridge-sprint-5f_m9mlc`. No deletion workaround attempted. Existing older interrupted-run temp artifacts were outside this sprint's cleanup scope.

Provenance: directly adapted the sprint requirements; implementation and verification scripts authored for this bridge. Annotation/approval behavior checked against official source: https://github.com/openai/codex/blob/main/codex-rs/core/src/mcp_tool_call.rs (requires_mcp_tool_approval). Obsidian index/current state/engine spec relevant excerpts and radical-truth opening were inspected; the entire vault and unrelated notes were not audited. No full application outage claim; model verdicts remain semantic judgments. No Task 4 engine repair, OS read jail, daemon, or commit performed. Guardian purge not performed because its shared rolling store contains other task snapshots.

2026-11-21: Bridge review and heal explicitly pin codex exec to --model gpt-6.1-terra and -c model_reasoning_effort="high". Mocked invocation checks passed for both sandbox modes; live broken-fixture stateless review succeeded with exit 0. Model selection is requested through CLI; actual backend identity/effort was not independently attested. Guardian snapshot snap_20261121_180100.zip. Engine suite was not rerun for this bridge-only argument change. [[zeronit-codex-bridge-2026-11-21]]

## Deep review shootout — 2026-11-21
See audit/bridge-shootout-2026-11-21/REPORT.md, SCORECARD.md and raw case directories. Targeted recall 0/2; clean silence 0/3; 180 engine tests pass; protected core files unchanged. Added opt-in --deep-review and JSONL tracing. One source-only run per state; extra allegations remain unadjudicated; FALSE_ALARM means clean-control non-silence.


## 2026-11-22 Task3 SQL recall and secure bridge follow-up
Evidence: E:\code rabbit\Error book\plans to build\task3-recall-and-bridge-fix\EXECUTION_MANIFEST.md. Supabase7->0 candidates (exit1->0),45 pairs,201 Guardian tests pass; protected core unchanged. Direct SQL rule sets unchanged on Directus/Cal.com; full-engine scans remain operational exit2. Redaction/fences tested; live semantic ordering detection and repaired-head silence remain unmet. See evidence manifest for raw/mocked distinctions and SHA-256 source inventory.

## 2026-11-22 — Full recovery scoped acceptance

Recovery scoped gates passed: 229 unittest tests, 229 pytest tests/394 subtests,45 rule pairs,26 parser audit files,59 stress cases; Directus/Cal.com full scopes complete below60MB; three live Codex outcomes pass.

directus-backend 13.808s/57.397248MB/exit1; directus-all 34.159s/57.221120MB/exit1; calcom-backend 34.110s/58.302464MB/exit1; calcom-all 44.929s/58.429440MB/exit1. Supabase base exit1/head0; Directus/Cal.com old/new raw SQL sets64/15 unchanged. Codex requests GPT-6.1-Terra/high. Raw live injection, AbstractionKit reviewed and repaired range outputs satisfy the target/silence contracts. Source-frozen Guardian sequence, exact argv/hashes, per-PID peaks, initial failures, vault read omissions and limits: `E:\code rabbit\Error book\plans to build\recovery-and-launch-readiness\EXECUTION_MANIFEST.md` (SHA256 sidecar).

This later recovery directive changed scanner.py, exception_verifier.py and frame_imports.py; compiler.py remains baseline-identical. Concurrent Gemini integration was preserved and unit-regressed; this recovery did not run its live verifier. Temporary cwd/context minimization is not an OS read jail. General precision/recall, arbitrary stdout-copy failure atomicity, Task3.2 manual push/App and Task4 filesystem bounds remain outside the verified result. No commit, push, deployment or daemon.

Cleanup gap: automatic approval review rejected removal of15 owned failed-run temporary config directories in the recovery evidence runtime_tmp folder as “blocked by policy,” with no further reason. They remain inventoried; no workaround was attempted.
