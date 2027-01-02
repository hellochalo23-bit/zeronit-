# Python `re` Positional Flags (`logic-7-re-positional-flags-python`)

## Mechanism
In Python's standard library `re` module:
- `re.sub(pattern, repl, string, count=0, flags=0)` — 4th positional argument (index 3) is `count`, not `flags`.
- `re.subn(pattern, repl, string, count=0, flags=0)` — 4th positional argument (index 3) is `count`, not `flags`.
- `re.split(pattern, string, maxsplit=0, flags=0)` — 3rd positional argument (index 2) is `maxsplit`, not `flags`.

Passing a `re.RegexFlag` (e.g. `re.ASCII`, `re.IGNORECASE`, `re.MULTILINE`, or a bitwise combination) in that positional slot silently passes the flag's integer bitmask as `count` or `maxsplit` while running with `flags=0`, corrupting string/identifier output and truncating replacements/splits.

## Upstream Evidence
- Repository: `pallets/click` (BSD-3-Clause)
- Accepted repair: PR #2581 (`22b9b1ce7945518fa7838321d991f5e766bceb32`, parent `bb6a8727aa4aab62e5a388b15c4443fedf422622`)
- Path: `src/click/shell_completion.py` line 233 (`re.sub(r"\W*", "", ..., re.ASCII)` -> `flags=re.ASCII`).

## Scope & Reporting Contract
- Native `ast-grep` matches for `logic-7-re-positional-flags-python` are dropped by the scanner and replaced by `src/cli/re_positional_flags.py` (Python AST + `symtable` proof).
- Supported: stdlib `re` module/aliases, direct `from re import sub/subn/split`, direct flag imports/aliases, `RegexFlag` attributes, bitwise flag combinations, bounded immutable flag aliases, and zero-initialized `|=` flag accumulators.
- Clean controls: keyword `flags=`, correct 5th/4th positional `flags`, plain integer/variable `count`/`maxsplit`, compiled pattern methods, shadowed bindings, non-`re` receivers, `TYPE_CHECKING`, and unreachable constant-false branches.
- Explicit incomplete (`exit 2`, preserving independent findings): dynamic environment hazards (`exec`/`eval`/`globals`/`locals`/`vars`/`__import__`/`importlib`/`setattr(re, ...)`/`sys.modules` mutation), wildcard imports affecting candidate names, visible `re` module attribute mutations, ambiguous conditional rebindings, star-unpacked calls with visible `re` flags, and source/parse/budget/timeout failures.

## Closure corrections

Known zero-valued flag expressions (`re.NOFLAG`, `re.I ^ re.I`, `re.I & re.M`, and proven zero aliases/accumulators) stay quiet: they are equivalent to the ordinary zero count/maxsplit and establish no outage. The original independent `NOFLAG` positive expectation was corrected with runtime-equivalence evidence; its nonzero `NOFLAG | I` variant remains a positive control. This is an explicit correction of the initial contract, not a hidden suppression.

Call targets and argument values are captured in Python evaluation order, including assignment-expression effects. Boolean short circuits exclude unreachable calls and merge conditional writes. Explicit global names bypass enclosing function locals; global/nonlocal expression and binding mutations invalidate affected identity proofs. Timeout or source drift cannot promote provisional findings whose full-file provider proof has not completed. Independent findings remain retained when their source is stable. If a file changes during the combined regex/subprocess proof passes, all findings for that file are invalidated and later passes are skipped; verified findings from other files survive.

A deferred function cannot inherit a definitive nonzero-mask proof from historical global values when the final global is zero; reassigned global histories stay explicitly incomplete. Immutable zero globals remain clean. Conditional aliases mixing zero-valued flag and integer provenance are outside the homogeneous flag subset and report incomplete rather than a verified outage.
