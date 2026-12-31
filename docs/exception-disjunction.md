# Builtin exception disjunction extension

The accepted [PostWizardX3 repair](https://github.com/Urbine/PostWizardX3/commit/337a238fd8430774cebf907b728c3392e3469461) changes `except (ValueError or IndexError)` to an exception tuple in a category menu. With ordinary builtin classes, the disjunction selects ValueError only. An out-of-range numeric selection raises IndexError and bypasses the intended fallback.

The pinned four-line parent/repair statements in `tests/fixtures/exception_disjunction/` retain the actual operation and fallback, with indentation removed. The replay supplies neutral local category names and inputs; no application modules, publishing workflow or network calls execute. Ten runtime cases demonstrate two original escapes, two repaired fallbacks and six stable valid-selection/text controls. This does not establish a reported production incident or whole-application test result.

Existing `logic-5-python` is reused for the same mechanism. Its original ValueError/TypeError matching remains unchanged. The added ValueError/IndexError pair accepts either order and parentheses. Native try/except matches are candidates; Python AST parity and lexical symbol-table proof must establish ordinary builtin identity. Only a sole ordinary handler in module/function scope is admitted. A target pair among multiple handlers or in a class body is explicitly incomplete, retaining other verified findings. Other pairs and duplicate classes are outside the extension.

Lexical shadowing/rebinding, namespace replacement/exposure, visible builtin mutation, wildcard imports and dynamic namespace access make provider identity unverified. No new-pair finding is certified in that case; the scan is incomplete. An unrelated sibling function's local parameter does not shadow the genuine handler. Correct tuples stay quiet. The proof does not execute scanned code or certify external monkey patches, arbitrary call effects or whole-program reachability.

New-pair metadata uses stage `python-exception-disjunction` and mechanism `boolean-exception-class-selection`. Diagnostics recommend a manual tuple repair for the actual pair, preserving the handler body and control policy. No automatic rewrite, new rule ID, dependency or resource setting change is included.

Neon authored an independent 379-line black-box suite, reporting 28 expected failures on the unchanged baseline. Integration corrected one fixture labeled global mutation to include an actual assignment; its assertions remain unchanged and the original is preserved. A read-only global declaration is a separate positive control. Both CI workflows execute both modules. Final full suite/compiler/hosted validation follows independent integration.

Early review found namespace alias and deadline gaps; focused regression checks cover namespace exposure and module registries, preallocation deadline rejection, failed-construction caching and preservation of other verified findings in the same file.

The full pinned upstream source also contains an unrelated existing static command-use lead. Targeted extension results are one new-pair finding on the parent and zero on its repair; both full-module CLI runs retain that separate lead and exit 1. The isolated menu repair is complete and quiet.
