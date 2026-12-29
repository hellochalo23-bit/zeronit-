# Unowned child-process startup errors

Playwright revision `cfe490d941f992655948eee8fd4fd94e1c4234bf` discards the
ChildProcess returned by `spawn` in `packages/playwright-core/src/tools/mcp/cdpRelay.ts:183`.
With extension mode and an explicit stale local browser executable path, the
actual built MCP stdio application initializes, then crashes on the first
`browser_tabs` call with an unhandled ChildProcess `error` / `ENOENT`. Awaiting
the containing async method does not observe that later event. Node documents
this [startup error event](https://nodejs.org/api/child_process.html#event-error).

The original current scanner returned complete clean output with zero findings.
The failure was reproduced through the installed standard MCP SDK and actual
application entry, before detector work. No private relay call, service double,
global exception interception, malicious input or remote target was used.
This is a local configuration-failure reproduction, not an observed customer
outage or a deployed upstream repair.

The repair retains the child, immediately bridges its `error` event to rejection
and `spawn` event to resolution, and awaits startup. The existing extension
factory reports the rejected startup and closes the relay. Original failure
controls crash three times; repaired controls return an MCP `isError` response
containing ENOENT three times and remain available for `tools/list`.
Upstream's own `navigate with extension` test passes against both original and
repaired builds with genuine Chromium and the built extension. Executable, URL
arguments, detached, windowsHide, shell and stdio options are preserved.

## Detection contract

`logic-6-unowned-child-spawn-typescript` is a distinct FATAL_CRASH family. It
covers a bare expression statement calling imported genuine Node
`child_process.spawn`, including direct aliases and supported default/namespace
imports. Its native matcher is a candidate query; raw candidates are removed
before reporting. The independent AST stage verifies import binding, provider
use/escape, statement ownership and execution context before publishing a
finding. Synchronous try/catch does not own the later child error.

Shadowing, mutation, provider escape, escaped identifiers, dynamic identity,
conditional/loop execution, earlier abrupt completion, ambiguous type/value or
namespace/loop binding and visibly changed global error/prototype policy are
explicitly incomplete. Unsupported executable expressions, obvious invalid
command literals and unknown provider/config/loader contexts are incomplete.
Execution with valid Node argument contracts and an actual startup failure are
runtime conditions; arbitrary argument typing and external process-global or
ChildProcess prototype patches are not certified.

Returned, assigned, awaited, chained and void expressions are outside the
added proof. Their silence does not certify error handling or process lifetime.
Guidance is manual: preserve startup and successful behavior, give the caller
a completed failure outcome, and keep ownership of later errors. A no-op error
listener can avoid a crash while leaving startup waiting forever. No automatic
replacement is supplied.

The MCP path has a purpose-specific Node/CJS build profile: the nine existing
reviewed build/package/config/lock/mapping pins plus three MCP entry pins. It
does not widen the recorder profile or generically admit bundlers. Missing or
changed inputs, nearer configs, browser/PnP mappings and loader/search settings
remain unverified; positive and negative receipts are rechecked. The scanner
never executes dependencies or builds. Dependencies and scanner resource
settings are unchanged; the catalog gains one ID, for 79 total.

## Reproduction and verification

Prepare a disposable clean pinned checkout with `npm ci --ignore-scripts`, the
matching Chromium and built extension dependencies. With Node24.20.0:

```powershell
python scripts/verify_mcp_spawn_application.py --checkout <playwright-worktree> --out <new-external-directory>
```

The opt-in replay runs both real upstream builds, six MCP failure controls,
both upstream browser/extension success tests and original/repair normal CLI
controls. It restores original source and the exact prior core bundle even on
failure, retaining recovery files and receipts under `--out`. External
application commands use a separate 1.8GB Windows process-tree allowance;
scanner limits are unchanged. It starts no watcher and must run alone against
that checkout. Full application replay is local; hosted Windows/Linux run
lightweight scanner, real Node I/O and build-profile regression controls.

Run `python -B -m unittest tests.test_child_spawn_failures tests.test_node_build_profile -v`
for paired recognition, genuine Node error/rejection behavior, the preserved
licensed upstream method, >200KB normal CLI admission, binding/configuration
boundaries, source/receipt mutation, partial finding retention and manual
guidance. Synthetic build-profile tests substitute only reviewed pin hashes;
they are separate from the actual-build evidence.

The test fixture README identifies the exact upstream source and license.
The application harness uses the installed standard SDK without service
substitution. The detector, bounded provider integration, controls and replay
orchestration were authored for this change. See
`docs/evidence/child-spawn-application.json` for the recorded application result.
