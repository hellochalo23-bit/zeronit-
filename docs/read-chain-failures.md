# Discarded Node file-read chains

CA-4 additionally checks a bare `readFile(...).then(onFulfilled);` statement
using genuine `fs/promises.readFile` or `fs.promises.readFile` imports.
The derived promise has no failure owner. A catch inside `onFulfilled` cannot
handle a rejected read, because that callback only runs after a successful read.
A synchronous try/catch does not own the later rejection either.

The verifier checks import bindings, writes/escapes, dynamic and ambiguous
identities, and read-only project configuration. An unsupported provider context
produces an incomplete scan with the candidate's line, rather than a clean
result or a verified accusation. Existing verified findings remain available.
Namespace uses beyond direct calls of the supported reader, conditionals/loops
around the read within its lexical function and prior abrupt completion remain
explicitly unverified. These are bounds on this stage's proof.

Give the whole chain a failure owner and preserve the application's success and
failure contracts. An error handler must own any further promises it starts.
No automatic rewrite is provided. Returned, awaited, assigned, joined, void,
subsequently caught and two-argument `then` forms are outside this stage;
their exclusion does not establish that they are safe. Other filesystem APIs,
CommonJS, computed properties and arbitrary promise producers remain outside
this bounded TypeScript extension.

The motivating case is the recorder interceptor in local pinned
`microsoft/playwright` revision `cfe490d941f992655948eee8fd4fd94e1c4234bf`,
`packages/playwright-core/src/server/recorder/recorderApp.ts:101`.
An unchanged extracted callback, with local route/path/MIME test doubles and
real Node filesystem I/O, terminates under strict rejection policy when a local
asset is missing. An outer catch repairs the extracted callback; success
controls preserve status, headers and base64 payload. This is local fault
injection. The subsequent full application verification builds the pinned
upstream checkout with its own build script, launches matching Chromium and
opens the actual Inspector. Moving its generated recorder index.html aside
produces fatal ENOENT/unhandledRejection in three original-build runs. An outer
catch, rebuilt through the same build, reports ENOENT and settles the route
with status 404 in three repaired runs. Six success controls preserve the exact
asset hash, HTML content type and rendered Inspector DOM. Test observation hooks
and a real CDP connection expose the recorder; no route/path/MIME doubles are
used in these application controls. This is local artifact fault injection,
not an observed customer outage. Original source, asset and build are restored.

The read-chain stage admits this recorder's Node build through a bounded profile
in `src/cli/node_build_profile.py`. Nine normalized SHA256 pins cover the reviewed
build defaults/plugins, vendored mapping, compiler config, dependency declaration
and lock, package/entry and build support files. The build uses Node/CJS esbuild
defaults, preserves the genuine fs built-in and bundles this server source.
Admission requires the exact recorder source path and root tsconfig, plus the
existing ancestor browser/PnP/loader and positive/negative configuration receipts.
Changed or missing contract inputs and other bundlers remain explicitly
unverified. Receipts are rechecked byte-for-byte before publishing a finding.
The scanner does not execute the build or dependencies. This profile models the
standard pinned build with unmodified dependencies, not arbitrary build commands,
runtime hooks, dependency patching or cross-module mutation. It is opt-in for
this read-chain stage; the async-helper provider contract is unchanged.

The normal CLI now returns one verified CA-4 finding at line 101 on the actual
upstream recorder, and zero on its repair, with no skipped files. Synthetic
profile tests exercise admission/refusal and mutation checks using substituted
contract hashes; they do not substitute for the separately run real application.

To replay the application controls, prepare a disposable clean worktree at
`cfe490d941f992655948eee8fd4fd94e1c4234bf`, install its pinned dependencies
(`npm ci --ignore-scripts`) and matching Chromium, then run:

```powershell
python scripts/verify_recorder_application.py --checkout <playwright-worktree> --out <external-evidence-directory>
```

The opt-in replay runs upstream builds and 12 actual browser controls. It uses a
separate 1.8GB Windows process-tree allowance for the external application; scanner
resource limits are unchanged. It requires Node 24.20.0 and the pinned LF source.
Logs/receipts and an original source recovery copy are retained under `--out`.
No background watcher is started. The lightweight paired scanner/runtime/profile
regressions run in both hosted Windows and Linux workflows. The full upstream
application build is a local opt-in gate, not part of hosted scanner CI.

Earlier controlled three-version full-target scans retained identical Cal.com
34/Directus 15 findings. Their comparison does not establish the cause of the
historical longer scans; that cause remains unknown.

Run `python -B -m unittest tests.test_read_chain_failures -v` for the permanent
paired failure/repair, real-I/O, identity, configuration and partial-report
controls. The existing 78 catalog fixture pairs remain unchanged.
