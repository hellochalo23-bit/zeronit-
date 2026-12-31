# Python `subprocess.Popen` PIPE + `.wait()` deadlock (`ca-6-subprocess-pipe-deadlock-python`)

`robotframework/robotframework` [issue #4173](https://github.com/robotframework/robotframework/issues/4173) / [commit `f2f2f99`](https://github.com/robotframework/robotframework/commit/f2f2f99ad43825162109ae83e7e6886bcdfa60ba) exposes a textbook Python subprocess deadlock: calling `proc.wait()` while `stdout` or `stderr` may be connected to `subprocess.PIPE` hangs indefinitely once the child writes more than the OS pipe buffer (~4â€“64 KB). Reading the streams after `.wait()` cannot break the deadlock.

This new Domain 1 rule (`rules/domain-1-concurrency/ca-6-subprocess-pipe-deadlock.yaml`, category `DEADLOCK`, severity `HIGH`) adds a bounded Python AST + `symtable` proof stage (`src/cli/subprocess_pipe_deadlock.py`, prefiltered by `subprocess_pipe_candidates` in `src/cli/source_guards.py` and wired into `src/cli/scanner.py`). Raw native rule matches are dropped by the scanner; only verified ownership findings are emitted. No existing rule mechanism fit (`leak-4-stream-backpressure-python` covers unbounded `asyncio.Queue`/`Queue`, `ca3-event-loop-blocking-python` covers blocking calls inside `async def`, `logic-4-python` covers mutation during iteration). Certified rule count becomes **60** (**80** total with 20 learned rules).

## Detection contract

1. **Form A (same-function ownership)**: genuine stdlib `subprocess.Popen` and `subprocess.PIPE` (including `import subprocess as sp`, `from subprocess import Popen, PIPE`, aliases, and local dict unpacking `**cfg`) followed by `.wait()` (or non-reassigned alias `.wait()`) without calling `communicate()`, draining all potentially-`PIPE` streams before `.wait()`, or concurrent draining.
2. **Form B (bounded same-class ownership)**: one method constructs `Popen(..., **conf.prop)` or explicit `stdout`/`stderr` (tracing same-module config class properties/helpers up to bounded depth 10 for `PIPE`) and stores the handle in a `self.<container>` attribute, dict key/value, or registration call; another method in the same class retrieves or accepts that handle from the container and calls `.wait()` without prior/concurrent draining or `communicate()`. Post-wait draining (e.g. `close_streams()` after `process.wait()`) still flags at the `.wait()` call site.

Zero application-specific names, paths, or commit hashes appear in detection logic.

## Quiet controls and explicit `incomplete` boundaries

- **Quiet**: `communicate()`, file/`DEVNULL`/`None`/`stderr=STDOUT` (with non-`PIPE` `stdout`) redirection, pre-wait draining/closing of every potentially-`PIPE` stream, concurrent draining (`threading.Thread`, `ThreadPoolExecutor`, `select`, `selectors`), `try`/`except TimeoutExpired` calling `communicate()` (when `timeout=` is passed), `subprocess.run(...)`, receiver reassigned to an unrelated object, local custom `Popen`/`PIPE`, unrelated `.wait()` methods (`Event.wait()`), and ambiguous non-`Popen` ownership.
- **Explicit `incomplete`** (retaining independent findings): unknown external `subprocess`/`Popen`/`PIPE` imports, lexical shadowing of `subprocess`/`Popen`/`PIPE` in enclosing scopes, wildcard imports, dynamic environments (`eval`, `exec`, `globals`, `locals`, `__import__`, `sys.modules`, `importlib.import_module`), visible mutation of `subprocess.Popen`/`PIPE`/`STDOUT`/`DEVNULL`, source size exceeding `MAX_SOURCE`, deadline expiry, or source modified during verification.

## Guidance & limits

Manual guidance recommends replacing `.wait()` with `.communicate()` (guarding against externally closed `PIPE` streams per CPython #131064) or draining all potentially-`PIPE` streams concurrently / redirecting away from `PIPE`. No automatic rewrite is supplied. Inter-file/inter-module `Popen` ownership, arbitrary dynamic `**kwargs` passed across functions, and full Robot Framework CLI acceptance-suite execution are outside this bounded proof.

## Evidence

Exact `robotframework/robotframework` [parent `0d26309`](https://github.com/robotframework/robotframework/tree/0d26309b993aecf2e18dd7e7768fdcfee7949ca9) and [repair `f2f2f99`](https://github.com/robotframework/robotframework/commit/f2f2f99ad43825162109ae83e7e6886bcdfa60ba) (`src/robot/libraries/Process.py`, Apache-2.0, LF-normalized in `tests/fixtures/subprocess_pipe_deadlock/`):
- Actual unmodified `robot.libraries.Process` runtime replay (Python 3.12.10, owned-process-tree cleanup): parent hangs 3/3 on large stdout+stderr (1,507,328 bytes each) and 3/3 on large stdout only; repair completes 3/3 with exact byte lengths and `rc=0`; small, file-redirect, `DEVNULL`, and closed-one-pipe controls pass both.
- Ordinary ZeroNit CLI on unmodified `Process_parent.py`: `1` finding (`ca-6-subprocess-pipe-deadlock-python`, `same-class-popen-wait`, line 527 `process.wait()`, `skippedFiles: []`, `errorMessage: null`). On `Process_repair.py`: `clean: true`, `defectCount: 0`. Baseline `4487e102` and `5042628` both missed `Process_parent.py` (`clean: true, defectCount: 0`).

## Drain proof correction

Drain protection is checked against execution paths reaching the wait, not just source order. Unreachable or conditional `communicate()` calls do not certify an unconditional wait. A bounded `read`, single `readline`, `read1`, or early-break iteration does not prove EOF. Full `read`/`readlines` and closing a stream remain recognized, along with bounded complete EOF-loop idioms.

Concurrent protection is tracked separately for each piped stream. A direct reader thread must be started before waiting; constructing a thread is insufficient. `Thread` and `ThreadPoolExecutor` constructors must resolve to genuine, unshadowed, unmodified stdlib bindings (`threading.Thread` / `concurrent.futures.ThreadPoolExecutor`, including supported aliases); constructor spelling alone never certifies draining. A submitted direct complete reader is recognized. Selector registration alone is insufficient: the recognized loop must consume data through EOF. Arbitrary helper callbacks and other loop shapes are outside this bounded recognizer; this is not a general control-flow or thread-liveness analysis.

`try ... except TimeoutExpired: proc.communicate()` establishes protection only when `.wait(...)` passes a proven finite non-negative numeric literal timeout (`int`/`float`, excluding `bool`, `None`, non-finite values, conflicting positional/keyword forms, `**kwargs`, and unresolved dynamic expressions). Resource aliases (`q = p`) and instance attributes (`self.p`) are tracked per binding so rebinding one variable preserves surviving aliases and draining `self.p` recognizes statement order, intervening reassignment, and exact process identity without suppressing unrelated handles.
