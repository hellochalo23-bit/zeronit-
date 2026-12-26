"""Actual caller/helper listener cleanup across normal and abrupt exits."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from src.cli.scanner import ZeroNitScanner

FIXTURES = Path(__file__).parent / "fixtures" / "listener_exceptions"
RULE = "leak-3-event-listener-leak-typescript"
BROKEN = (FIXTURES / "P02-broken.ts").read_text(encoding="utf8")
PREFIX = BROKEN[: BROKEN.index("export async function runStepWorkflow")]


def program(body):
    return (
        PREFIX
        + """export async function runStepWorkflow(
  bus: EventEmitter, sink: string[], shouldFail: boolean,
  work: () => Promise<void>
): Promise<unknown> {
  const unsubscribe = subscribeStepUpdates(bus, sink);
"""
        + body
        + "\n}\n"
    )


class ListenerExceptions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanner = ZeroNitScanner(scope="all")

    def hits(self, source):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "source.ts"
            path.write_text(source, encoding="utf8")
            result = self.scanner.scan_paths([path])
            self.assertFalse(result.has_error, result.error_message)
            return [m for m in result.matches if m.rule_id == RULE]

    def test_verified_throw_bypasses_the_returned_disposer(self):
        hits = self.hits((FIXTURES / "P02-broken.ts").read_text(encoding="utf8"))
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].match_data["range"]["start"]["line"] + 1, 24)
        self.assertIn("caller can leave at line", hits[0].diagnostic_packet)
        self.assertIn("finally", hits[0].diagnostic_packet)

    def test_finally_runs_the_disposer_on_both_paths(self):
        self.assertEqual(
            self.hits((FIXTURES / "P02-clean.ts").read_text(encoding="utf8")), []
        )

    def test_concrete_early_exits_and_fallthrough_remain_visible(self):
        cases = {
            "early return": "if (shouldFail) return sink;\nunsubscribe();\nreturn sink;",
            "early throw": 'if (shouldFail) throw new Error("FAIL");\nunsubscribe();',
            "always throw": 'throw new Error("FAIL");\nunsubscribe();',
            "fallthrough": "if (shouldFail) unsubscribe();",
            "cleanup after return": "return sink;\nunsubscribe();",
            "catch returns without cleanup": 'try { throw new Error("FAIL"); } catch (error) { return sink; }\nunsubscribe();',
            "catch rethrows": 'try { throw new Error("FAIL"); } catch (error) { throw error; }\nunsubscribe();',
            "finally throws before cleanup": 'try { return sink; } finally { throw new Error("CLEANUP_FAILED"); unsubscribe(); }',
            "finally returns before cleanup": 'try { throw new Error("FAIL"); } finally { return sink; unsubscribe(); }',
            "conditional finally": 'try { if (shouldFail) throw new Error("FAIL"); } finally { if (!shouldFail) unsubscribe(); }',
            "pending transfer cancelled": 'try { if (shouldFail) return unsubscribe; } finally { if (shouldFail) throw new Error("FAIL"); }\nunsubscribe();',
        }
        for label, body in cases.items():
            with self.subTest(label=label):
                hits = self.hits(program(body))
                self.assertEqual(len(hits), 1)
                self.assertEqual(
                    hits[0].match_data["verification"]["stage"],
                    "same-file-listener-exception",
                )

    def test_cleanup_on_every_reachable_path_is_silent(self):
        cases = {
            "finally": 'try { if (shouldFail) throw new Error("FAIL"); return sink; } finally { unsubscribe(); }',
            "nested finally": 'try { try { throw new Error("FAIL"); } finally { unsubscribe(); } } finally {}',
            "catch cleanup": 'try { throw new Error("FAIL"); } catch (error) { unsubscribe(); return sink; }',
            "catch then normal cleanup": 'try { if (shouldFail) throw new Error("FAIL"); } catch {}\nunsubscribe(); return sink;',
            "cleanup before rethrow": 'try { throw new Error("FAIL"); } catch (error) { unsubscribe(); throw error; }',
            "cleanup before finally throw": 'try { return sink; } finally { unsubscribe(); throw new Error("FAIL"); }',
            "both branches clean": "if (shouldFail) { unsubscribe(); return sink; } else { unsubscribe(); return sink; }",
            "false branch unreachable": 'if (false) throw new Error("UNREACHABLE"); unsubscribe();',
            "true branch avoids unreachable throw": 'if (true) { unsubscribe(); return sink; } else { throw new Error("UNREACHABLE"); }',
            "same condition correlation": 'if (shouldFail) unsubscribe();\nif (shouldFail) throw new Error("FAIL");\nunsubscribe();',
            "ownership returned": "if (shouldFail) return unsubscribe;\nunsubscribe(); return sink;",
            "external uncertainty is not a verified exit": "try { await work(); } catch (error) { return sink; }\nunsubscribe();",
        }
        for label, body in cases.items():
            with self.subTest(label=label):
                self.assertEqual(self.hits(program(body)), [])

    def test_helper_and_provider_identity_are_not_guessed(self):
        variants = {
            "custom provider": BROKEN.replace('"node:events"', '"custom-events"'),
            "untyped emitter": BROKEN.replace("bus: EventEmitter", "bus: any"),
            "helper shadowed": BROKEN.replace(
                "shouldFail: boolean", "subscribeStepUpdates: any, shouldFail: boolean"
            ),
            "receipt shadowed": program(
                'try { throw new Error("FAIL"); } catch (unsubscribe) { unsubscribe(); }'
            ),
            "receipt escape": program(
                'externalOwner(unsubscribe); if (shouldFail) throw new Error("FAIL"); unsubscribe();'
            ),
            "receipt reassigned": program(
                'unsubscribe = replacement; if (shouldFail) throw new Error("FAIL"); unsubscribe();'
            ),
            "helper flag false": BROKEN.replace(
                "let active = true", "let active = false"
            ),
            "wrong event in disposer": BROKEN.replace(
                'bus.off("step", onStep)', 'bus.off("other", onStep)'
            ),
            "wrong handler in disposer": BROKEN.replace(
                'bus.off("step", onStep)', 'bus.off("step", other)'
            ),
            "flag escaped into handler": BROKEN.replace(
                "sink.push(String(step));", "active = false; sink.push(String(step));"
            ),
            "complex condition unproved": program(
                'if (predicate()) throw new Error("FAIL"); unsubscribe();'
            ),
            "condition reassigned": program(
                'shouldFail = false; if (shouldFail) throw new Error("FAIL"); unsubscribe();'
            ),
            "helper globally reassigned": BROKEN
            + "\nsubscribeStepUpdates = replacement;",
            "opaque call may own supplied emitter": program(
                'externalOwner(bus); if (shouldFail) throw new Error("FAIL"); unsubscribe();'
            ),
            "opaque call may mutate shared state": program(
                'await work(); if (shouldFail) throw new Error("FAIL"); unsubscribe();'
            ),
            "opaque handler effect": BROKEN.replace(
                "sink.push(String(step));", "externalCallback();"
            ),
            "constructor effect in handler": BROKEN.replace(
                "sink.push(String(step));",
                "new ExternalEffect(); sink.push(String(step));",
            ),
            "getter in append value": BROKEN.replace(
                "sink.push(String(step));", "sink.push(external.value);"
            ),
            "getter in conversion": BROKEN.replace(
                "sink.push(String(step));", "sink.push(String(external.value));"
            ),
            "replaced Promise resolve": program(
                'await Promise.resolve(); if (shouldFail) throw new Error("FAIL"); unsubscribe();'
            )
            + "\nPromise.resolve = replacement;",
            "visible Node subclass": BROKEN
            + "\nclass CustomBus extends EventEmitter { on(...args) { return this; } }",
            "async disposer factory": BROKEN.replace(
                "export function subscribeStepUpdates",
                "export async function subscribeStepUpdates",
            ),
            "escaped receipt": BROKEN.replace("unsubscribe", r"unsubscr\u0069be"),
        }
        for label, source in variants.items():
            with self.subTest(label=label):
                self.assertEqual(self.hits(source), [])

    def test_named_import_alias_comments_and_normalized_sources(self):
        cases = [
            BROKEN.replace("EventEmitter }", "EventEmitter as Hub }").replace(
                ": EventEmitter", ": Hub"
            ),
            BROKEN.replace("unsubscribe();", "unsubscribe /*same disposer*/ ();"),
            "\ufeff" + BROKEN,
            BROKEN + '\nconst parsed = load<typeof import("pkg")>();',
        ]
        for source in cases:
            with self.subTest(source=source[:70]):
                self.assertEqual(len(self.hits(source)), 1)

    def test_boolean_correlations_do_not_hide_the_opposite_failure(self):
        source = program(
            'if (!shouldFail) unsubscribe();\nif (shouldFail) throw new Error("FAIL");\nunsubscribe();'
        )
        hits = self.hits(source)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].match_data["verification"]["exitKind"], "throw")

    def test_path_budget_failure_is_incomplete_and_keeps_other_findings(self):
        from src.cli import listener_flow

        source = (
            program('if (shouldFail) throw new Error("FAIL"); unsubscribe();')
            + '\nknex.raw("SELECT " + input);'
        )
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(listener_flow, "MAX_PATHS", 1),
        ):
            path = Path(tmp) / "source.ts"
            path.write_text(source, encoding="utf8")
            result = self.scanner.scan_paths([path])
            self.assertEqual(result.exit_code, 2)
            self.assertIn("path budget exceeded", result.error_message)
            self.assertTrue(any(m.rule_id.startswith("sec-1-") for m in result.matches))

    def test_known_local_throwing_call_preserves_sync_and_async_semantics(self):
        for prefix, await_keyword, expected in [
            ("function", "", 1),
            ("async function", "await ", 1),
            ("async function", "", 0),
        ]:
            source = program(
                "if (shouldFail) " + await_keyword + "failStep(); unsubscribe();"
            )
            source += "\n" + prefix + ' failStep() { throw new Error("LOCAL_FAIL"); }'
            with self.subTest(prefix=prefix, await_keyword=await_keyword):
                self.assertEqual(len(self.hits(source)), expected)

    def test_future_disposer_transfer_is_not_early_cleanup(self):
        source = program(
            'try { return unsubscribe; } finally { if (shouldFail) throw new Error("FAIL"); }\nunsubscribe();'
        )
        self.assertEqual(len(self.hits(source)), 1)

    def test_no_finite_lifetime_is_inferred_from_an_unused_nested_callback(self):
        for body in [
            'if (false) { const later = () => unsubscribe(); }\nthrow new Error("FAIL");',
            'throw new Error("FAIL");\nfunction later() { unsubscribe(); }',
            'throw new Error("FAIL");\nconst later = { close() { unsubscribe(); } };',
        ]:
            with self.subTest(body=body):
                self.assertEqual(self.hits(program(body)), [])

    def test_depth_budget_failure_is_explicit(self):
        from src.cli import listener_flow

        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(listener_flow, "MAX_DEPTH", 1),
        ):
            path = Path(tmp) / "source.ts"
            path.write_text(
                program('if (shouldFail) throw new Error("FAIL"); unsubscribe();'),
                encoding="utf8",
            )
            result = self.scanner.scan_paths([path])
            self.assertEqual(result.exit_code, 2)
            self.assertIn("depth budget exceeded", result.error_message)
