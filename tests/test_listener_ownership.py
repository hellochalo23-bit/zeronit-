"""Shared Node emitters require a concrete per-caller teardown owner."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import subprocess

from src.cli.scanner import ZeroNitScanner

FIXTURES = Path(__file__).parent / "fixtures" / "listener_ownership"
RULE = "leak-3-event-listener-leak-typescript"
BROKEN = (FIXTURES / "discarded.ts").read_text(encoding="utf8")


class ListenerOwnership(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanner = ZeroNitScanner(scope="all")

    def scan(self, source):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "source.ts"
            path.write_text(source, encoding="utf8")
            result = self.scanner.scan_paths([path])
            self.assertFalse(result.has_error, result.error_message)
            return [m for m in result.matches if m.rule_id == RULE]

    def test_discarded_disposer_is_detected_at_its_caller(self):
        hits = self.scan(BROKEN)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].match_data["range"]["start"]["line"], 12)

    def test_caller_and_helper_owners_are_silent(self):
        for name in ("caller-owned.ts", "helper-owned.ts"):
            with self.subTest(name=name):
                self.assertEqual(
                    self.scan((FIXTURES / name).read_text(encoding="utf8")), []
                )

    def test_two_bad_callers_are_reported_separately_from_a_safe_caller(self):
        safe = (FIXTURES / "caller-owned.ts").read_text(encoding="utf8")
        caller = safe[safe.index("export function serve") :].replace(
            "serve(", "serveSafe("
        )
        another = BROKEN[BROKEN.index("export function serve") :].replace(
            "serve(", "serveOther("
        )
        hits = self.scan(BROKEN + "\n" + caller + "\n" + another)
        self.assertEqual(len(hits), 2)
        self.assertEqual(
            [h.match_data["range"]["start"]["line"] for h in hits], [12, 21]
        )

    def test_missing_or_unused_disposer_and_known_nonowners_are_detected(self):
        variants = {
            "void helper": BROKEN.replace("): () => void {", "): void {").replace(
                '  return () => hub.off("notice", onNotice);\n', ""
            ),
            "unused binding": BROKEN.replace(
                "  attach(updates, sink);", "  const detach = attach(updates, sink);"
            ),
            "empty close callback": BROKEN.replace(
                "  attach(updates, sink);",
                '  const detach = attach(updates, sink);\n  response.once("close", () => {});',
            ),
            "end does not detach": BROKEN.replace(
                "  attach(updates, sink);",
                "  const detach = attach(updates, sink);\n  response.end();",
            ),
            "aliased constructor": BROKEN.replace(
                "import { EventEmitter }", "import { EventEmitter as Bus }"
            )
            .replace("new EventEmitter()", "new Bus()")
            .replace("hub: EventEmitter", "hub: Bus"),
            "addListener": BROKEN.replace("hub.on(", "hub.addListener("),
            "removeListener": BROKEN.replace("hub.off(", "hub.removeListener("),
            "comments": BROKEN.replace(
                "new EventEmitter()", "new /*actual provider*/ EventEmitter()"
            ),
            "normalization": BROKEN + '\nconst data = load<typeof import("pkg")>();',
            "bom": "\ufeff" + BROKEN,
        }
        for name, source in variants.items():
            with self.subTest(name=name):
                self.assertEqual(len(self.scan(source)), 1)

    def test_an_exact_disposer_callback_owns_the_close(self):
        safe = (FIXTURES / "caller-owned.ts").read_text(encoding="utf8")
        for callback in (
            "detach",
            "() => detach()",
            "() => { detach(); }",
            "function () { detach(); }",
        ):
            with self.subTest(callback=callback):
                self.assertEqual(
                    self.scan(safe.replace('"close", detach', '"close", ' + callback)),
                    [],
                )

    def test_unsupported_identity_lifetime_and_continuation_shapes_are_not_certified(
        self,
    ):
        variants = {
            "custom provider": BROKEN.replace('"node:events"', '"custom-events"'),
            "type-only constructor": BROKEN.replace(
                "import { EventEmitter", "import type { EventEmitter"
            ),
            "shadowed provider": BROKEN.replace(
                "response: Writable,", "EventEmitter: any, response: Writable,"
            ),
            "shadowed helper": BROKEN.replace(
                "response: Writable,", "attach: any, response: Writable,"
            ),
            "exported emitter": BROKEN.replace(
                "const updates =", "export const updates ="
            ),
            "emitter escapes": BROKEN + "\nconst alias = updates;",
            "opaque consumer": BROKEN + "\nexternalOwner(updates);",
            "mutable emitter": BROKEN.replace("const updates =", "let updates ="),
            "local lifetime": BROKEN.replace(
                "const updates = new EventEmitter();", ""
            ).replace(
                "  attach(updates, sink);",
                "  const updates = new EventEmitter();\n  attach(updates, sink);",
            ),
            "no lifecycle": BROKEN.replace("response: Writable", "response: any"),
            "constructor options": BROKEN.replace(
                "new EventEmitter()", "new EventEmitter({ captureRejections: true })"
            ),
            "opaque cleanup": BROKEN.replace(
                "  attach(updates, sink);",
                '  const detach = attach(updates, sink);\n  response.once("close", externalCleanup);',
            ),
            "disposer forwarded": BROKEN.replace(
                "  attach(updates, sink);", "  return attach(updates, sink);"
            ),
            "conditional owner": BROKEN.replace(
                "  attach(updates, sink);",
                '  const detach = attach(updates, sink);\n  if (ready) response.once("close", detach);',
            ),
            "late owner": BROKEN.replace(
                "  attach(updates, sink);",
                '  const detach = attach(updates, sink);\n  await work();\n  response.once("close", detach);',
            ).replace("export function serve", "export async function serve"),
            "self removing callback": BROKEN.replace(
                "sink.push(value)", 'hub.removeAllListeners("notice")'
            ),
            "wrong handler removal": BROKEN.replace(
                'hub.off("notice", onNotice)', 'hub.off("notice", () => {})'
            ),
            "wrong event removal": BROKEN.replace(
                'hub.off("notice", onNotice)', 'hub.off("other", onNotice)'
            ),
            "wrong emitter removal": BROKEN.replace(
                'hub.off("notice", onNotice)', 'other.off("notice", onNotice)'
            ),
            "helper reassigned": BROKEN + "\nattach = replacement;",
            "prototype mutation": BROKEN + "\nEventEmitter.prototype.on = replacement;",
            "indirect prototype mutation": BROKEN
            + "\nObject.assign(EventEmitter.prototype, {on: replacement});",
            "constructor escapes": BROKEN + "\nexternalOwner(EventEmitter);",
            "escaped helper": BROKEN.replace("attach", r"att\u0061ch"),
            "eval": BROKEN + '\neval("attach = replacement");',
        }
        for name, source in variants.items():
            with self.subTest(name=name):
                self.assertEqual(self.scan(source), [])

    def test_operational_errors_keep_other_findings_and_fail_closed(self):
        from src.cli import listener_ownership

        for error in (TimeoutError("deadline"), ValueError("malformed AST response")):
            with (
                tempfile.TemporaryDirectory() as tmp,
                patch.object(listener_ownership, "_syntax", side_effect=error),
            ):
                path = Path(tmp) / "source.ts"
                path.write_text(
                    BROKEN + '\nknex.raw("SELECT " + input);', encoding="utf8"
                )
                result = self.scanner.scan_paths([path])
                self.assertEqual(result.exit_code, 2)
                self.assertIn(
                    "Listener ownership verification incomplete", result.error_message
                )
                self.assertTrue(
                    any(m.rule_id.startswith("sec-1-") for m in result.matches)
                )

    def test_output_and_node_budgets_fail_closed(self):
        from src.cli import listener_ownership

        for name, value in [("MAX_OUTPUT", 16), ("MAX_NODES", 1)]:
            with (
                tempfile.TemporaryDirectory() as tmp,
                patch.object(listener_ownership, name, value),
            ):
                path = Path(tmp) / "source.ts"
                path.write_text(BROKEN, encoding="utf8")
                result = self.scanner.scan_paths([path])
                self.assertEqual(result.exit_code, 2)
                self.assertIn("budget exceeded", result.error_message)

    def test_large_comment_preserves_handoff_coverage(self):
        self.assertEqual(len(self.scan(BROKEN + "\n/*" + "x" * 64_000 + "*/")), 1)

    def test_existing_rule_policy_applies_to_additional_leads(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            subprocess.run(
                ["git", "init", "-q", str(root)], check=True, capture_output=True
            )
            (root / "source.ts").write_text(BROKEN, encoding="utf8")
            (root / ".zeronit.yml").write_text(
                'ignore_rules:\n  leak-3-event-listener-leak:\n    - "source.ts"\n',
                encoding="utf8",
            )
            result = self.scanner.scan_paths([root])
            self.assertFalse(result.has_error, result.error_message)
            self.assertEqual((result.matches, result.rule_suppressed_findings), ([], 1))
