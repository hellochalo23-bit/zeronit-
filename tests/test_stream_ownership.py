"""One-hop ownership must distinguish caller cleanup from missing cleanup."""

from pathlib import Path
import tempfile
import unittest
import subprocess
from unittest.mock import patch

from src.cli.scanner import ZeroNitScanner

FIXTURES = Path(__file__).parent / "fixtures" / "stream_ownership"
RULE = "leak-2-unclosed-stream-descriptor-typescript"
BROKEN = (FIXTURES / "broken-owner.ts").read_text(encoding="utf8")


class StreamOwnership(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanner = ZeroNitScanner(scope="all")

    def scan(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "source.ts"
            path.write_text(text, encoding="utf8")
            result = self.scanner.scan_paths([path])
            self.assertFalse(result.has_error, result.error_message)
            return [m for m in result.matches if m.rule_id == RULE]

    def test_missing_owner_is_detected_at_the_handoff(self):
        source = (FIXTURES / "broken-owner.ts").read_text(encoding="utf8")
        hits = self.scan(source)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].match_data["range"]["start"]["line"] + 1, 12)

    def test_caller_and_helper_owners_are_silent(self):
        for name in ("caller-owned.ts", "helper-owned.ts"):
            with self.subTest(name=name):
                self.assertEqual(
                    self.scan((FIXTURES / name).read_text(encoding="utf8")), []
                )

    def test_aliases_comments_and_line_endings_preserve_the_path(self):
        variants = [
            BROKEN.replace("createReadStream,", "createReadStream as acquire,").replace(
                "= createReadStream(", "= acquire("
            ),
            BROKEN.replace("Writable }", "Writable as Sink }").replace(
                ": Writable", ": Sink"
            ),
            BROKEN.replace(
                "source.pipe(res)",
                "source /*same resource*/ .pipe(/*same response*/ res)",
            ),
            BROKEN.replace("\n", "\r\n"),
            "\ufeff" + BROKEN,
            BROKEN + '\nconst normalized = load<typeof import("pkg")>();',
        ]
        for source in variants:
            with self.subTest(source=source[:90]):
                hits = self.scan(source)
                self.assertEqual(len(hits), 1)
                self.assertEqual(hits[0].match_data["range"]["start"]["line"], 11)
                self.assertEqual(hits[0].match_data["verification"]["hops"], 1)

    def test_each_callers_owner_is_checked_separately(self):
        safe = (FIXTURES / "caller-owned.ts").read_text(encoding="utf8")
        safe_caller = safe[safe.index("export function serveFile") :].replace(
            "serveFile", "serveSafe"
        )
        hits = self.scan(BROKEN + "\n" + safe_caller)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].match_data["range"]["start"]["line"], 11)

    def test_helper_can_register_the_close_owner(self):
        for callback in (
            "() => source.destroy()",
            "function () { source.destroy(); }",
            "() => { source.destroy(); }",
        ):
            source = BROKEN.replace(
                "  source.pipe(res);",
                f'  res.once("close", {callback});\n  source.pipe(res);',
            )
            with self.subTest(callback=callback):
                self.assertEqual(self.scan(source), [])

    def test_unproven_shapes_do_not_create_speculative_findings(self):
        variants = {
            "custom fs": BROKEN.replace('"node:fs"', '"custom-fs"'),
            "type only factory": BROKEN.replace(
                "import { createReadStream", "import type { createReadStream"
            ),
            "specifier type only factory": BROKEN.replace(
                "import { createReadStream", "import { type\tcreateReadStream"
            ),
            "factory shadow": BROKEN.replace(
                "filePath: string,", "filePath: string, createReadStream: any,"
            ),
            "helper shadow": BROKEN.replace(
                "filePath: string,", "filePath: string, streamExport: any,"
            ),
            "out of scope helper": BROKEN.replace(
                "function streamExport", "function unrelated() { function streamExport"
            ).replace("\nexport function serveFile", "\n}\nexport function serveFile"),
            "default import shadow": BROKEN
            + '\nfunction unrelated() { return importSomething; }\nimport streamExport from "custom";',
            "factory write": BROKEN + "\ncreateReadStream = replacement;",
            "helper write": BROKEN + "\nstreamExport = replacement;",
            "unknown destination": BROKEN.replace("res: Writable", "res: any"),
            "foreign fd": BROKEN.replace(
                "{ highWaterMark: 64 }", "{ fd: ownedFd, autoClose: false }"
            ),
            "custom provider options": BROKEN.replace(
                "{ highWaterMark: 64 }", "{ fs: customFs }"
            ),
            "resource assigned": BROKEN.replace(
                "  streamExport(source, res);",
                "  source = other;\n  streamExport(source, res);",
            ),
            "conditional owner": BROKEN.replace(
                "  streamExport(source, res);",
                '  if (guard) res.once("close", () => source.destroy());\n  streamExport(source, res);',
            ),
            "late owner": BROKEN.replace(
                "  streamExport(source, res);",
                '  streamExport(source, res);\n  res.once("close", () => source.destroy());',
            ),
            "unknown owner function": BROKEN.replace(
                "  streamExport(source, res);",
                '  res.once("close", cleanup);\n  streamExport(source, res);',
            ),
            "wrong resource owner": BROKEN.replace(
                "  streamExport(source, res);",
                '  res.once("close", () => other.destroy());\n  streamExport(source, res);',
            ),
            "wrong response owner": BROKEN.replace(
                "  streamExport(source, res);",
                '  other.once("close", () => source.destroy());\n  streamExport(source, res);',
            ),
            "resource shadows in callback": BROKEN.replace(
                "  streamExport(source, res);",
                '  res.once("close", (source) => source.destroy());\n  streamExport(source, res);',
            ),
            "named callback shadows": BROKEN.replace(
                "  streamExport(source, res);",
                '  res.once("close", function source() { source.destroy(); });\n  streamExport(source, res);',
            ),
            "nested handoff": BROKEN.replace(
                "  streamExport(source, res);",
                "  wrap(() => streamExport(source, res));",
            ),
            "escaped binding": BROKEN.replace("streamExport", r"streamExpor\u0074"),
            "eval": BROKEN + '\neval("streamExport = replacement");',
        }
        for name, source in variants.items():
            with self.subTest(name=name):
                self.assertEqual(self.scan(source), [])

    def test_operational_failures_are_incomplete(self):
        from src.cli import stream_ownership

        for error in (
            TimeoutError("native deadline"),
            ValueError("Malformed AST response"),
        ):
            with (
                tempfile.TemporaryDirectory() as tmp,
                patch.object(stream_ownership, "_syntax", side_effect=error),
            ):
                path = Path(tmp) / "source.ts"
                path.write_text(
                    BROKEN + '\nknex.raw("SELECT " + input);\n', encoding="utf8"
                )
                result = self.scanner.scan_paths([path])
                self.assertTrue(result.has_error)
                self.assertEqual(result.exit_code, 2)
                self.assertTrue(
                    any(m.rule_id.startswith("sec-1-") for m in result.matches)
                )
                self.assertIn(
                    "Stream ownership verification incomplete", result.error_message
                )
                self.assertEqual(len(result.skipped_files), 1)

    def test_large_comment_preserves_handoff_coverage(self):
        self.assertEqual(len(self.scan(BROKEN + "\n/*" + "x" * 64_000 + "*/")), 1)

    def test_existing_rule_policy_applies_to_handoff_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            subprocess.run(
                ["git", "init", "-q", str(root)], check=True, capture_output=True
            )
            (root / "source.ts").write_text(BROKEN, encoding="utf8")
            (root / ".zeronit.yml").write_text(
                'ignore_rules:\n  leak-2-unclosed-stream-descriptor:\n    - "source.ts"\n',
                encoding="utf8",
            )
            result = self.scanner.scan_paths([root])
            self.assertFalse(result.has_error, result.error_message)
            self.assertEqual(result.rule_suppressed_findings, 1)
            self.assertEqual(result.matches, [])

    def test_ast_budgets_fail_closed(self):
        from src.cli import stream_ownership

        for name, value in [("MAX_OUTPUT", 16), ("MAX_NODES", 1)]:
            with (
                tempfile.TemporaryDirectory() as tmp,
                patch.object(stream_ownership, name, value),
            ):
                path = Path(tmp) / "source.ts"
                path.write_text(BROKEN, encoding="utf8")
                result = self.scanner.scan_paths([path])
                self.assertTrue(result.has_error)
                self.assertIn("budget exceeded", result.error_message)
