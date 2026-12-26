"""Typed React state guards must preserve the false initial-render boundary."""
import tempfile
import unittest
from pathlib import Path
from src.cli.scanner import ZeroNitScanner

class TypedReactGuard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanner = ZeroNitScanner(scope="all")

    def test_generic_initial_state_and_execution_boundaries(self):
        variants = [
            ("false", "useEffect(() => setReady(true), []);", "ready ? window.devicePixelRatio : 1", False),
            ("false", "", "ready && document.body", False),
            ("true", "", "ready && document.body", True),
            ("false", "setReady(true);", "ready && document.body", True),
            ("false", "", "document.body", True),
            ("false", "{const ready = true; return ready && document.body;}", "null", True),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for suffix in (".ts", ".tsx"):
                for call in ("useState", "React.useState"):
                    for initial, effect, expression, expected in variants:
                        with self.subTest(suffix=suffix, call=call, initial=initial, effect=effect):
                            source = ('import React, {useState, useEffect} from "react";\n'
                                      'export function Component(){\n'
                                      f'const [ready, setReady] = {call}<boolean>({initial});\n'
                                      f'{effect}\nreturn {expression};\n}}')
                            path = Path(tmp) / ("component" + suffix)
                            path.write_text(source, encoding="utf8")
                            result = self.scanner.scan_paths([path])
                            self.assertFalse(result.has_error, result.error_message)
                            hits = [m for m in result.matches if m.rule_id.startswith("frame-3-")]
                            self.assertEqual(bool(hits), expected)
