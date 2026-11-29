"""Behavioral checks through the production compiler, scope and scan pipeline."""
from pathlib import Path
import tempfile
import unittest

from src.cli.scanner import ZeroNitScanner
from src.engine.validator import ZeroNitValidator


class ProductionDomains(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanner = ZeroNitScanner(force_compile=True)

    def test_all_frame_language_pairs_execute_in_production(self):
        rules = [r for key, r in self.scanner.catalog.items() if key.startswith('frame-')]
        self.assertEqual(len(rules), 14)
        validator = ZeroNitValidator()
        for rule in rules:
            with self.subTest(rule=rule['id']):
                schema = validator.validate_rule_dict(rule)
                self.assertTrue(schema.is_valid, schema.errors)
                self.assertEqual(schema.warnings, [])
                for side, expected in [('before', True), ('after', False)]:
                    result = self.scanner.scan_snippet(rule['prescribedFix'][side], rule['language'])
                    self.assertFalse(result.has_error, result.error_message)
                    self.assertEqual(any(m.rule_id == rule['id'] for m in result.matches), expected)
                    if not expected:
                        self.assertTrue(result.clean, [m.rule_id for m in result.matches])

    def test_app_router_is_excluded_by_backend_and_scanned_by_all_or_explicit_target(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = root / 'app/actions.ts'
            path.parent.mkdir()
            path.write_text('"use server"; export async function remove() { await db.delete(1); }')
            backend = ZeroNitScanner(scope='backend')
            self.assertTrue(backend.scan_paths([root]).clean)
            for scanner, target in [(self.scanner, root), (backend, path.parent)]:
                result = scanner.scan_paths([target])
                self.assertFalse(result.has_error, result.error_message)
                self.assertTrue(any(m.rule_id.startswith('frame-1-') for m in result.matches))

    def test_incomplete_pair_still_warns_and_matcher_fix_bindings_are_checked(self):
        validator = ZeroNitValidator()
        rule = {'id': 'test-pair', 'language': 'typescript',
                'matcher': {'rule': {'pattern': 'foo($X)'}},
                'prescribedFix': {'before': 'foo(value)', 'after': 'bar($X)'}}
        self.assertFalse(validator.validate_rule_dict(rule).warnings)
        rule['prescribedFix']['after'] = 'bar($UNBOUND)'
        self.assertTrue(any('Binding Error' in e for e in validator.validate_rule_dict(rule).errors))
        rule['prescribedFix']['after'] = ''
        self.assertTrue(validator.validate_rule_dict(rule).warnings)
        rule['matcher'] = None
        rule['prescribedFix']['after'] = 'bar($X)'
        self.assertFalse(validator.validate_rule_dict(rule).is_valid)

    def test_frame3_real_repository_precision_boundaries(self):
        cases = [
            ('import { localStorage } from "./storage"; import React from "react"; '
             'export function Page() { return localStorage.getItem("key"); }', False),
            ('import { safeStorage as localStorage } from "./storage"; import React from "react"; '
             'export function Page() { return localStorage.getItem("key"); }', False),
            ('"use client"; export function Page() { return flag && typeof window !== "undefined" '
             '&& window.location.href; }', False),
            ('"use client"; export function Page() { return (flag || typeof window !== "undefined") '
             '&& window.location.href; }', True),
            ('"use client"; export function Page() { return typeof document !== "undefined" '
             '&& window.location.href; }', True),
            ('"use client"; if (isBrowser) { window.api = {}; }', False),
            ('"use client"; window.api = {};', True),
            ('import React from "react"; import ReactDom from "react-dom"; '
             'ReactDom.render(element, document.getElementById("root"));', False),
            ('import React from "react"; import Something from "other-package"; '
             'Something.render(element, document.getElementById("root"));', True),
        ]
        for source, expected in cases:
            with self.subTest(source=source):
                result = self.scanner.scan_snippet(source)
                self.assertFalse(result.has_error, result.error_message)
                self.assertEqual(any(m.rule_id.startswith('frame-3-') for m in result.matches), expected)
