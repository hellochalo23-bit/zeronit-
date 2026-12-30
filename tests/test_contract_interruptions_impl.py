"""Pinned Scrapy method replay; this corpus does not assert detector admission.

The source excerpts retain their upstream license and provenance. Only the two
hook-registration methods are compiled. Their bodies are not rewritten. Local
collaborators cover ordinary list output; Scrapy/Twisted are not imported.
"""
from __future__ import annotations

import ast
from collections.abc import AsyncGenerator, Iterable
from functools import wraps
import hashlib
import json
from pathlib import Path
import sys
from types import CoroutineType, SimpleNamespace
from typing import Any, cast
import unittest


FIXTURES = Path(__file__).parent / "fixtures" / "contract_interruptions"
METHODS = {"add_pre_hook", "add_post_hook"}


def load_contract(revision):
    tree = ast.parse((FIXTURES / f"{revision}.py").read_text(encoding="utf-8"))
    original = next(node for node in tree.body
                    if isinstance(node, ast.ClassDef) and node.name == "Contract")
    methods = [node for node in original.body
               if isinstance(node, ast.FunctionDef) and node.name in METHODS]
    if {node.name for node in methods} != METHODS or len(methods) != 2:
        raise ValueError("Pinned excerpt must contain both unique hook methods")
    selected = ast.ClassDef(name="Contract", bases=[], keywords=[], body=methods,
                            decorator_list=[])
    module = ast.Module(body=[ast.ImportFrom(module="__future__",
                        names=[ast.alias(name="annotations")], level=0), selected],
                        type_ignores=[])
    ast.fix_missing_locations(module)

    def list_output(value):
        # This deliberately supports only the callback kind exercised here.
        # It is not an implementation of Scrapy's output coercion API.
        if not isinstance(value, list):
            raise TypeError("Replay supports only ordinary list callback output")
        return value

    namespace = dict(sys=sys, wraps=wraps, AsyncGenerator=AsyncGenerator,
                     CoroutineType=CoroutineType, cast=cast, Iterable=Iterable,
                     Any=Any, iterate_spider_output=list_output)
    exec(compile(module, f"<scrapy-{revision}-exact-methods>", "exec"), namespace)
    return namespace["Contract"]


class ContractInterruptionEvidence(unittest.TestCase):
    def test_deliberate_finally_fallback_is_a_quiet_counterexample(self):
        from src.cli.scanner import ZeroNitScanner
        source = ('def optional_lookup():\n'
                  '    try:\n'
                  '        raise LookupError("optional information unavailable")\n'
                  '    finally:\n'
                  '        return "fallback"\n')
        namespace = {}
        exec(source, namespace)
        self.assertEqual(namespace['optional_lookup'](), 'fallback')
        result = ZeroNitScanner(scope='all').scan_snippet(source, language='python')
        self.assertFalse(result.has_error, result.error_message)
        self.assertTrue(result.clean)
        self.assertEqual(result.matches, [])

    def test_frozen_source_integrity_and_parent_repair_structure(self):
        manifest = json.loads((FIXTURES / "PROVENANCE.json").read_text(encoding="utf-8"))
        for revision in ("parent", "repaired"):
            with self.subTest(revision=revision):
                source = (FIXTURES / f"{revision}.py").read_bytes()
                self.assertEqual(hashlib.sha256(source).hexdigest(),
                                 manifest[revision]["excerpt_sha256"])
                tree = ast.parse(source)
                contract = next(n for n in tree.body
                                if isinstance(n, ast.ClassDef) and n.name == "Contract")
                tries = [n for n in ast.walk(contract) if isinstance(n, ast.Try)]
                self.assertEqual(len(tries), 2)
                self.assertEqual(sum(bool(n.finalbody) for n in tries),
                                 2 if revision == "parent" else 0)
        license_text = (FIXTURES / "LICENSE.scrapy").read_text(encoding="utf-8")
        self.assertIn("Copyright (c) Scrapy developers.", license_text)

    def test_exact_methods_preserve_repair_and_success_controls(self):
        for revision in ("parent", "repaired"):
            contract_type = load_contract(revision)
            for side in ("pre", "post"):
                for failure_type in (None, AssertionError, RuntimeError,
                                     KeyboardInterrupt, SystemExit):
                    with self.subTest(revision=revision, side=side,
                                      failure=failure_type):
                        instance = contract_type()
                        case = unittest.FunctionTestCase(lambda: None)
                        setattr(instance, f"testcase_{side}", case)
                        sentinel = failure_type("original hook failure") if failure_type else None
                        calls = []
                        payload = [{"item": "unchanged"}]
                        response = object()

                        def callback(received, **kwargs):
                            self.assertIs(received, response)
                            self.assertEqual(kwargs, {"token": 7})
                            calls.append("callback")
                            return payload

                        def hook(received):
                            if side == "pre":
                                self.assertIs(received, response)
                            else:
                                self.assertEqual(received, payload)
                            calls.append("hook")
                            if sentinel is not None:
                                raise sentinel

                        setattr(instance, f"{side}_process", hook)
                        request = SimpleNamespace(callback=callback)
                        results = unittest.TestResult()
                        returned = getattr(instance, f"add_{side}_hook")(request, results)
                        self.assertIs(returned, request)
                        propagates = revision == "repaired" and failure_type in (
                            KeyboardInterrupt, SystemExit)
                        if propagates:
                            with self.assertRaises(failure_type) as raised:
                                request.callback(response, token=7)
                            self.assertIs(raised.exception, sentinel)
                        else:
                            self.assertEqual(request.callback(response, token=7), payload)
                        self.assertEqual(len(results.failures), int(failure_type is AssertionError))
                        self.assertEqual(len(results.errors), int(failure_type is RuntimeError))
                        self.assertEqual(results.testsRun, 1)
                        self.assertEqual(calls, (["hook"] if propagates and side == "pre"
                                                else ["hook", "callback"] if side == "pre"
                                                else ["callback", "hook"]))


if __name__ == "__main__":
    unittest.main()
