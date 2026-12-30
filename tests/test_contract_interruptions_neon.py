"""Independent offline verification for Scrapy #6505 contract interruption handling.

This module is evidence-only: it verifies the pinned Scrapy Contract excerpts
without importing Scrapy/Twisted, modifying fixture bytes, or claiming a new
ZeroNit detector rule ID.

Adapter limitation:
    The local ``iterate_spider_output`` stand-in accepts only ordinary ``list``
    callback outputs and raises ``TypeError`` for any other value. It does not
    model Scrapy's full iterable/dict/generator/Request normalization or Twisted
    reactor behavior.
"""

from __future__ import annotations

import __future__
import ast
from collections.abc import AsyncGenerator, Iterable
from functools import wraps
import hashlib
import json
from pathlib import Path
import sys
from types import CoroutineType
from typing import Any, cast
import unittest

from src.cli.scanner import ZeroNitScanner

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "contract_interruptions"
TARGET_METHODS = ("add_pre_hook", "add_post_hook")
LIST_ONLY_ADAPTER_LIMIT = "Local iterate_spider_output adapter accepts only ordinary list outputs."


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _list_only_iterate_spider_output(result: Any) -> list[Any]:
    """Minimal list-only stand-in for scrapy.utils.spider.iterate_spider_output."""
    if not isinstance(result, list):
        raise TypeError(f"{LIST_ONLY_ADAPTER_LIMIT} Got {type(result).__name__}.")
    return result


def _load_contract_class(fixture_path: Path) -> tuple[type, dict[str, str]]:
    """AST-select only Contract.add_pre_hook and add_post_hook without rewriting bodies."""
    source = fixture_path.read_text(encoding="utf-8")
    module_ast = ast.parse(source, filename=str(fixture_path))

    contract_defs = [
        node for node in module_ast.body
        if isinstance(node, ast.ClassDef) and node.name == "Contract"
    ]
    if len(contract_defs) != 1:
        raise AssertionError(f"Expected exactly one Contract class in {fixture_path.name}")

    selected_methods = []
    method_dumps: dict[str, str] = {}
    for name in TARGET_METHODS:
        matches = [
            node for node in contract_defs[0].body
            if isinstance(node, ast.FunctionDef) and node.name == name
        ]
        if len(matches) != 1:
            raise AssertionError(f"Expected exactly one {name} method in {fixture_path.name}")
        selected_methods.append(matches[0])
        method_dumps[name] = ast.dump(matches[0], include_attributes=False)

    isolated_class = ast.ClassDef(
        name="Contract",
        bases=[],
        keywords=[],
        body=selected_methods,
        decorator_list=[],
    )
    isolated_module = ast.Module(body=[isolated_class], type_ignores=[])
    ast.fix_missing_locations(isolated_module)

    # Confirm the isolated AST carries the exact unmodified method trees and no imports.
    assert not any(isinstance(node, (ast.Import, ast.ImportFrom)) for node in isolated_module.body)
    for method_node in isolated_class.body:
        assert isinstance(method_node, ast.FunctionDef)
        assert ast.dump(method_node, include_attributes=False) == method_dumps[method_node.name]

    namespace: dict[str, Any] = {
        "sys": sys,
        "AsyncGenerator": AsyncGenerator,
        "Iterable": Iterable,
        "wraps": wraps,
        "CoroutineType": CoroutineType,
        "Any": Any,
        "cast": cast,
        "iterate_spider_output": _list_only_iterate_spider_output,
    }
    code = compile(
        isolated_module,
        filename=f"<ast-selected:{fixture_path.name}>",
        mode="exec",
        flags=__future__.annotations.compiler_flag,
    )
    exec(code, namespace)
    contract_cls = namespace["Contract"]
    loaded_names = sorted(
        key for key, value in contract_cls.__dict__.items()
        if callable(value) and not key.startswith("__")
    )
    assert loaded_names == sorted(TARGET_METHODS), loaded_names
    return contract_cls, method_dumps


class _LocalRequest:
    def __init__(self, callback):
        self.callback = callback


class _LocalResults:
    def __init__(
        self,
        events: list[tuple[Any, ...]],
        *,
        on_add_failure: BaseException | None = None,
        on_add_error: BaseException | None = None,
    ):
        self.events = events
        self.on_add_failure = on_add_failure
        self.on_add_error = on_add_error

    def startTest(self, test):
        self.events.append(("startTest", test))

    def stopTest(self, test):
        self.events.append(("stopTest", test))

    def addSuccess(self, test):
        self.events.append(("addSuccess", test))

    def addFailure(self, test, exc_info):
        self.events.append(("addFailure", test, exc_info[0], exc_info[1]))
        if self.on_add_failure is not None:
            raise self.on_add_failure

    def addError(self, test, exc_info):
        self.events.append(("addError", test, exc_info[0], exc_info[1]))
        if self.on_add_error is not None:
            raise self.on_add_error


def _make_contract(contract_cls: type, hook_kind: str, events: list[tuple[Any, ...]],
                   hook_exc: BaseException | None = None):
    contract = contract_cls.__new__(contract_cls)
    contract.testcase_pre = "pre-tc"
    contract.testcase_post = "post-tc"

    def hook(arg):
        events.append(("hook", list(arg) if isinstance(arg, list) else arg))
        if hook_exc is not None:
            raise hook_exc

    if hook_kind == "pre":
        contract.pre_process = hook
    elif hook_kind == "post":
        contract.post_process = hook
    else:
        raise ValueError(hook_kind)
    return contract


def _run_hook_case(
    contract_cls: type,
    hook_kind: str,
    *,
    hook_exc: BaseException | None = None,
    on_add_failure: BaseException | None = None,
    on_add_error: BaseException | None = None,
):
    events: list[tuple[Any, ...]] = []
    raw_output = [{"item": 1}, {"item": 2}]
    response = {"url": "https://example.invalid/item"}
    cb_kwargs = {"meta_flag": True, "page": 2}

    def sample_callback(resp, **kwargs):
        events.append(("callback", resp, kwargs))
        return raw_output

    req = _LocalRequest(sample_callback)
    results = _LocalResults(events, on_add_failure=on_add_failure, on_add_error=on_add_error)
    contract = _make_contract(contract_cls, hook_kind, events, hook_exc=hook_exc)

    installer = contract.add_pre_hook if hook_kind == "pre" else contract.add_post_hook
    returned_req = installer(req, results)

    raised: BaseException | None = None
    output = None
    try:
        output = returned_req.callback(response, **cb_kwargs)
    except BaseException as exc:
        raised = exc

    return {
        "returned_req": returned_req,
        "original_req": req,
        "raw_output": raw_output,
        "output": output,
        "raised": raised,
        "events": events,
        "response": response,
        "cb_kwargs": cb_kwargs,
        "wrapper_name": returned_req.callback.__name__,
    }


class ContractInterruptionsNeonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.provenance = json.loads((FIXTURES / "PROVENANCE.json").read_text(encoding="utf-8"))
        cls.parent_cls, cls.parent_asts = _load_contract_class(FIXTURES / "parent.py")
        cls.repaired_cls, cls.repaired_asts = _load_contract_class(FIXTURES / "repaired.py")
        cls.scanner = ZeroNitScanner(scope="all")

    def test_provenance_hashes_line_ranges_and_license(self):
        for key in ("repository", "issue", "repair_pr", "source_path", "license", "scope"):
            self.assertIn(key, self.provenance)
            self.assertTrue(self.provenance[key])

        self.assertEqual(self.provenance["repository"], "scrapy/scrapy")
        self.assertEqual(self.provenance["license"], "LICENSE.scrapy")
        self.assertIn("list-only", self.provenance["scope"])

        for variant in ("parent", "repaired"):
            entry = self.provenance[variant]
            path = FIXTURES / f"{variant}.py"
            raw = path.read_bytes()
            with self.subTest(variant=variant):
                self.assertEqual(_sha256_file(path), entry["excerpt_sha256"])
                self.assertTrue(entry["commit"])
                self.assertTrue(entry["source_blob_sha1"])
                self.assertIn(entry["commit"], entry["source_url"])
                lines = raw.decode("utf-8").splitlines()
                expected_lines = entry["end_line"] - entry["start_line"] + 1
                self.assertEqual(len(lines), expected_lines)
                self.assertTrue(raw.endswith(b"\n"))

        license_text = (FIXTURES / "LICENSE.scrapy").read_text(encoding="utf-8")
        self.assertIn("Copyright (c) Scrapy developers.", license_text)
        self.assertIn("Redistribution and use in source and binary forms", license_text)

    def test_list_only_adapter_limit_is_explicit(self):
        self.assertEqual(_list_only_iterate_spider_output([1, 2]), [1, 2])
        for non_list in ((1, 2), {"a": 1}, (x for x in range(2))):
            with self.subTest(kind=type(non_list).__name__):
                with self.assertRaises(TypeError) as ctx:
                    _list_only_iterate_spider_output(non_list)
                self.assertIn("ordinary list outputs", str(ctx.exception))

    def test_success_and_handled_exception_controls(self):
        controls = [
            ("success", None, "addSuccess", None),
            ("assertion_error", AssertionError("expected mismatch"), "addFailure", AssertionError),
            ("ordinary_exception", ValueError("expected hook error"), "addError", ValueError),
        ]
        for variant, cls in (("parent", self.parent_cls), ("repaired", self.repaired_cls)):
            for hook_kind in ("pre", "post"):
                tc = "pre-tc" if hook_kind == "pre" else "post-tc"
                for label, exc_obj, result_event, exc_type in controls:
                    with self.subTest(variant=variant, hook=hook_kind, case=label):
                        outcome = _run_hook_case(cls, hook_kind, hook_exc=exc_obj)
                        self.assertIs(outcome["returned_req"], outcome["original_req"])
                        self.assertIsNone(outcome["raised"])
                        self.assertEqual(outcome["wrapper_name"], "sample_callback")
                        self.assertEqual(outcome["output"], outcome["raw_output"])
                        # Upstream wraps iterate_spider_output in list(...), creating a copy.
                        self.assertIsNot(outcome["output"], outcome["raw_output"])

                        cb_event = ("callback", outcome["response"], outcome["cb_kwargs"])
                        hook_arg = outcome["response"] if hook_kind == "pre" else outcome["raw_output"]
                        hook_event = ("hook", hook_arg)
                        if result_event == "addSuccess":
                            hook_seq = [("startTest", tc), hook_event, ("stopTest", tc), ("addSuccess", tc)]
                        else:
                            hook_seq = [("startTest", tc), hook_event, (result_event, tc, exc_type, exc_obj)]

                        expected_events = (
                            hook_seq + [cb_event] if hook_kind == "pre" else [cb_event] + hook_seq
                        )
                        self.assertEqual(outcome["events"], expected_events)

    def test_base_exception_interruptions_swallowed_by_parent_and_preserved_by_repaired(self):
        interruptions = [
            ("KeyboardInterrupt", lambda: KeyboardInterrupt("neon-ki-sentinel")),
            ("SystemExit", lambda: SystemExit(73)),
        ]
        for hook_kind in ("pre", "post"):
            tc = "pre-tc" if hook_kind == "pre" else "post-tc"
            for exc_label, factory in interruptions:
                parent_sentinel = factory()
                repaired_sentinel = factory()
                with self.subTest(hook=hook_kind, exc=exc_label):
                    parent_out = _run_hook_case(self.parent_cls, hook_kind, hook_exc=parent_sentinel)
                    repaired_out = _run_hook_case(self.repaired_cls, hook_kind, hook_exc=repaired_sentinel)

                    self.assertIs(parent_out["returned_req"], parent_out["original_req"])
                    self.assertIs(repaired_out["returned_req"], repaired_out["original_req"])

                    # Original finally-return swallows the interruption and returns callback output.
                    self.assertIsNone(parent_out["raised"])
                    self.assertEqual(parent_out["output"], parent_out["raw_output"])
                    self.assertIsNot(parent_out["output"], parent_out["raw_output"])

                    # Repaired wrapper propagates the exact sentinel instance without suppressing it.
                    self.assertIs(repaired_out["raised"], repaired_sentinel)
                    self.assertIsNone(repaired_out["output"])

                    parent_cb = ("callback", parent_out["response"], parent_out["cb_kwargs"])
                    repaired_cb = ("callback", repaired_out["response"], repaired_out["cb_kwargs"])
                    parent_hook = (
                        "hook",
                        parent_out["response"] if hook_kind == "pre" else parent_out["raw_output"],
                    )
                    repaired_hook = (
                        "hook",
                        repaired_out["response"] if hook_kind == "pre" else repaired_out["raw_output"],
                    )

                    if hook_kind == "pre":
                        self.assertEqual(parent_out["events"], [("startTest", tc), parent_hook, parent_cb])
                        self.assertEqual(repaired_out["events"], [("startTest", tc), repaired_hook])
                    else:
                        self.assertEqual(parent_out["events"], [parent_cb, ("startTest", tc), parent_hook])
                        self.assertEqual(repaired_out["events"], [repaired_cb, ("startTest", tc), repaired_hook])

    def test_reporter_handler_exceptions_swallowed_by_parent_and_preserved_by_repaired(self):
        cases = [
            ("addFailure", AssertionError("hook assertion failed"), "on_add_failure", LookupError("reporter-failure-boom")),
            ("addError", RuntimeError("hook runtime failed"), "on_add_error", LookupError("reporter-error-boom")),
        ]
        for hook_kind in ("pre", "post"):
            tc = "pre-tc" if hook_kind == "pre" else "post-tc"
            for method_name, hook_exc, kwarg_name, reporter_exc in cases:
                with self.subTest(hook=hook_kind, reporter_method=method_name):
                    parent_out = _run_hook_case(
                        self.parent_cls,
                        hook_kind,
                        hook_exc=hook_exc,
                        **{kwarg_name: reporter_exc},
                    )
                    repaired_out = _run_hook_case(
                        self.repaired_cls,
                        hook_kind,
                        hook_exc=hook_exc,
                        **{kwarg_name: reporter_exc},
                    )

                    # Parent finally-return swallows exceptions raised from addFailure/addError.
                    self.assertIsNone(parent_out["raised"])
                    self.assertEqual(parent_out["output"], parent_out["raw_output"])
                    self.assertIsNot(parent_out["output"], parent_out["raw_output"])

                    # Repaired wrapper propagates the exact reporter exception object.
                    self.assertIs(repaired_out["raised"], reporter_exc)
                    self.assertIsNone(repaired_out["output"])

                    parent_cb = ("callback", parent_out["response"], parent_out["cb_kwargs"])
                    repaired_cb = ("callback", repaired_out["response"], repaired_out["cb_kwargs"])
                    parent_hook = (
                        "hook",
                        parent_out["response"] if hook_kind == "pre" else parent_out["raw_output"],
                    )
                    repaired_hook = (
                        "hook",
                        repaired_out["response"] if hook_kind == "pre" else repaired_out["raw_output"],
                    )
                    parent_report = (method_name, tc, type(hook_exc), hook_exc)
                    repaired_report = (method_name, tc, type(hook_exc), hook_exc)

                    if hook_kind == "pre":
                        self.assertEqual(
                            parent_out["events"],
                            [("startTest", tc), parent_hook, parent_report, parent_cb],
                        )
                        self.assertEqual(
                            repaired_out["events"],
                            [("startTest", tc), repaired_hook, repaired_report],
                        )
                    else:
                        self.assertEqual(
                            parent_out["events"],
                            [parent_cb, ("startTest", tc), parent_hook, parent_report],
                        )
                        self.assertEqual(
                            repaired_out["events"],
                            [repaired_cb, ("startTest", tc), repaired_hook, repaired_report],
                        )

    def test_intentional_clean_finally_controls_and_baseline_fixture_scans(self):
        clean_controls = [
            (
                "ordinary_finally_cleanup",
                "def run_task(work, cleanup):\n"
                "    try:\n"
                "        return work()\n"
                "    finally:\n"
                "        cleanup()\n",
            ),
            (
                "return_after_try_finally",
                "def run_task(work, cleanup):\n"
                "    result = None\n"
                "    try:\n"
                "        result = work()\n"
                "    finally:\n"
                "        cleanup()\n"
                "    return result\n",
            ),
            (
                "return_in_nested_helper_inside_finally",
                "def run_task(work, sink):\n"
                "    try:\n"
                "        return work()\n"
                "    finally:\n"
                "        def format_tag():\n"
                "            return 'done'\n"
                "        sink(format_tag())\n",
            ),
        ]
        for label, source in clean_controls:
            with self.subTest(control=label):
                result = self.scanner.scan_snippet(source, language="python")
                self.assertFalse(result.has_error, f"{label}: {result.error_message}")
                self.assertEqual(result.exit_code, 0, f"{label}: {[m.rule_id for m in result.matches]}")
                self.assertTrue(result.clean)
                self.assertEqual(result.matches, [])

        # Confirm current baseline scanner behavior on frozen fixtures without assuming a new rule ID.
        for variant in ("parent", "repaired"):
            with self.subTest(fixture=variant):
                result = self.scanner.scan_paths([FIXTURES / f"{variant}.py"])
                self.assertFalse(result.has_error, f"{variant}: {result.error_message}")
                self.assertEqual(result.exit_code, 0, f"{variant}: {[m.rule_id for m in result.matches]}")
                self.assertTrue(result.clean)
                self.assertEqual(result.matches, [])


if __name__ == "__main__":
    unittest.main()
