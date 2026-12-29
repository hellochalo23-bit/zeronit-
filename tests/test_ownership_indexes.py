"""Ownership queries must preserve proofs without repeated whole-file searches."""

from contextlib import ExitStack
from pathlib import Path
import time
import unittest
import gc
import weakref
from unittest.mock import patch

from src.cli import (
    listener_flow,
    listener_ownership,
    ownership_syntax,
    stream_ownership,
)
from src.cli.scanner import ZeroNitScanner
from src.cli.ownership_index import RowIndex, span

FIXTURES = Path(__file__).parent / "fixtures"


class OwnershipIndexes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.command = ZeroNitScanner(scope="all").ast_grep_cmd

    def test_function_dense_proofs_fit_a_work_allowance(self):
        # Native syntax is real. The raised query bounds expose proof scaling
        # independently of the existing transport admission policy.
        for family, module, name in (
            ("stream", stream_ownership, "stream_ownership/broken-owner.ts"),
            ("listener", listener_ownership, "listener_ownership/discarded.ts"),
        ):
            with self.subTest(family=family):
                source = (
                    (FIXTURES / name).read_bytes()
                    + b"\n"
                    + b"\n".join(
                        f"function unrelated{i}(value: number) {{ return value + {i}; }}".encode()
                        for i in range(200)
                    )
                )
                deadline = time.monotonic() + 90
                with (
                    patch.object(module, "MAX_OUTPUT", 32_000_000),
                    patch.object(module, "MAX_NODES", 50_000),
                ):
                    rows = module._syntax(source, self.command, deadline)
                original = ownership_syntax.contains
                comparisons = 0

                def bounded(outer, inner):
                    nonlocal comparisons
                    comparisons += 1
                    if comparisons > 250_000:
                        raise TimeoutError("ownership work allowance exhausted")
                    return original(outer, inner)

                with ExitStack() as stack:
                    for owner in (
                        ownership_syntax,
                        stream_ownership,
                        listener_ownership,
                        listener_flow,
                    ):
                        stack.enter_context(
                            patch.object(owner, "contains", side_effect=bounded)
                        )
                    cls = (
                        stream_ownership.Ownership
                        if family == "stream"
                        else listener_ownership.ListenerOwnership
                    )
                    syntax = cls(source, rows, deadline)
                    findings = syntax.findings(Path("source.ts"), {"id": family})
                    if family == "listener":
                        findings += listener_flow.DisposerFlow(syntax).findings(
                            Path("source.ts"), {"id": family}
                        )
                self.assertEqual(len(findings), 1)
                self.assertEqual(
                    findings[0]["range"]["start"]["line"],
                    11 if family == "stream" else 12,
                )

    def test_interval_queries_preserve_order_duplicates_and_boundary_nodes(self):
        positions = [
            (4, 9),
            (0, 30),
            (0, 20),
            (20, 20),
            (4, 9),
            (0, 0),
            (7, 12),
            (25, 30),
        ]
        rows = [
            {"range": {"byteOffset": {"start": a, "end": b}}, "ordinal": n}
            for n, (a, b) in enumerate(positions)
        ]
        index = RowIndex(rows, lambda: None)
        for a in range(31):
            for b in range(a, 31):
                expected = [
                    row for row in rows if a <= span(row)[0] and span(row)[1] <= b
                ]
                self.assertEqual(index.within(a, b), expected)
                strict = [row for row in rows if a < span(row)[0] and span(row)[1] < b]
                self.assertEqual(index.within(a, b, strict=True), strict)
                enclosing = [
                    row for row in rows if span(row)[0] <= a and b <= span(row)[1]
                ]
                self.assertEqual(index.enclosing(a, b), enclosing)
        self.assertIs(index.first[(4, 9)], rows[0])
        self.assertIs(index.last[(4, 9)], rows[4])

    def test_expired_index_queries_fail_explicitly(self):
        rows = [{"range": {"byteOffset": {"start": 0, "end": 10}}}]

        def expired():
            raise TimeoutError("ownership deadline exceeded")

        with self.assertRaises(TimeoutError):
            RowIndex(rows, expired)
        index = RowIndex(rows, lambda: None)
        index.check = expired
        with self.assertRaises(TimeoutError):
            index.within(0, 10)
        with self.assertRaises(TimeoutError):
            index.enclosing(1, 2)

    def test_cached_queries_still_obey_expired_deadlines(self):
        syntax = ownership_syntax.OwnershipSyntax(b"", [], time.monotonic() + 30)
        queries = (
            lambda: syntax.imported_names(("node:fs",), "createReadStream"),
            lambda: syntax.helper_candidates(("pipe",)),
            lambda: syntax.calling_functions("helper"),
        )
        for query in queries:
            query()
        syntax.deadline = time.monotonic() - 1
        for index, query in enumerate(queries):
            with self.subTest(query=index), self.assertRaises(TimeoutError):
                query()

    def test_source_indexes_are_released_without_waiting_for_cyclic_gc(self):
        was_enabled = gc.isenabled()
        gc.disable()
        try:
            row = {
                "ruleId": "id",
                "text": "value",
                "range": {"byteOffset": {"start": 0, "end": 5}},
            }
            syntax = ownership_syntax.OwnershipSyntax(
                b"value", [row], time.monotonic() + 30
            )
            syntax.index("id")
            reference = weakref.ref(syntax)
            del syntax
            self.assertIsNone(reference())
        finally:
            if was_enabled:
                gc.enable()

    def test_candidate_filters_keep_global_shadow_mutation_and_escape_checks(self):
        cases = (
            (
                stream_ownership,
                "stream_ownership/broken-owner.ts",
                "function unrelated() { const streamExport = () => {}; }",
            ),
            (
                stream_ownership,
                "stream_ownership/broken-owner.ts",
                "function unrelated() { streamExport = () => {}; }",
            ),
            (
                listener_ownership,
                "listener_ownership/discarded.ts",
                "function unrelated() { const attach = () => {}; }",
            ),
            (
                listener_ownership,
                "listener_ownership/discarded.ts",
                "function unrelated() { return updates; }",
            ),
        )
        for module, name, suffix in cases:
            with self.subTest(name=name, suffix=suffix):
                raw = (FIXTURES / name).read_bytes() + b"\n" + suffix.encode()
                deadline = time.monotonic() + 30
                rows = module._syntax(raw, self.command, deadline)
                cls = (
                    stream_ownership.Ownership
                    if module is stream_ownership
                    else listener_ownership.ListenerOwnership
                )
                syntax = cls(raw, rows, deadline)
                findings = syntax.findings(Path("source.ts"), {"id": name})
                if module is listener_ownership:
                    findings += listener_flow.DisposerFlow(syntax).findings(
                        Path("source.ts"), {"id": name}
                    )
                self.assertEqual(findings, [])
