"""Independent offline tests for LOGIC-5 ValueError/IndexError disjunction handling."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from src.cli.scanner import ZeroNitScanner

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "exception_disjunction"
RULE_ID = "logic-5-python"
STAGE = "python-exception-disjunction"
MECHANISM = "boolean-exception-class-selection"

INDEPENDENT_MUTABLE_DEFAULT = (
    "def collect(item, bucket=[]):\n"
    "    bucket.append(item)\n"
    "    return bucket\n"
)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _menu_snippet(
    handler_expr: str,
    *,
    categories: str = "consolidate_categs",
    option: str = "option",
    result: str = "sel_categ",
    indent: str = "",
) -> str:
    return (
        f"{indent}try:\n"
        f"{indent}    {result} = {categories}[int({option}) - 1]\n"
        f"{indent}except {handler_expr}:\n"
        f"{indent}    {result} = {option}\n"
    )


def _new_pair_matches(matches):
    return [
        m for m in matches
        if m.rule_id == RULE_ID
        and m.match_data.get("verification", {}).get("stage") == STAGE
    ]


class ExceptionDisjunctionNeonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.provenance = json.loads((FIXTURES / "PROVENANCE.json").read_text(encoding="utf-8"))
        cls.parent_src = (FIXTURES / "parent.py").read_text(encoding="utf-8")
        cls.repaired_src = (FIXTURES / "repaired.py").read_text(encoding="utf-8")
        cls.scanner = ZeroNitScanner(scope="all")

    def scan(self, source: str):
        return self.scanner.scan_snippet(source, language="python")

    def assert_certified_new_pair(self, result):
        self.assertFalse(result.has_error, result.error_message)
        self.assertEqual(result.exit_code, 1)
        self.assertFalse(result.clean)
        logic5 = [m for m in result.matches if m.rule_id == RULE_ID]
        self.assertEqual(len(logic5), 1, f"expected one {RULE_ID} finding, got {[m.rule_id for m in logic5]}")
        match = logic5[0]
        verification = match.match_data.get("verification", {})
        self.assertEqual(verification.get("stage"), STAGE)
        self.assertEqual(verification.get("mechanism"), MECHANISM)

        ver_text = repr(verification)
        self.assertIn("ValueError", ver_text)
        self.assertIn("IndexError", ver_text)
        self.assertIn("builtin", ver_text.lower())

        prescribed = str(match.rule_data.get("prescribedFix", ""))
        self.assertTrue(
            "(ValueError, IndexError)" in prescribed or "(IndexError, ValueError)" in prescribed,
            f"expected manual tuple fix mentioning ValueError/IndexError pair, got: {prescribed!r}",
        )

    def assert_incomplete_without_new_pair(self, result):
        self.assertTrue(result.has_error, "expected incomplete scan (has_error=True)")
        self.assertEqual(result.exit_code, 2)
        self.assertFalse(result.clean)
        self.assertEqual(_new_pair_matches(result.matches), [])

    def test_provenance_hashes_and_excerpt_shape(self):
        for key in ("repository", "source_path", "scope", "parent_commit", "repair_commit", "source_urls", "sha256"):
            self.assertIn(key, self.provenance)
            self.assertTrue(self.provenance[key])

        self.assertEqual(self.provenance["repository"], "Urbine/PostWizardX3")
        for variant, text in (("parent", self.parent_src), ("repaired", self.repaired_src)):
            path = FIXTURES / f"{variant}.py"
            with self.subTest(variant=variant):
                self.assertEqual(_sha256_file(path), self.provenance["sha256"][variant])
                self.assertEqual(len(text.splitlines()), 4)
                self.assertIn(self.provenance[f"{variant}_commit" if variant == "parent" else "repair_commit"], self.provenance["source_urls"][variant if variant == "parent" else "repair"])

    def test_pinned_menu_runtime_replay(self):
        parent_code = compile(self.parent_src, "<parent_menu>", "exec")
        repaired_code = compile(self.repaired_src, "<repaired_menu>", "exec")

        cases = [
            ("out_of_range_high", ["news", "events"], "3", IndexError, "3"),
            ("empty_list", [], "1", IndexError, "1"),
            ("valid_first", ["news", "events"], "1", None, "news"),
            ("valid_last", ["news", "events"], "2", None, "events"),
            ("text_fallback", ["news", "events"], "sports", None, "sports"),
        ]
        for label, categories, option, parent_exc, repaired_value in cases:
            with self.subTest(case=label):
                parent_ns = {"consolidate_categs": list(categories), "option": option}
                if parent_exc is not None:
                    with self.assertRaises(parent_exc):
                        exec(parent_code, parent_ns)
                else:
                    exec(parent_code, parent_ns)
                    self.assertEqual(parent_ns["sel_categ"], repaired_value)

                repaired_ns = {"consolidate_categs": list(categories), "option": option}
                exec(repaired_code, repaired_ns)
                self.assertEqual(repaired_ns["sel_categ"], repaired_value)

    def test_new_pair_positives_orders_parens_renames_and_scopes(self):
        cases = [
            ("pinned_parent", self.parent_src),
            ("reversed_with_parens", _menu_snippet("(IndexError or ValueError)")),
            ("unparenthesized_value_first", _menu_snippet("ValueError or IndexError")),
            ("unparenthesized_index_first", _menu_snippet("IndexError or ValueError")),
            (
                "renamed_variables",
                _menu_snippet("(ValueError or IndexError)", categories="choices", option="pick", result="selected"),
            ),
            (
                "function_scope",
                "def choose_category(choices, pick):\n"
                + _menu_snippet("(ValueError or IndexError)", categories="choices", option="pick", result="selected", indent="    ")
                + "    return selected\n",
            ),
            (
                "async_function_scope",
                "async def choose_category(choices, pick):\n"
                + _menu_snippet("(IndexError or ValueError)", categories="choices", option="pick", result="selected", indent="    ")
                + "    return selected\n",
            ),
        ]
        for label, source in cases:
            with self.subTest(case=label):
                self.assert_certified_new_pair(self.scan(source))

    def test_quiet_controls_and_unrelated_pairs(self):
        cases = [
            ("pinned_repaired_tuple", self.repaired_src),
            ("reversed_tuple", _menu_snippet("(IndexError, ValueError)")),
            ("string_literal", f'example = {self.parent_src!r}\n'),
            ("comment_line", "# except (ValueError or IndexError):\npass\n"),
            ("unrelated_key_index", _menu_snippet("(KeyError or IndexError)")),
            ("unrelated_lookup_runtime", _menu_snippet("(LookupError or RuntimeError)")),
            ("duplicate_value_error", _menu_snippet("(ValueError or ValueError)")),
            ("duplicate_index_error", _menu_snippet("(IndexError or IndexError)")),
        ]
        for label, source in cases:
            with self.subTest(case=label):
                result = self.scan(source)
                self.assertFalse(result.has_error, f"{label}: {result.error_message}")
                self.assertEqual(result.exit_code, 0, f"{label}: {[m.rule_id for m in result.matches]}")
                self.assertTrue(result.clean)
                self.assertEqual(result.matches, [])

    def test_existing_value_error_type_error_behavior_unchanged(self):
        cases = [
            (
                "value_or_type",
                'try:\n    raise TypeError("bad")\nexcept ValueError or TypeError:\n    pass\n',
            ),
            (
                "type_or_value",
                'try:\n    raise ValueError("bad")\nexcept TypeError or ValueError:\n    pass\n',
            ),
        ]
        for label, source in cases:
            with self.subTest(case=label):
                result = self.scan(source)
                self.assertFalse(result.has_error, f"{label}: {result.error_message}")
                self.assertEqual(result.exit_code, 1)
                self.assertEqual([m.rule_id for m in result.matches], [RULE_ID])
                self.assertNotEqual(
                    result.matches[0].match_data.get("verification", {}).get("stage"),
                    STAGE,
                )

    def test_multiple_handlers_and_class_body_are_incomplete(self):
        cases = [
            (
                "target_first_with_second_handler",
                _menu_snippet("(ValueError or IndexError)") + "except KeyError:\n    sel_categ = None\n",
            ),
            (
                "target_second_after_other_handler",
                "try:\n"
                "    sel_categ = consolidate_categs[int(option) - 1]\n"
                "except KeyError:\n"
                "    sel_categ = None\n"
                "except (IndexError or ValueError):\n"
                "    sel_categ = option\n",
            ),
            (
                "class_body_direct_scope",
                "class Menu:\n" + _menu_snippet("(ValueError or IndexError)", indent="    "),
            ),
        ]
        for label, source in cases:
            with self.subTest(case=label):
                self.assert_incomplete_without_new_pair(self.scan(source))

    def test_shadowed_rebound_and_dynamic_environments_are_incomplete(self):
        cases = [
            (
                "param_shadows_value_error",
                "def choose(consolidate_categs, option, ValueError):\n"
                + _menu_snippet("(ValueError or IndexError)", indent="    "),
            ),
            (
                "param_shadows_index_error",
                "def choose(consolidate_categs, option, IndexError):\n"
                + _menu_snippet("(ValueError or IndexError)", indent="    "),
            ),
            (
                "import_shadows_value_error",
                "from custom_errors import ValueError\n" + self.parent_src,
            ),
            (
                "assignment_shadows_index_error",
                "IndexError = RuntimeError\n" + self.parent_src,
            ),
            (
                "class_def_shadows_value_error",
                "class ValueError(Exception):\n    pass\n" + self.parent_src,
            ),
            (
                "delete_builtin_name",
                "del ValueError\n" + self.parent_src,
            ),
            (
                "global_mutation_environment",
                "def choose(consolidate_categs, option):\n"
                "    global ValueError\n"
                "    ValueError = RuntimeError\n"
                + _menu_snippet("(ValueError or IndexError)", indent="    "),
            ),
            (
                "nonlocal_mutation_environment",
                "def outer():\n"
                "    IndexError = RuntimeError\n"
                "    def inner(consolidate_categs, option):\n"
                "        nonlocal IndexError\n"
                + _menu_snippet("(ValueError or IndexError)", indent="        ")
                + "    return inner\n",
            ),
            (
                "wildcard_import",
                "from custom_errors import *\n" + self.parent_src,
            ),
            (
                "dynamic_eval_environment",
                "eval('1')\n" + self.parent_src,
            ),
            (
                "dynamic_exec_environment",
                "exec('pass')\n" + self.parent_src,
            ),
            (
                "dynamic_globals_environment",
                "ns = globals()\n" + self.parent_src,
            ),
            (
                "dynamic_locals_environment",
                "def choose(consolidate_categs, option):\n"
                "    ns = locals()\n"
                + _menu_snippet("(ValueError or IndexError)", indent="    "),
            ),
        ]
        for label, source in cases:
            with self.subTest(case=label):
                self.assert_incomplete_without_new_pair(self.scan(source))

    def test_unrelated_sibling_shadow_does_not_poison_builtin_handler(self):
        source = (
            "def unrelated(ValueError, IndexError):\n"
            "    return (ValueError, IndexError)\n\n"
            "def choose_category(choices, pick):\n"
            + _menu_snippet("(ValueError or IndexError)", categories="choices", option="pick", result="selected", indent="    ")
            + "    return selected\n"
        )
        self.assert_certified_new_pair(self.scan(source))

    def test_incomplete_provider_proof_retains_independent_finding(self):
        cases = [
            (
                "shadowed_import_with_mutable_default",
                "from custom_errors import ValueError\n"
                + self.parent_src
                + "\n"
                + INDEPENDENT_MUTABLE_DEFAULT,
            ),
            (
                "multiple_handlers_with_mutable_default",
                _menu_snippet("(ValueError or IndexError)")
                + "except KeyError:\n    sel_categ = None\n\n"
                + INDEPENDENT_MUTABLE_DEFAULT,
            ),
        ]
        for label, source in cases:
            with self.subTest(case=label):
                result = self.scan(source)
                self.assert_incomplete_without_new_pair(result)
                independent = [m for m in result.matches if m.rule_id != RULE_ID]
                self.assertTrue(
                    any(m.rule_id == "logic-1-python" for m in independent),
                    f"{label}: expected independent logic-1-python finding to survive, got {[m.rule_id for m in result.matches]}",
                )

    def test_cli_json_exit_codes_for_parent_repair_and_partial_result(self):
        partial_source = (
            "from custom_errors import ValueError\n"
            + self.parent_src
            + "\n"
            + INDEPENDENT_MUTABLE_DEFAULT
        )
        cases = [
            ("parent", self.parent_src, 1, False),
            ("repaired", self.repaired_src, 0, True),
            ("partial", partial_source, 2, False),
        ]
        for label, source, expected_rc, expected_clean in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / f"{label}.py"
                path.write_text(source, encoding="utf-8")
                proc = subprocess.run(
                    [sys.executable, str(ROOT / "zeronit.py"), "scan", str(path), "--scope", "all", "--json"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=30,
                )
                self.assertEqual(proc.returncode, expected_rc, f"{label}: {proc.stderr}\n{proc.stdout}")
                wire = json.loads(proc.stdout)
                self.assertEqual(wire["clean"], expected_clean)
                matches = wire["matches"]
                if label == "parent":
                    self.assertEqual(len(matches), 1)
                    self.assertEqual(matches[0]["ruleId"], RULE_ID)
                    verification = matches[0]["match"].get("verification", {})
                    self.assertEqual(verification.get("stage"), STAGE)
                    self.assertEqual(verification.get("mechanism"), MECHANISM)
                elif label == "repaired":
                    self.assertEqual(matches, [])
                elif label == "partial":
                    self.assertTrue(wire.get("errorMessage"))
                    new_pair = [
                        m for m in matches
                        if m.get("ruleId") == RULE_ID
                        and m.get("match", {}).get("verification", {}).get("stage") == STAGE
                    ]
                    self.assertEqual(new_pair, [])
                    self.assertTrue(
                        any(m.get("ruleId") == "logic-1-python" for m in matches),
                        f"expected logic-1-python to survive in partial JSON, got {[m.get('ruleId') for m in matches]}",
                    )


if __name__ == "__main__":
    unittest.main()
