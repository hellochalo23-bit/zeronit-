"""Independent offline tests for LOGIC-4 conditional keys-view deletion."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from src.cli.scanner import ZeroNitScanner

ROOT = Path(__file__).resolve().parents[1]
RULE_ID = "logic-4-python"
STAGE = "python-live-mapping-view"
MECHANISM = "conditional-keys-view-deletion"


def _keys_loop(mapping: str = "mapping", key: str = "key", iter_expr: str | None = None,
               indent: str = "") -> str:
    source_iter = iter_expr if iter_expr is not None else f"{mapping}.keys()"
    return (
        f"{indent}for {key} in {source_iter}:\n"
        f"{indent}    if {mapping}[{key}] is None:\n"
        f"{indent}        del {mapping}[{key}]\n"
    )


def _target_matches(matches):
    return [
        match for match in matches
        if match.rule_id == RULE_ID
        and match.match_data.get("verification", {}).get("mechanism") == MECHANISM
    ]


class MappingKeysNeonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanner = ZeroNitScanner(scope="all")

    def scan(self, source: str):
        return self.scanner.scan_snippet(source, language="python")

    def assert_unsafe_target(self, result, expected_provider: str | None = None):
        self.assertFalse(result.has_error, result.error_message)
        self.assertEqual(result.exit_code, 1)
        self.assertFalse(result.clean)
        logic4 = [m for m in result.matches if m.rule_id == RULE_ID]
        self.assertEqual(len(logic4), 1, f"expected one {RULE_ID} finding, got {[m.rule_id for m in logic4]}")
        verification = logic4[0].match_data.get("verification", {})
        self.assertEqual(verification.get("stage"), STAGE)
        self.assertEqual(verification.get("mechanism"), MECHANISM)
        self.assertIsInstance(verification.get("provider"), str)
        self.assertTrue(verification.get("provider"))
        if expected_provider is not None:
            self.assertEqual(verification.get("provider"), expected_provider)

    def assert_incomplete_without_target(self, result):
        self.assertTrue(result.has_error, "expected incomplete scan (exit 2) for unverified provider")
        self.assertEqual(result.exit_code, 2)
        self.assertFalse(result.clean)
        self.assertEqual(_target_matches(result.matches), [])

    def test_runtime_witness_dict_and_ordered_dict_first_element_removal(self):
        cases = [
            (
                "dict",
                "",
                'mapping = {"first": None, "second": 1, "third": 2}\n',
                "dictionary changed size during iteration",
                "builtins.dict literal",
            ),
            (
                "OrderedDict",
                "from collections import OrderedDict\n",
                'mapping = OrderedDict([("first", None), ("second", 1), ("third", 2)])\n',
                "OrderedDict mutated during iteration",
                "collections.OrderedDict",
            ),
        ]
        for label, prefix, setup, symptom, provider in cases:
            broken_src = prefix + setup + _keys_loop()
            repaired_src = prefix + setup + _keys_loop(iter_expr="list(mapping.keys())")
            with self.subTest(container=label):
                broken_ns: dict = {}
                with self.assertRaises(RuntimeError) as ctx:
                    exec(compile(broken_src, f"<{label}_broken>", "exec"), broken_ns)
                self.assertIn(symptom, str(ctx.exception))

                repaired_ns: dict = {}
                exec(compile(repaired_src, f"<{label}_repaired>", "exec"), repaired_ns)
                self.assertEqual(list(repaired_ns["mapping"].items()), [("second", 1), ("third", 2)])

                self.assert_unsafe_target(self.scan(broken_src), expected_provider=provider)
                repaired_result = self.scan(repaired_src)
                self.assertTrue(
                    repaired_result.clean,
                    repaired_result.error_message or [m.rule_id for m in repaired_result.matches],
                )

    def test_known_unsafe_constructors_renamed_identifiers_and_scopes(self):
        cases = [
            (
                "module_dict_literal_renamed",
                'headers = {"drop": None, "keep": 1}\n' + _keys_loop("headers", "name"),
                "builtins.dict literal",
            ),
            (
                "module_dict_call_keywords",
                "headers = dict(drop=None, keep=1)\n" + _keys_loop("headers", "name"),
                "builtins.dict",
            ),
            (
                "module_dict_call_positional",
                'headers = dict([("drop", None), ("keep", 1)])\n' + _keys_loop("headers", "name"),
                "builtins.dict",
            ),
            (
                "module_ordered_dict",
                "from collections import OrderedDict\n"
                "records = OrderedDict(drop=None, keep=1)\n" + _keys_loop("records", "entry"),
                "collections.OrderedDict",
            ),
            (
                "module_ordered_dict_alias",
                "from collections import OrderedDict as OMap\n"
                "records = OMap(drop=None, keep=1)\n" + _keys_loop("records", "entry"),
                "collections.OrderedDict",
            ),
            (
                "function_direct_scope_dict_literal",
                "def prune_env():\n"
                '    env = {"drop": None, "keep": 1}\n'
                + _keys_loop("env", "var", indent="    ")
                + "    return env\n",
                "builtins.dict literal",
            ),
            (
                "async_function_direct_scope_dict_literal",
                "async def prune_env():\n"
                '    env = {"drop": None, "keep": 1}\n'
                + _keys_loop("env", "var", indent="    ")
                + "    return env\n",
                "builtins.dict literal",
            ),
            (
                "function_default_constructor_dict",
                "def build(factory=dict):\n"
                "    data = factory(drop=None, keep=1)\n"
                + _keys_loop("data", "field", indent="    ")
                + "    return data\n",
                "builtins.dict",
            ),
            (
                "function_default_constructor_ordered_dict",
                "from collections import OrderedDict\n"
                "def build(factory=OrderedDict):\n"
                "    data = factory(drop=None, keep=1)\n"
                + _keys_loop("data", "field", indent="    ")
                + "    return data\n",
                "collections.OrderedDict",
            ),
        ]
        for label, source, provider in cases:
            with self.subTest(case=label):
                self.assert_unsafe_target(self.scan(source), expected_provider=provider)

    def test_quiet_complete_controls(self):
        cases = [
            (
                "list_snapshot",
                'mapping = {"drop": None, "keep": 1}\n' + _keys_loop(iter_expr="list(mapping.keys())"),
            ),
            (
                "tuple_snapshot",
                'mapping = {"drop": None, "keep": 1}\n' + _keys_loop(iter_expr="tuple(mapping.keys())"),
            ),
            (
                "copy_keys",
                'mapping = {"drop": None, "keep": 1}\n' + _keys_loop(iter_expr="mapping.copy().keys()"),
            ),
            (
                "value_assignment_instead_of_delete",
                'mapping = {"drop": None, "keep": 1}\n'
                "for key in mapping.keys():\n"
                "    if mapping[key] is None:\n"
                "        mapping[key] = 0\n",
            ),
            (
                "different_delete_receiver",
                'mapping = {"drop": None, "keep": 1}\n'
                'other = {"drop": 1}\n'
                "for key in mapping.keys():\n"
                "    if mapping[key] is None:\n"
                "        del other[key]\n",
            ),
            (
                "different_condition_receiver",
                'mapping = {"drop": None, "keep": 1}\n'
                'other = {"drop": None, "keep": 1}\n'
                "for key in mapping.keys():\n"
                "    if other[key] is None:\n"
                "        del mapping[key]\n",
            ),
            (
                "different_lookup_key",
                'mapping = {"drop": None, "keep": 1}\n'
                'other_key = "drop"\n'
                "for key in mapping.keys():\n"
                "    if mapping[other_key] is None:\n"
                "        del mapping[key]\n",
            ),
            (
                "different_delete_key",
                'mapping = {"drop": None, "keep": 1}\n'
                'other_key = "drop"\n'
                "for key in mapping.keys():\n"
                "    if mapping[key] is None:\n"
                "        del mapping[other_key]\n",
            ),
            (
                "empty_dict_literal",
                "mapping = {}\n" + _keys_loop(),
            ),
            (
                "no_none_dict_literal",
                'mapping = {"keep": 1, "also": 2}\n' + _keys_loop(),
            ),
            (
                "no_none_dict_call",
                "mapping = dict(keep=1, also=2)\n" + _keys_loop(),
            ),
            (
                "empty_ordered_dict",
                "from collections import OrderedDict\n"
                "mapping = OrderedDict()\n" + _keys_loop(),
            ),
            (
                "custom_snapshot_keys_provider",
                "class SnapshotMap(dict):\n"
                "    def keys(self):\n"
                "        return list(super().keys())\n"
                'mapping = SnapshotMap(drop=None, keep=1)\n' + _keys_loop(),
            ),
            (
                "loop_inside_string_literal",
                'text = """\nmapping = {"drop": None, "keep": 1}\n' + _keys_loop() + '"""\n',
            ),
        ]
        for label, source in cases:
            with self.subTest(case=label):
                result = self.scan(source)
                self.assertFalse(result.has_error, f"{label}: {result.error_message}")
                self.assertEqual(result.exit_code, 0, f"{label}: {[m.rule_id for m in result.matches]}")
                self.assertTrue(result.clean)
                self.assertEqual([m for m in result.matches if m.rule_id == RULE_ID], [])

    def test_out_of_scope_bodies_and_predicates_do_not_acquire_keys_view_finding(self):
        cases = [
            (
                "extra_statement_before_if",
                'mapping = {"drop": None, "keep": 1}\n'
                "for key in mapping.keys():\n"
                "    seen = key\n"
                "    if mapping[key] is None:\n"
                "        del mapping[key]\n",
            ),
            (
                "extra_statement_after_if",
                'mapping = {"drop": None, "keep": 1}\n'
                "count = 0\n"
                "for key in mapping.keys():\n"
                "    if mapping[key] is None:\n"
                "        del mapping[key]\n"
                "    count += 1\n",
            ),
            (
                "extra_statement_inside_if",
                'mapping = {"drop": None, "keep": 1}\n'
                "removed = []\n"
                "for key in mapping.keys():\n"
                "    if mapping[key] is None:\n"
                "        removed.append(key)\n"
                "        del mapping[key]\n",
            ),
            (
                "break_after_delete",
                'mapping = {"drop": None, "keep": 1}\n'
                "for key in mapping.keys():\n"
                "    if mapping[key] is None:\n"
                "        del mapping[key]\n"
                "        break\n",
            ),
            (
                "return_after_delete",
                "def drop_one():\n"
                '    mapping = {"drop": None, "keep": 1}\n'
                "    for key in mapping.keys():\n"
                "        if mapping[key] is None:\n"
                "            del mapping[key]\n"
                "            return mapping\n",
            ),
            (
                "if_with_else_branch",
                'mapping = {"drop": None, "keep": 1}\n'
                "for key in mapping.keys():\n"
                "    if mapping[key] is None:\n"
                "        del mapping[key]\n"
                "    else:\n"
                "        mapping[key] = mapping[key]\n",
            ),
            (
                "equality_none_predicate",
                'mapping = {"drop": None, "keep": 1}\n'
                "for key in mapping.keys():\n"
                "    if mapping[key] == None:\n"
                "        del mapping[key]\n",
            ),
            (
                "is_not_none_predicate",
                'mapping = {"drop": None, "keep": 1}\n'
                "for key in mapping.keys():\n"
                "    if mapping[key] is not None:\n"
                "        del mapping[key]\n",
            ),
            (
                "get_is_none_predicate",
                'mapping = {"drop": None, "keep": 1}\n'
                "for key in mapping.keys():\n"
                "    if mapping.get(key) is None:\n"
                "        del mapping[key]\n",
            ),
            (
                "falsy_predicate",
                'mapping = {"drop": None, "keep": 1}\n'
                "for key in mapping.keys():\n"
                "    if not mapping[key]:\n"
                "        del mapping[key]\n",
            ),
            (
                "keys_view_alias",
                'mapping = {"drop": None, "keep": 1}\n'
                "keys_view = mapping.keys()\n"
                "for key in keys_view:\n"
                "    if mapping[key] is None:\n"
                "        del mapping[key]\n",
            ),
            (
                "pop_instead_of_delete",
                'mapping = {"drop": None, "keep": 1}\n'
                "for key in mapping.keys():\n"
                "    if mapping[key] is None:\n"
                "        mapping.pop(key)\n",
            ),
            (
                "clear_instead_of_delete",
                'mapping = {"drop": None, "keep": 1}\n'
                "for key in mapping.keys():\n"
                "    if mapping[key] is None:\n"
                "        mapping.clear()\n",
            ),
            (
                "update_instead_of_delete",
                'mapping = {"drop": None, "keep": 1}\n'
                "for key in mapping.keys():\n"
                "    if mapping[key] is None:\n"
                "        mapping.update({})\n",
            ),
        ]
        for label, source in cases:
            with self.subTest(case=label):
                result = self.scan(source)
                self.assertFalse(result.has_error, f"{label}: {result.error_message}")
                self.assertEqual(_target_matches(result.matches), [], f"{label}: unexpected {MECHANISM} finding")

    def test_unknown_shadowed_rebound_and_escaped_providers_are_incomplete(self):
        cases = [
            (
                "function_parameter",
                "def prune(headers):\n" + _keys_loop("headers", "name", indent="    "),
            ),
            (
                "async_function_parameter",
                "async def prune(headers):\n" + _keys_loop("headers", "name", indent="    "),
            ),
            (
                "unknown_provider_call",
                "headers = load_headers()\n" + _keys_loop("headers", "name"),
            ),
            (
                "unknown_ordered_dict_import",
                "from custom_maps import OrderedDict\n"
                "headers = OrderedDict(drop=None, keep=1)\n" + _keys_loop("headers", "name"),
            ),
            (
                "shadowed_dict_constructor",
                "dict = custom_dict\n"
                "headers = dict(drop=None, keep=1)\n" + _keys_loop("headers", "name"),
            ),
            (
                "rebound_mapping_identifier",
                'headers = {"drop": None, "keep": 1}\n'
                "headers = load_headers()\n" + _keys_loop("headers", "name"),
            ),
            (
                "escaped_mapping_before_loop",
                'headers = {"drop": None, "keep": 1}\n'
                "register(headers)\n" + _keys_loop("headers", "name"),
            ),
            (
                "updated_literal_before_loop",
                'headers = {"drop": None, "keep": 1}\n'
                'headers.update({"extra": 2})\n' + _keys_loop("headers", "name"),
            ),
            (
                "enclosing_shadow_of_dict",
                "class SnapshotMap(dict):\n"
                "    def keys(self):\n"
                "        return list(super().keys())\n"
                "def outer(dict):\n"
                "    def inner():\n"
                "        data = dict(drop=None, keep=1)\n"
                + _keys_loop("data", "k", indent="        ")
                + "        return data\n"
                "    return inner()\n",
            ),
            (
                "rebound_default_constructor",
                "def prune(factory=dict):\n"
                "    factory = custom_dict\n"
                "    data = factory(drop=None, keep=1)\n"
                + _keys_loop("data", "k", indent="    ")
                + "    return data\n",
            ),
        ]
        for label, source in cases:
            with self.subTest(case=label):
                self.assert_incomplete_without_target(self.scan(source))

    def test_incomplete_keys_loop_preserves_independent_findings(self):
        cases = [
            (
                "independent_list_remove",
                "headers = load_headers()\n"
                + _keys_loop("headers", "name")
                + "items = [1, 2, 3]\n"
                "for item in items:\n"
                "    items.remove(item)\n",
            ),
            (
                "independent_direct_dict_del",
                "def prune(headers, other):\n"
                + _keys_loop("headers", "name", indent="    ")
                + "    for k in other:\n"
                "        del other[k]\n",
            ),
        ]
        for label, source in cases:
            with self.subTest(case=label):
                result = self.scan(source)
                self.assertTrue(result.has_error, f"{label}: expected incomplete scan")
                self.assertEqual(result.exit_code, 2)
                self.assertEqual(_target_matches(result.matches), [])
                independent = [
                    m for m in result.matches
                    if m.rule_id == RULE_ID
                    and m.match_data.get("verification", {}).get("mechanism") != MECHANISM
                ]
                self.assertEqual(len(independent), 1, f"{label}: expected independent {RULE_ID} finding to survive")

    def test_cli_exit_codes_and_json_verification_contract(self):
        cases = [
            (
                "unsafe",
                'headers = {"drop": None, "keep": 1}\n' + _keys_loop("headers", "name"),
                1,
                False,
            ),
            (
                "repaired",
                'headers = {"drop": None, "keep": 1}\n'
                + _keys_loop("headers", "name", iter_expr="list(headers.keys())"),
                0,
                True,
            ),
            (
                "unknown_param",
                "def prune(headers):\n" + _keys_loop("headers", "name", indent="    "),
                2,
                False,
            ),
            (
                "unknown_with_independent",
                "headers = load_headers()\n"
                + _keys_loop("headers", "name")
                + "items = [1, 2]\n"
                "for item in items:\n"
                "    items.remove(item)\n",
                2,
                False,
            ),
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
                if label == "unsafe":
                    self.assertEqual(len(matches), 1)
                    self.assertEqual(matches[0]["ruleId"], RULE_ID)
                    verification = matches[0]["match"].get("verification", {})
                    self.assertEqual(verification.get("stage"), STAGE)
                    self.assertEqual(verification.get("mechanism"), MECHANISM)
                elif label == "repaired":
                    self.assertEqual(matches, [])
                elif label == "unknown_param":
                    target = [
                        m for m in matches
                        if m.get("ruleId") == RULE_ID
                        and m.get("match", {}).get("verification", {}).get("mechanism") == MECHANISM
                    ]
                    self.assertEqual(target, [])
                elif label == "unknown_with_independent":
                    target = [
                        m for m in matches
                        if m.get("ruleId") == RULE_ID
                        and m.get("match", {}).get("verification", {}).get("mechanism") == MECHANISM
                    ]
                    independent = [
                        m for m in matches
                        if m.get("ruleId") == RULE_ID
                        and m.get("match", {}).get("verification", {}).get("mechanism") != MECHANISM
                    ]
                    self.assertEqual(target, [])
                    self.assertEqual(len(independent), 1)

    def test_existing_logic4_shapes_remain_distinct(self):
        direct = self.scan("for key in mapping:\n    del mapping[key]\n")
        self.assertFalse(direct.has_error, direct.error_message)
        self.assertEqual(len(direct.matches), 1)
        self.assertEqual(direct.matches[0].rule_id, RULE_ID)
        self.assertNotIn("verification", direct.matches[0].match_data)

        items_src = (
            'mapping = {"drop": None, "keep": 1}\n'
            "for key, value in mapping.items():\n"
            "    if value is None:\n"
            "        del mapping[key]\n"
        )
        items_result = self.scan(items_src)
        self.assertFalse(items_result.has_error, items_result.error_message)
        self.assertEqual(len(items_result.matches), 1)
        self.assertEqual(items_result.matches[0].rule_id, RULE_ID)
        verification = items_result.matches[0].match_data.get("verification", {})
        self.assertEqual(verification.get("stage"), STAGE)
        self.assertEqual(verification.get("mechanism"), "conditional-items-view-deletion")


if __name__ == "__main__":
    unittest.main()
