"""Precision tests for bounded safe PyYAML loader proof in learned-unsafe-deserialization-python."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

from src.cli.scanner import ZeroNitScanner

ROOT = Path(__file__).resolve().parents[1]
RULE_ID = "learned-unsafe-deserialization-python"


class SafeYamlLoaderPrecisionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanner = ZeroNitScanner(scope="all")

    def scan(self, source: str):
        return self.scanner.scan_snippet(source, language="python")

    def assert_clean(self, result, label: str = ""):
        self.assertFalse(result.has_error, f"{label}: {result.error_message}")
        self.assertTrue(result.clean, f"{label}: unexpected matches {[m.rule_id for m in result.matches]}")

    def assert_single_deser(self, result, label: str = ""):
        self.assertFalse(result.has_error, f"{label}: {result.error_message}")
        matches = [m for m in result.matches if m.rule_id == RULE_ID]
        self.assertEqual(len(matches), 1, f"{label}: expected 1 {RULE_ID}, got {[m.rule_id for m in result.matches]}")

    def test_pinned_test_learned_rules_is_clean_through_ordinary_cli_scope_all(self):
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(ROOT / "zeronit.py"),
                "scan",
                str(ROOT / "tests" / "test_learned_rules.py"),
                "--scope",
                "all",
                "--json",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=40,
        )
        self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}\nstdout={proc.stdout}")
        wire = json.loads(proc.stdout)
        self.assertTrue(wire["clean"], wire["matches"])
        self.assertEqual(wire["defectCount"], 0)
        self.assertEqual(wire["skippedFiles"], [])
        self.assertIsNone(wire["errorMessage"])
        self.assertEqual(wire["ruleSuppressedFindings"], 0)

    def test_proven_safe_custom_loaders_and_mapping_delegation_are_quiet(self):
        cases = {
            "duplicate_key_subclass_load_all": (
                "import yaml\n"
                "def parse_all(raw):\n"
                "    class StrictMapLoader(yaml.SafeLoader):\n"
                "        pass\n"
                "    def check_map(loader, node, deep=False):\n"
                "        seen = set()\n"
                "        for key_node, _ in node.value:\n"
                "            key = loader.construct_object(key_node, deep=deep)\n"
                "            if key in seen:\n"
                "                raise ValueError(f'duplicate {key!r}')\n"
                "            seen.add(key)\n"
                "        return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)\n"
                "    StrictMapLoader.add_constructor(\n"
                "        yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,\n"
                "        check_map,\n"
                "    )\n"
                "    return list(yaml.load_all(raw, Loader=StrictMapLoader))\n"
            ),
            "duplicate_key_subclass_positional_loader": (
                "import yaml\n"
                "from yaml import CSafeLoader\n"
                "from yaml.resolver import BaseResolver\n"
                "class UniqueKeyLoader(CSafeLoader):\n"
                "    '''Rejects duplicate mapping keys.'''\n"
                "def _unique_map(loader, node, deep=False):\n"
                "    keys = set()\n"
                "    for k_node, _ in node.value:\n"
                "        k = loader.construct_object(k_node, deep=deep)\n"
                "        if k in keys:\n"
                "            raise ValueError('dup')\n"
                "        keys.add(k)\n"
                "    return CSafeLoader.construct_mapping(loader, node, deep=deep)\n"
                "UniqueKeyLoader.add_constructor(BaseResolver.DEFAULT_MAPPING_TAG, _unique_map)\n"
                "def load_cfg(raw):\n"
                "    return yaml.load(raw, UniqueKeyLoader)\n"
            ),
            "explicit_yaml_map_tag_literal": (
                "import yaml\n"
                "class SafeMapLoader(yaml.SafeLoader):\n"
                "    pass\n"
                "def _map(loader, node, deep=False):\n"
                "    return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)\n"
                "SafeMapLoader.add_constructor('tag:yaml.org,2002:map', _map)\n"
                "def parse(raw):\n"
                "    return yaml.load(raw, Loader=SafeMapLoader)\n"
            ),
            "plain_safeloader_subclass_no_constructors": (
                "import yaml\n"
                "class PlainSafe(yaml.SafeLoader):\n"
                "    pass\n"
                "def parse(raw):\n"
                "    return yaml.load(raw, Loader=PlainSafe)\n"
            ),
            "plain_csafeloader_alias": (
                "import yaml\n"
                "MY_LOADER = yaml.CSafeLoader\n"
                "def parse(raw):\n"
                "    return yaml.load(raw, Loader=MY_LOADER)\n"
            ),
            "chained_safe_subclass": (
                "import yaml\n"
                "class Level1(yaml.SafeLoader):\n"
                "    pass\n"
                "class Level2(Level1):\n"
                "    pass\n"
                "def parse(raw):\n"
                "    return yaml.load(raw, Loader=Level2)\n"
            ),
            "from_yaml_import_safeloader_alias": (
                "import yaml\n"
                "from yaml import SafeLoader as SL\n"
                "class StrictLoader(SL):\n"
                "    pass\n"
                "def parse(raw):\n"
                "    return yaml.load(raw, Loader=StrictLoader)\n"
            ),
        }
        for label, source in cases.items():
            with self.subTest(case=label):
                self.assert_clean(self.scan(source), label)

        # Runtime sanity check: benign duplicate-key YAML raises ValueError, valid YAML parses cleanly.
        ns: dict = {}
        exec(compile(cases["duplicate_key_subclass_load_all"], "<dup_check>", "exec"), ns)
        self.assertEqual(ns["parse_all"]("a: 1\nb: 2\n"), [{"a": 1, "b": 2}])
        with self.assertRaises(ValueError):
            ns["parse_all"]("a: 1\na: 2\n")

    def test_unsafe_and_adversarial_loaders_remain_detected(self):
        cases = {
            "no_loader": (
                "import yaml\n"
                "def parse(raw):\n"
                "    return yaml.load(raw)\n"
            ),
            "unsafe_loader_direct": (
                "import yaml\n"
                "def parse(raw):\n"
                "    return yaml.load(raw, Loader=yaml.UnsafeLoader)\n"
            ),
            "full_loader_direct": (
                "import yaml\n"
                "def parse(raw):\n"
                "    return yaml.load(raw, Loader=yaml.FullLoader)\n"
            ),
            "subclass_of_unsafe_loader": (
                "import yaml\n"
                "class BadSub(yaml.UnsafeLoader):\n"
                "    pass\n"
                "def parse(raw):\n"
                "    return yaml.load(raw, Loader=BadSub)\n"
            ),
            "subclass_of_full_loader": (
                "import yaml\n"
                "class BadFull(yaml.FullLoader):\n"
                "    pass\n"
                "def parse(raw):\n"
                "    return yaml.load(raw, Loader=BadFull)\n"
            ),
            "subclass_of_default_loader": (
                "import yaml\n"
                "class BadDefault(yaml.Loader):\n"
                "    pass\n"
                "def parse(raw):\n"
                "    return yaml.load(raw, Loader=BadDefault)\n"
            ),
            "lookalike_local_safeloader_base": (
                "import yaml\n"
                "class SafeLoader(yaml.UnsafeLoader):\n"
                "    pass\n"
                "class Sub(SafeLoader):\n"
                "    pass\n"
                "def parse(raw):\n"
                "    return yaml.load(raw, Loader=Sub)\n"
            ),
            "foreign_imported_safeloader_base": (
                "import yaml\n"
                "from custom_yaml import SafeLoader\n"
                "class Sub(SafeLoader):\n"
                "    pass\n"
                "def parse(raw):\n"
                "    return yaml.load(raw, Loader=Sub)\n"
            ),
            "unknown_external_loader": (
                "import yaml\n"
                "from external_mod import CustomLoader\n"
                "def parse(raw):\n"
                "    return yaml.load(raw, Loader=CustomLoader)\n"
            ),
            "safeloader_subclass_with_custom_tag_constructor": (
                "import yaml\n"
                "class CustomTagLoader(yaml.SafeLoader):\n"
                "    pass\n"
                "def _ctor(loader, node):\n"
                "    return yaml.SafeLoader.construct_mapping(loader, node)\n"
                "CustomTagLoader.add_constructor('!custom', _ctor)\n"
                "def parse(raw):\n"
                "    return yaml.load(raw, Loader=CustomTagLoader)\n"
            ),
            "safeloader_subclass_with_arbitrary_callback_call": (
                "import yaml\n"
                "def external_helper(x):\n"
                "    return x\n"
                "class CustomLoader(yaml.SafeLoader):\n"
                "    pass\n"
                "def _ctor(loader, node, deep=False):\n"
                "    external_helper(node)\n"
                "    return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)\n"
                "CustomLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _ctor)\n"
                "def parse(raw):\n"
                "    return yaml.load(raw, Loader=CustomLoader)\n"
            ),
            "safeloader_subclass_with_add_multi_constructor": (
                "import yaml\n"
                "class MultiLoader(yaml.SafeLoader):\n"
                "    pass\n"
                "def _ctor(loader, suffix, node):\n"
                "    return node\n"
                "MultiLoader.add_multi_constructor('!tag:', _ctor)\n"
                "def parse(raw):\n"
                "    return yaml.load(raw, Loader=MultiLoader)\n"
            ),
            "safeloader_subclass_reassigned_to_unsafe": (
                "import yaml\n"
                "class MyLoader(yaml.SafeLoader):\n"
                "    pass\n"
                "MyLoader = yaml.UnsafeLoader\n"
                "def parse(raw):\n"
                "    return yaml.load(raw, Loader=MyLoader)\n"
            ),
            "alias_reassigned_to_unsafe": (
                "import yaml\n"
                "MY_LOADER = yaml.SafeLoader\n"
                "MY_LOADER = yaml.UnsafeLoader\n"
                "def parse(raw):\n"
                "    return yaml.load(raw, Loader=MY_LOADER)\n"
            ),
            "provider_safeloader_mutated": (
                "import yaml\n"
                "yaml.SafeLoader = yaml.UnsafeLoader\n"
                "class MyLoader(yaml.SafeLoader):\n"
                "    pass\n"
                "def parse(raw):\n"
                "    return yaml.load(raw, Loader=MyLoader)\n"
            ),
            "provider_construct_mapping_mutated": (
                "import yaml\n"
                "yaml.SafeLoader.construct_mapping = lambda *a, **kw: {}\n"
                "class MyLoader(yaml.SafeLoader):\n"
                "    pass\n"
                "def _map(loader, node, deep=False):\n"
                "    return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)\n"
                "MyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _map)\n"
                "def parse(raw):\n"
                "    return yaml.load(raw, Loader=MyLoader)\n"
            ),
            "class_body_overrides_method": (
                "import yaml\n"
                "class CustomBody(yaml.SafeLoader):\n"
                "    def construct_mapping(self, node, deep=False):\n"
                "        return {}\n"
                "def parse(raw):\n"
                "    return yaml.load(raw, Loader=CustomBody)\n"
            ),
            "loader_escaped_to_unknown_mutator": (
                "import yaml\n"
                "class EscapedLoader(yaml.SafeLoader):\n"
                "    pass\n"
                "register_more(EscapedLoader)\n"
                "def parse(raw):\n"
                "    return yaml.load(raw, Loader=EscapedLoader)\n"
            ),
            "decorated_loader_class": (
                "import yaml\n"
                "@add_stuff\n"
                "class DecoratedLoader(yaml.SafeLoader):\n"
                "    pass\n"
                "def parse(raw):\n"
                "    return yaml.load(raw, Loader=DecoratedLoader)\n"
            ),
            "dynamic_eval_prevents_safe_suppression": (
                "import yaml\n"
                "eval('1')\n"
                "class DynLoader(yaml.SafeLoader):\n"
                "    pass\n"
                "def parse(raw):\n"
                "    return yaml.load(raw, Loader=DynLoader)\n"
            ),
            "star_kwargs_could_override_loader": (
                "import yaml\n"
                "class PlainSafe(yaml.SafeLoader):\n"
                "    pass\n"
                "def parse(raw, extra):\n"
                "    return yaml.load(raw, Loader=PlainSafe, **extra)\n"
            ),
            "callback_rebound_before_registration": (
                "import yaml\n"
                "class MyLoader(yaml.SafeLoader):\n"
                "    pass\n"
                "def _map(loader, node, deep=False):\n"
                "    return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)\n"
                "_map = custom_ctor\n"
                "MyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _map)\n"
                "def parse(raw):\n"
                "    return yaml.load(raw, Loader=MyLoader)\n"
            ),
            "safe_and_unsafe_in_same_file_retains_unsafe": (
                "import yaml\n"
                "class PlainSafe(yaml.SafeLoader):\n"
                "    pass\n"
                "def parse_both(raw):\n"
                "    a = yaml.load(raw, Loader=PlainSafe)\n"
                "    b = yaml.load(raw, Loader=yaml.UnsafeLoader)\n"
                "    return a, b\n"
            ),
            "alias_mutated_via_add_constructor": (
                "import yaml\n"
                "MY_LOADER = yaml.SafeLoader\n"
                "MY_LOADER.add_constructor('!custom', lambda l, n: n)\n"
                "def parse(raw):\n"
                "    return yaml.load(raw, Loader=MY_LOADER)\n"
            ),
            "base_safeloader_mutated_via_add_constructor": (
                "import yaml\n"
                "yaml.SafeLoader.add_constructor('!custom', lambda l, n: n)\n"
                "class Sub(yaml.SafeLoader):\n"
                "    pass\n"
                "def parse(raw):\n"
                "    return yaml.load(raw, Loader=Sub)\n"
            ),
            "loader_passed_to_non_yaml_load_helper": (
                "import yaml\n"
                "class Sub(yaml.SafeLoader):\n"
                "    pass\n"
                "def parse(raw, helper):\n"
                "    helper.load(raw, Loader=Sub)\n"
                "    return yaml.load(raw, Loader=Sub)\n"
            ),
        }
        for label, source in cases.items():
            with self.subTest(case=label):
                self.assert_single_deser(self.scan(source), label)

    def test_source_change_and_size_limit_during_yaml_proof_are_incomplete(self):
        from src.cli import yaml_loader_safety

        sample = (
            "import yaml\n"
            "class PlainSafe(yaml.SafeLoader):\n"
            "    pass\n"
            "def parse(raw):\n"
            "    return yaml.load(raw, Loader=PlainSafe)\n"
        )
        orig = yaml_loader_safety.YamlLoaderProof.is_safe_call
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sample.py"
            p.write_text(sample, encoding="utf-8")

            def mutate(proof_self, call):
                out = orig(proof_self, call)
                proof_self.path.write_text(sample + "# mutated\n", encoding="utf-8")
                return out

            with patch.object(yaml_loader_safety.YamlLoaderProof, "is_safe_call", mutate):
                res = self.scanner.scan_paths([p])
            self.assertTrue(res.has_error)
            self.assertEqual(res.exit_code, 2)
            # Candidate must be retained on incomplete verification, never silently dropped.
            self.assertTrue(any(m.rule_id == RULE_ID for m in res.matches))

            p.write_text(sample, encoding="utf-8")
            with patch.object(yaml_loader_safety, "MAX_SOURCE", 10):
                res = self.scanner.scan_paths([p])
            self.assertTrue(res.has_error)
            self.assertEqual(res.exit_code, 2)
            self.assertTrue(any(m.rule_id == RULE_ID for m in res.matches))


if __name__ == "__main__":
    unittest.main()
