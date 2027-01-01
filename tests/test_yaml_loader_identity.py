"""Provider aliases and positive builtin identity for YAML safety proofs."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from src.cli.scanner import ZeroNitScanner

ROOT = Path(__file__).resolve().parents[1]
RULE = 'learned-unsafe-deserialization-python'
LOAD = '\nclass Sub(yaml.SafeLoader): pass\ndef parse(raw): return yaml.load(raw, Loader=Sub)\n'


class YamlLoaderIdentityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanner = ZeroNitScanner(scope='all')

    def assert_count(self, source, count):
        result = self.scanner.scan_snippet(source, language='python')
        self.assertFalse(result.has_error, result.error_message)
        self.assertEqual(sum(m.rule_id == RULE for m in result.matches), count)
        self.assertEqual(result.rule_suppressed_findings, 0)

    def test_provider_mutations_propagate_across_import_and_assignment_aliases(self):
        for setup in [
            'import yaml as other\nother.SafeLoader = yaml.Loader',
            'from yaml import SafeLoader as Base\nBase.add_constructor("!custom", lambda loader,node: node)',
            'other = yaml\nother.SafeLoader = yaml.Loader',
            'other = yaml\nthird = other\nthird.SafeLoader = yaml.Loader',
            'Base = yaml.SafeLoader\nBase.add_constructor("!custom", lambda loader,node: node)',
            'import yaml as other\nBase = other.SafeLoader\nBase.add_constructor("!custom", lambda loader,node: node)',
            'from yaml.loader import SafeLoader as Base\nBase.add_constructor("!custom", lambda loader,node: node)',
            'other = yaml\nother.SafeLoader = yaml.Loader\nother = object()',
            'other, unused = yaml, None\nother.SafeLoader = yaml.Loader',
            'for other in [yaml]:\n    other.SafeLoader = yaml.Loader',
            'aliases = [yaml]\nfor other in aliases:\n    other.SafeLoader = yaml.Loader',
            'other = yaml if flag else foreign\nother.SafeLoader = yaml.Loader',
            'Base = yaml.SafeLoader\nBase.yaml_constructors["!custom"] = callback',
            'Base = yaml.SafeLoader\nregistry = Base.yaml_constructors\nregistry["!custom"] = callback',
            'other = yaml\ndef change():\n    other.SafeLoader = yaml.Loader',
            'holder.provider = yaml\nholder.provider.SafeLoader = yaml.Loader',
            'change(yaml)',
            'def helper(yaml, value=yaml.SafeLoader.add_constructor("!custom", callback)): pass',
            'helper = lambda yaml, value=yaml.SafeLoader.add_constructor("!custom", callback): None',
            'class Header(change(yaml)):\n    yaml = foreign',
            'register = yaml.SafeLoader.add_constructor\nregister("!custom", callback)',
            'registry = yaml.SafeLoader.yaml_constructors\nregistry.update({"!custom": callback})',
            'update = yaml.SafeLoader.yaml_constructors.update\nupdate({"!custom": callback})',
            'register = yaml.SafeLoader.add_constructor\nregister = other\nregister("!custom", callback)',
            'def helper(arg: (other := yaml)): pass\nother.SafeLoader = yaml.Loader',
            'registry = yaml.SafeLoader.yaml_constructors\nregistry |= {"!custom": callback}',
            'registry = yaml.SafeLoader.yaml_implicit_resolvers["a"]\nregistry.append(custom)',
            'class Header:\n    global yaml\n    yaml = foreign',
            'def change():\n    register = __import__("yaml").SafeLoader.add_constructor\n    register("!custom", callback)\nchange()',
            '__builtins__["__import__"] = custom',
            'import builtins as built\nbuilt.__import__ = custom',
            'import builtins as built\nbuilt.set = custom',
            'from builtins import __import__ as fetch\nregister = fetch("yaml").SafeLoader.add_constructor\nregister("!custom", callback)',
            'def change():\n    from importlib import import_module as fetch\n    register = fetch("yaml").SafeLoader.add_constructor\n    register("!custom", callback)\nchange()',
        ]:
            with self.subTest(setup=setup):
                self.assert_count('import yaml\n' + setup + LOAD, 1)

    def test_genuine_provider_aliases_and_unrelated_mutations_remain_quiet(self):
        cases = [
            'import yaml\nimport yaml as other' + LOAD,
            'import yaml\nother = yaml' + LOAD,
            'import yaml\nfrom yaml import SafeLoader as Base\nclass Sub(Base): pass\ndef parse(raw): return yaml.load(raw, Loader=Sub)',
            'import yaml\nBase = yaml.SafeLoader\ndef parse(raw): return yaml.load(raw, Loader=Base)',
            'import yaml\nimport other_library as other\nother.SafeLoader = custom' + LOAD,
            'import yaml\ndef unrelated(yaml):\n    yaml.SafeLoader = custom' + LOAD,
            'import yaml\nregistry = yaml.SafeLoader.yaml_constructors.copy()\nregistry.update({"!custom": callback})' + LOAD,
        ]
        for source in cases:
            with self.subTest(source=source):
                self.assert_count(source, 0)

    @staticmethod
    def callback_case(prelude='', body='    seen = set()\n', signature='loader, node, deep=False'):
        return ('import yaml\n' + prelude + '\nclass Sub(yaml.SafeLoader): pass\n'
                + 'def mapping(' + signature + '):\n' + body
                + '    return yaml.SafeLoader.construct_mapping(loader, node, deep=False)\n'
                + 'Sub.add_constructor("tag:yaml.org,2002:map", mapping)\n'
                + 'def parse(raw): return yaml.load(raw, Loader=Sub)\n')

    def test_callback_builtin_ambiguity_and_shadowing_never_certify_purity(self):
        for prelude in [
            'def set(): return []\ndef set(): return []',
            'set = custom\nset = another',
            'from helper import set',
            'for set in [custom]: pass',
            'match value:\n    case {"constructor": set}: pass',
            'def helper(default=(set := custom)): pass',
            'def change():\n    global set\n    set = custom',
            'def helper(arg: (set := custom)): pass',
            'def helper() -> (set := custom): pass',
            'class Header:\n    global set\n    set = custom',
        ]:
            with self.subTest(prelude=prelude):
                self.assert_count(self.callback_case(prelude), 1)
        self.assert_count(self.callback_case(signature='loader, node, set=False'), 1)
        self.assert_count(self.callback_case(body='    set = custom\n    seen = set()\n'), 1)

    def test_mutated_builtin_providers_never_certify_callback_purity(self):
        for prelude in [
            'import builtins\nbuiltins.set = custom',
            'import builtins as other\nother.set = custom',
            'import builtins\nother = builtins\nother.set = custom',
            'import builtins\nother = builtins\nother.__dict__["set"] = custom',
            '__builtins__["set"] = custom',
        ]:
            with self.subTest(prelude=prelude):
                self.assert_count(self.callback_case(prelude), 1)

    def test_unproved_container_receivers_do_not_gain_pure_methods(self):
        self.assert_count(self.callback_case(body='    seen = external_buffer\n    seen.append(node)\n'), 1)
        self.assert_count(self.callback_case(body='    seen = loader\n    seen.add(node)\n'), 1)
        self.assert_count(self.callback_case(body='    seen = set()\n    seen = external_buffer\n    seen.add(node)\n'), 1)
        self.assert_count(self.callback_case(body='    str(external_buffer)\n'), 1)
        self.assert_count(self.callback_case(body='    type("Dynamic", (dict,), {})\n'), 1)
        self.assert_count(self.callback_case(body='    set(*node.value)\n'), 1)
        self.assert_count(self.callback_case(signature='loader, node, deep=get_default()'), 1)

    def test_real_builtin_containers_and_safe_delegation_remain_quiet(self):
        self.assert_count(self.callback_case(), 0)
        self.assert_count(self.callback_case(body='    seen = set()\n    seen.add("key")\n'), 0)
        self.assert_count(self.callback_case(body='    seen = list()\n    seen.append("key")\n'), 0)

    def test_cross_alias_gap_is_closed_through_the_ordinary_cli(self):
        sources = [
            'import yaml\nimport yaml as other\nother.SafeLoader = yaml.Loader' + LOAD,
            self.callback_case('def set(): return []\ndef set(): return []'),
        ]
        for source in sources:
            with self.subTest(source=source), tempfile.TemporaryDirectory() as directory:
                target = Path(directory) / 'example.py'
                target.write_text(source, encoding='utf-8')
                run = subprocess.run([sys.executable, '-B', str(ROOT/'zeronit.py'), 'scan', str(target), '--scope', 'all', '--json'], capture_output=True, text=True, encoding='utf-8', timeout=40)
                wire = json.loads(run.stdout)
                self.assertEqual(run.returncode, 1, run.stderr)
                self.assertEqual(sum(m['ruleId'] == RULE for m in wire['matches']), 1)
                self.assertEqual(wire['skippedFiles'], [])
                self.assertIsNone(wire['errorMessage'])
