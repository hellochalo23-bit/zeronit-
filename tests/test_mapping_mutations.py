"""Requests-derived LOGIC-4 coverage with constructor and reporting controls."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from src.cli.scanner import ZeroNitScanner
from src.cli import mapping_mutations

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / 'tests/fixtures/mapping_mutations'
LOOP = 'for key, value in mapping.items():\n    if value is None:\n        del mapping[key]\n'
BROKEN = 'mapping = {"drop": None, "keep": 1}\n' + LOOP


class MappingMutations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanner = ZeroNitScanner(scope='all')

    def scan(self, source):
        return self.scanner.scan_snippet(source, language='python')

    def test_conditional_deletion_fails_and_snapshot_preserves_contract(self):
        for source, expected in [(BROKEN, 1), (BROKEN.replace('mapping.items()', 'list(mapping.items())') + 'assert mapping == {"keep": 1}\n', 0)]:
            with self.subTest(source=source):
                with tempfile.TemporaryDirectory() as directory:
                    path = Path(directory) / 'witness.py'
                    path.write_text(source, encoding='utf8')
                    process = subprocess.run([sys.executable, str(path)], capture_output=True, text=True, timeout=10)
                self.assertEqual(process.returncode, expected, process.stderr)
                result = self.scan(source)
                self.assertFalse(result.has_error, result.error_message)
                self.assertEqual(len(result.matches), expected)
                if expected:
                    self.assertIn('dictionary changed size', process.stderr)
                    match = result.matches[0]
                    self.assertEqual(match.rule_id, 'logic-4-python')
                    self.assertEqual(match.match_data['verification']['provider'], 'builtins.dict literal')
                    self.assertIn('guidance', match.rule_data['prescribedFix'])

    def test_ordered_dict_and_alias_and_default_constructor(self):
        sources = [
            'mapping = dict(drop=None, keep=1)\n' + LOOP,
            'from collections import OrderedDict\nmapping = OrderedDict(drop=None, keep=1)\n' + LOOP,
            'from collections import OrderedDict as OD\nmapping = OD(drop=None, keep=1)\n' + LOOP,
            'from collections import OrderedDict\ndef merge(factory=OrderedDict):\n    mapping = factory(drop=None, keep=1)\n' + ''.join('    ' + line + '\n' for line in LOOP.splitlines()),
            BROKEN.replace('key, value', '(key, value)').replace('mapping.items()', 'mapping . items ()'),
        ]
        for source in sources:
            with self.subTest(source=source):
                result = self.scan(source)
                self.assertFalse(result.has_error, result.error_message)
                self.assertEqual(len(result.matches), 1)

    def test_clean_controls_and_out_of_scope_bodies(self):
        sources = [
            BROKEN.replace('mapping.items()', 'list(mapping.items())'),
            BROKEN.replace('mapping.items()', 'tuple(mapping.items())'),
            BROKEN.replace('mapping.items()', 'mapping.copy().items()'),
            BROKEN.replace('del mapping[key]', 'mapping[key] = 0'),
            BROKEN.replace('del mapping[key]', 'del mapping[key]\n        break'),
            BROKEN.replace('del mapping[key]', 'del other[key]'),
            'text = ' + repr(LOOP),
            BROKEN.replace('{"drop": None, "keep": 1}', '{}'),
            BROKEN.replace('{"drop": None, "keep": 1}', '{"keep": 1}'),
            'mapping = dict(keep=1)\n' + LOOP,
            'from collections import OrderedDict\nmapping = OrderedDict()\n' + LOOP,
            'class Snapshot(dict):\n    def items(self):\n        return list(super().items())\nmapping = Snapshot(drop=None, keep=1)\n' + LOOP,
        ]
        for source in sources:
            with self.subTest(source=source):
                result = self.scan(source)
                self.assertTrue(result.clean, result.error_message or [m.rule_id for m in result.matches])

    def test_unknown_shadowed_rebound_and_escaped_providers_are_incomplete(self):
        sources = [
            'mapping = custom()\n' + LOOP,
            'from external import OrderedDict\nmapping = OrderedDict()\n' + LOOP,
            'dict = custom\nmapping = dict()\n' + LOOP,
            'mapping = {}\nmapping = custom()\n' + LOOP,
            'mapping = {}\nconsume(mapping)\n' + LOOP,
            'mapping = {}\nmapping.items = custom\n' + LOOP,
            BROKEN.replace(LOOP, 'mapping.update({"drop": 1})\n'+LOOP),
            'from external import *\nmapping = dict()\n' + LOOP,
            'from collections import OrderedDict\nOrderedDict.items = custom\nmapping = OrderedDict()\n' + LOOP,
            'def merge(factory=dict):\n    factory = custom\n    mapping = factory()\n' + ''.join('    '+line+'\n' for line in LOOP.splitlines()),
            'from collections import OrderedDict\ndef merge(factory=OrderedDict):\n    if factory is OrderedDict:\n        return {}\n    mapping = factory()\n' + ''.join('    '+line+'\n' for line in LOOP.splitlines()),
        ]
        for source in sources:
            with self.subTest(source=source):
                result = self.scan(source)
                self.assertTrue(result.has_error)
                self.assertIn('mapping verification incomplete', result.error_message)
                self.assertEqual(result.matches, [])

    def test_enclosing_constructor_shadow_is_never_attributed_to_builtin(self):
        snapshot = 'class Snapshot(dict):\n    def items(self):\n        return list(super().items())\n'
        inner = 'def inner():\n    mapping = dict(drop=None, keep=1)\n'+''.join('    '+line+'\n' for line in LOOP.splitlines())+'    return mapping\n'
        for binding in ('parameter', 'assignment'):
            prefix = 'def outer(dict):\n' if binding == 'parameter' else 'def outer():\n    dict = Snapshot\n'
            source = snapshot+prefix+''.join('    '+line+'\n' for line in inner.splitlines())+'    return inner()\n'
            source += 'assert outer(Snapshot) == {"keep": 1}\n' if binding == 'parameter' else 'assert outer() == {"keep": 1}\n'
            with self.subTest(binding=binding), tempfile.TemporaryDirectory() as directory:
                path = Path(directory)/'clean.py'
                path.write_text(source, encoding='utf8')
                process = subprocess.run([sys.executable, str(path)], capture_output=True, text=True, timeout=10)
                self.assertEqual(process.returncode, 0, process.stderr)
                result = self.scan(source)
                self.assertTrue(result.has_error)
                self.assertIn('enclosing lexical binding', result.error_message)
                self.assertEqual(result.matches, [])

    def stage_requests(self, directory, state):
        directory = Path(directory)
        source = (FIXTURES / (state + '.txt')).read_text(encoding='utf8')
        path = directory / 'sessions.py'
        path.write_text('from .compat import OrderedDict\n' + source, encoding='utf8')
        (directory / 'compat.py').write_bytes((FIXTURES / 'compat.txt').read_bytes())
        return path

    def test_upstream_extracted_pair_through_stock_cli(self):
        manifest = json.loads((FIXTURES / 'manifest.json').read_text())
        for state, expected in [('parent', 1), ('repair', 0)]:
            with self.subTest(state=state), tempfile.TemporaryDirectory() as directory:
                self.assertEqual(sha256((FIXTURES / (state + '.txt')).read_bytes()).hexdigest(), manifest[state]['fixture_sha256'])
                path = self.stage_requests(directory, state)
                process = subprocess.run([sys.executable, str(ROOT/'zeronit.py'), 'scan', str(path), '--scope', 'all', '--json'], capture_output=True, text=True, encoding='utf8', timeout=30)
                self.assertEqual(process.returncode, expected, process.stderr)
                data = json.loads(process.stdout)
                self.assertEqual(len(data['matches']), expected)
                if expected:
                    self.assertEqual(data['matches'][0]['ruleId'], 'logic-4-python')

    def test_changed_and_missing_compat_provider_are_incomplete(self):
        for change in ('changed', 'missing'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                path = self.stage_requests(directory, 'parent')
                provider = Path(directory)/'compat.py'
                if change == 'changed':
                    provider.write_bytes(provider.read_bytes() + b'\nOrderedDict = custom\n')
                else:
                    provider.unlink()
                result = self.scanner.scan_paths([path])
                self.assertTrue(result.has_error)
                self.assertFalse(result.matches)

    def test_source_and_provider_changes_during_verification_are_rejected(self):
        original = mapping_mutations.MappingProof.prove
        for target in ('source', 'provider'):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as directory:
                path = self.stage_requests(directory, 'parent')
                def changed(proof, loop):
                    result = original(proof, loop)
                    changed_path = proof.path if target == 'source' else proof.path.parent/'compat.py'
                    changed_path.write_bytes(changed_path.read_bytes() + b'\n# changed\n')
                    return result
                with patch.object(mapping_mutations.MappingProof, 'prove', changed):
                    result = self.scanner.scan_paths([path])
                self.assertTrue(result.has_error)
                self.assertFalse(result.matches)

    def test_source_change_between_native_match_and_proof_is_incomplete(self):
        original = mapping_mutations.filter_candidates
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'source.py'
            path.write_text(BROKEN, encoding='utf8')
            def changed(matches, timeout):
                path.write_text('mapping = {}\nfor key in [1]:\n    pass\n', encoding='utf8')
                return original(matches, timeout)
            with patch.object(mapping_mutations, 'filter_candidates', changed):
                result = self.scanner.scan_paths([path])
            self.assertTrue(result.has_error)
            self.assertIn('changed after native matching', result.error_message)
            self.assertFalse(result.matches)

    def test_unknown_mapping_does_not_erase_independent_finding(self):
        result = self.scan('mapping = unknown()\n'+LOOP+'\nitems = [1,2]\nfor item in items:\n    items.remove(item)\n')
        self.assertTrue(result.has_error)
        self.assertEqual([m.rule_id for m in result.matches], ['logic-4-python'])
        self.assertNotIn('verification', result.matches[0].match_data)

    def test_original_direct_loop_stays_covered(self):
        result = self.scan('for key in mapping:\n    del mapping[key]\n')
        self.assertFalse(result.has_error)
        self.assertEqual([m.rule_id for m in result.matches], ['logic-4-python'])

    def test_partial_json_and_refused_sarif(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def git(*args):
                return subprocess.check_output(['git', *args], cwd=root, stderr=subprocess.DEVNULL, text=True).strip()
            git('init', '-q')
            git('config', 'user.name', 'Test')
            git('config', 'user.email', 'test@example.invalid')
            (root/'note.txt').write_text('base\n')
            git('add', '.')
            git('commit', '-qm', 'base')
            base = git('rev-parse', 'HEAD')
            source = root/'source.py'
            source.write_text('mapping = unknown()\n'+LOOP+'\nitems = [1,2]\nfor item in items:\n    items.remove(item)\n', encoding='utf8')
            git('add', '.')
            git('commit', '-qm', 'head')
            run = subprocess.run([sys.executable, str(ROOT/'zeronit.py'), 'scan', str(source), '--scope', 'all', '--json'], capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 2, run.stderr)
            wire = json.loads(run.stdout)
            self.assertFalse(wire['clean'])
            self.assertEqual([m['ruleId'] for m in wire['matches']], ['logic-4-python'])
            for fmt in ('json', 'sarif'):
                output = root/('report.'+fmt)
                run = subprocess.run([sys.executable, str(ROOT/'zeronit.py'), 'report', str(root), '--base-ref', base, '--scope', 'all', '--format', fmt, '--out', str(output)], capture_output=True, text=True, timeout=30)
                self.assertEqual(run.returncode, 2, run.stderr)
                self.assertFalse(output.exists(), run.stdout)


if __name__ == '__main__':
    unittest.main()
