"""Mira implementation checks; Neon owns an independent black-box module."""
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

from src.cli.scanner import ZeroNitScanner


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / 'tests/fixtures/exception_disjunction'


class ExceptionDisjunctionImplementation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanner = ZeroNitScanner(scope='all')

    def test_pinned_runtime_and_new_pair_detection(self):
        for revision in ('parent', 'repaired'):
            source = (FIXTURES / (revision + '.py')).read_text(encoding='utf-8')
            for categories, option, failing in [(['news', 'events'], '3', True),
                                                ([], '1', True),
                                                (['news', 'events'], '1', False),
                                                (['news', 'events'], '2', False),
                                                (['news', 'events'], 'other', False)]:
                namespace = dict(consolidate_categs=categories, option=option)
                with self.subTest(revision=revision, option=option, empty=not categories):
                    if revision == 'parent' and failing:
                        with self.assertRaises(IndexError):
                            exec(source, namespace)
                    else:
                        exec(source, namespace)
                        self.assertEqual(namespace['sel_categ'],
                                         categories[int(option)-1] if option in ('1', '2') and categories
                                         else option)
            result = self.scanner.scan_snippet(source, language='python')
            self.assertFalse(result.has_error, result.error_message)
            self.assertEqual([m.rule_id for m in result.matches],
                             ['logic-5-python'] if revision == 'parent' else [])
            if revision == 'parent':
                metadata = result.matches[0].match_data['verification']
                self.assertEqual(metadata['stage'], 'python-exception-disjunction')
                self.assertEqual(metadata['mechanism'], 'boolean-exception-class-selection')
                self.assertEqual(set(metadata['providers']),
                                 {'builtins.ValueError', 'builtins.IndexError'})

    def test_orders_scopes_and_quiet_non_targets(self):
        original = (FIXTURES / 'parent.py').read_text(encoding='utf-8')
        for pair in ('ValueError or IndexError', 'IndexError or ValueError'):
            source = original.replace('ValueError or IndexError', pair)
            for candidate in (source, 'def choose():\n' + ''.join('    '+line+'\n' for line in source.splitlines()),
                              'def choose():\n    global ValueError\n' + ''.join('    '+line+'\n' for line in source.splitlines()),
                              'def sibling(ValueError):\n    return ValueError\n' + source):
                with self.subTest(pair=pair, source=candidate):
                    result = self.scanner.scan_snippet(candidate, language='python')
                    self.assertFalse(result.has_error, result.error_message)
                    self.assertEqual([m.rule_id for m in result.matches], ['logic-5-python'])
        for pair in ('ValueError, IndexError', 'ValueError or ValueError', 'ValueError or KeyError'):
            result = self.scanner.scan_snippet(original.replace('ValueError or IndexError', pair),
                                               language='python')
            self.assertFalse(result.has_error, result.error_message)
            self.assertEqual(result.matches, [])

    def test_unverified_binding_retains_an_independent_finding(self):
        source = 'def collect(value, items=[]):\n    items.append(value)\n    return items\n'
        source += 'def choose(IndexError):\n' + ''.join(
            '    '+line+'\n' for line in (FIXTURES / 'parent.py').read_text(encoding='utf-8').splitlines())
        result = self.scanner.scan_snippet(source, language='python')
        self.assertTrue(result.has_error)
        self.assertFalse(result.clean)
        self.assertIn('exception-disjunction', result.error_message)
        self.assertEqual([m.rule_id for m in result.matches], ['logic-1-python'])
        source += 'def verified():\n' + ''.join(
            '    '+line+'\n' for line in (FIXTURES/'parent.py').read_text(encoding='utf-8').splitlines())
        result = self.scanner.scan_snippet(source, language='python')
        self.assertTrue(result.has_error)
        self.assertEqual(sorted(m.rule_id for m in result.matches), ['logic-1-python', 'logic-5-python'])
        old = 'try:\n    raise TypeError("bad")\nexcept ValueError or TypeError:\n    pass\n'
        result = self.scanner.scan_snippet(old, language='python')
        self.assertFalse(result.has_error, result.error_message)
        self.assertEqual([m.rule_id for m in result.matches], ['logic-5-python'])

    def test_stock_cli_original_and_repair(self):
        for revision, expected in (('parent', 1), ('repaired', 0)):
            result = subprocess.run([sys.executable, str(ROOT/'zeronit.py'), 'scan',
                                     str(FIXTURES/(revision+'.py')), '--scope', 'all', '--json'],
                                    capture_output=True, text=True, encoding='utf-8', timeout=35)
            self.assertEqual(result.returncode, expected, result.stderr)
            data = json.loads(result.stdout)
            self.assertIsNone(data['errorMessage'])
            self.assertEqual(len(data['matches']), expected)
            self.assertEqual(data['skippedFiles'], [])

    def test_visible_builtin_mutations_and_multiple_handlers_are_incomplete(self):
        original = (FIXTURES/'parent.py').read_text(encoding='utf-8')
        # These inputs are scanned as text, never executed in this process.
        prefixes = [
            'import builtins\nprovider = builtins\nprovider.IndexError = ValueError\n',
            'import builtins\nbuiltins.__dict__.update({"IndexError": ValueError})\n',
            '__builtins__ = {"IndexError": ValueError}\n',
            'namespace = globals\nnamespace()["IndexError"] = ValueError\n',
            'from builtins import globals as namespace\nnamespace()["IndexError"] = ValueError\n',
            'import builtins as b\nsetattr(b, "IndexError", ValueError)\n',
            'import sys\nsys.modules["builtins"].IndexError = ValueError\n',
            'from sys import modules as registry\nregistry["builtins"].IndexError = ValueError\n',
            'import importlib\np = importlib.import_module("builtins")\np.IndexError = ValueError\n',
            'import sys\np = sys\np.modules["builtins"].IndexError = ValueError\n',
            'import importlib\np = importlib\nb = p.import_module("builtins")\nb.IndexError = ValueError\n',
            'import sys\np = sys.__dict__\np["modules"]["builtins"].IndexError = ValueError\n',
        ]
        for source in [prefix+original for prefix in prefixes] + [
                original+'except KeyError:\n    pass\n']:
            with self.subTest(source=source):
                result = self.scanner.scan_snippet(source, language='python')
                self.assertTrue(result.has_error)
                self.assertFalse(result.clean)
                self.assertEqual(result.matches, [])

    def test_expired_deadline_and_failed_file_do_not_allocate_repeated_proofs(self):
        from src.cli.exception_disjunctions import filter_candidates
        candidate = {'ruleId': 'logic-5-python', 'file': 'source.py',
                     'metaVariables': {'single': {'INDEX_EXCEPTION': {'text': 'IndexError'}}}}
        independent = {'ruleId': 'logic-1-python', 'file': 'other.py'}
        with patch('src.cli.exception_disjunctions.time.perf_counter', side_effect=[0, 2, 2]), \
                patch('src.cli.exception_disjunctions._Proof') as proof:
            result, errors = filter_candidates([candidate, candidate, independent], 1)
            proof.assert_not_called()
            self.assertEqual(result, [independent])
            self.assertEqual(len(errors), 1)
        with patch('src.cli.exception_disjunctions._Proof', side_effect=ValueError('unverified')) as proof:
            result, errors = filter_candidates([candidate, candidate, independent], 10)
            self.assertEqual(proof.call_count, 1)
            self.assertEqual(result, [independent])
            self.assertEqual(len(errors), 1)


if __name__ == '__main__':
    unittest.main()
