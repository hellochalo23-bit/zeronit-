"""Implementation-side controls; independent Neon cases live in a separate file."""
import unittest

from src.cli.scanner import ZeroNitScanner


LOOP = 'for key in mapping.keys():\n    if mapping[key] is None:\n        del mapping[key]\n'
BROKEN = 'mapping = {"drop": None, "keep": 1}\n' + LOOP


class MappingKeysImplementation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanner = ZeroNitScanner(scope='all')

    def scan(self, source):
        return self.scanner.scan_snippet(source, language='python')

    def test_live_keys_candidate_and_repair(self):
        with self.assertRaisesRegex(RuntimeError, 'dictionary changed size'):
            exec(BROKEN, {})
        namespace = {}
        exec(BROKEN.replace('mapping.keys()', 'list(mapping.keys())'), namespace)
        self.assertEqual(namespace['mapping'], {'keep': 1})
        result = self.scan(BROKEN)
        self.assertFalse(result.has_error, result.error_message)
        self.assertEqual(len(result.matches), 1)
        self.assertEqual(result.matches[0].rule_id, 'logic-4-python')
        self.assertEqual(result.matches[0].match_data['verification']['mechanism'],
                         'conditional-keys-view-deletion')
        result = self.scan(BROKEN.replace('mapping.keys()', 'list(mapping.keys())'))
        self.assertFalse(result.has_error, result.error_message)
        self.assertEqual(result.matches, [])

    def test_known_contents_and_unknown_identity(self):
        result = self.scan(BROKEN.replace('None,', '7,'))
        self.assertFalse(result.has_error, result.error_message)
        self.assertEqual(result.matches, [])
        source = 'def clean(mapping):\n' + ''.join('    '+line+'\n' for line in LOOP.splitlines())
        result = self.scan(source)
        self.assertTrue(result.has_error)
        self.assertEqual(result.exit_code, 2)
        self.assertEqual(result.matches, [])

    def test_renamed_constructor_and_existing_items(self):
        source = 'from collections import OrderedDict as OD\nmapping = OD(drop=None, keep=1)\n'+LOOP
        source = source.replace('mapping', 'entries').replace('for key ', 'for name ').replace('[key]', '[name]')
        result = self.scan(source)
        self.assertFalse(result.has_error, result.error_message)
        self.assertEqual(len(result.matches), 1)
        result = self.scan(BROKEN.replace('key in mapping.keys()', 'key, value in mapping.items()')
                           .replace('mapping[key] is None', 'value is None'))
        self.assertFalse(result.has_error, result.error_message)
        self.assertEqual(result.matches[0].match_data['verification']['mechanism'],
                         'conditional-items-view-deletion')
