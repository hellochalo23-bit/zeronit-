"""Opt-in guidance must preserve the existing CLI JSON contract."""
import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from src.cli.compiler import load_catalog, compile_rules
import zeronit


class EpisodicCLI(unittest.TestCase):
    def test_cached_compiler_removes_orphan_learned_output(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rules = root / 'rules'; rules.mkdir()
            (rules / 'rule.yaml').write_text('id: cache-control\nlanguage: python\nmatcher: {rule: {pattern: danger($X)}}')
            compiled = root / 'compiled'; config = root / 'sgconfig.yml'
            compile_rules(compiled, config, rules_dirs=[rules])
            orphan = compiled / 'learned-orphan.yml'
            orphan.write_text('id: learned-orphan\nlanguage: python\nrule: {pattern: danger($X)}')
            compile_rules(compiled, config, rules_dirs=[rules])
            self.assertFalse(orphan.exists())

    def test_guidance_is_opt_in_and_json_schema_is_unchanged(self):
        with tempfile.TemporaryDirectory() as td:
            source = Path(td) / 'unsafe.py'
            source.write_text('import subprocess\nsubprocess.run(command, shell=True)\n')
            command = [sys.executable, str(Path(zeronit.__file__)), 'scan', str(source), '--json']
            plain = subprocess.run(command, capture_output=True, text=True, encoding='utf-8')
            annotated = subprocess.run([*command, '--episodic'], capture_output=True, text=True, encoding='utf-8')
            self.assertEqual(plain.returncode, 1, plain.stderr)
            self.assertEqual(annotated.returncode, 1, annotated.stderr)
            a, b = json.loads(plain.stdout), json.loads(annotated.stdout)
            self.assertEqual(set(a), set(b))
            self.assertEqual(a['defectCount'], b['defectCount'])
            self.assertNotIn('SIG-001', plain.stderr)
            self.assertIn('SIG-001-WIN-SUBPROCESS-RAW-QUOTES', annotated.stderr)
            prompt = subprocess.run([*command[:-1], '--promptbox', '--episodic'],
                                    capture_output=True, text=True, encoding='utf-8')
            self.assertEqual(prompt.returncode, 1)
            self.assertIn('Negative Guardrail', prompt.stdout)

    def test_default_scan_does_not_call_recall(self):
        with tempfile.TemporaryDirectory() as td:
            file = Path(td) / 'clean.py'; file.write_text('value = 1')
            with patch('src.cli.episodic_bridge.recall_for_matches') as recall:
                with patch.object(sys, 'argv', ['zeronit', 'scan', str(file), '--json']):
                    with contextlib.redirect_stdout(io.StringIO()):
                        self.assertEqual(zeronit.main(), 0)
                recall.assert_not_called()

    def test_invalid_requested_vault_is_an_operational_failure(self):
        with tempfile.TemporaryDirectory() as td:
            source = Path(td) / 'unsafe.py'; source.write_text('subprocess.run(command, shell=True)')
            vault = Path(td) / 'bad.jsonl'; vault.write_text('{broken}')
            result = subprocess.run([sys.executable, str(Path(zeronit.__file__)), 'scan', str(source),
                                     '--json', '--episodic-vault', str(vault)],
                                    capture_output=True, text=True, encoding='utf-8')
            self.assertEqual(result.returncode, 2)
            self.assertIn('Episodic annotation unavailable', result.stderr)

    def test_bad_learned_catalog_does_not_silently_disappear(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / 'learned'; root.mkdir()
            for content in ['id: learned-bad\nlanguage: python\nrule: {pattern: fail()}',
                            '', '[]', '---\n', 'category: FATAL_CRASH',
                            'id: learned-../../escape\nlanguage: python\nmatcher: {rule: {pattern: fail()}}\n'
                            'category: FATAL_CRASH\nseverity: HIGH\nfounderImpact: impact\ncausalWhy: cause\n'
                            'prescribedFix: {}\nguardrails: {}']:
                (root / 'bad.yaml').write_text(content)
                with self.subTest(content=content), self.assertRaises(ValueError):
                    load_catalog(rules_dirs=[root])
            output, errors = io.StringIO(), io.StringIO()
            with patch('zeronit.ZeroNitScanner', side_effect=ValueError('Invalid learned catalog')):
                with patch.object(sys, 'argv', ['zeronit', 'scan', str(root), '--json']):
                    with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                        self.assertEqual(zeronit.main(), 2)
            self.assertFalse(json.loads(output.getvalue())['clean'])
            self.assertIn('OPERATIONAL ERROR', errors.getvalue())
