"""Deterministic reports have a bounded budget independent of AI prompt context."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import codex_bridge as bridge


# Construct the inert token at runtime so the fixture source stays alert-free.
FIXTURE_TOKEN = 'AKIA' + 'Z9X8W7V6U5T4S3R2'


class ReportRanges(unittest.TestCase):
    def make_range(self, root, size):
        def git(*args):
            return subprocess.check_output(['git', *args], cwd=root, stderr=subprocess.DEVNULL).decode().strip()
        git('init', '-q')
        git('config', 'user.name', 'Test')
        git('config', 'user.email', 'test@example.invalid')
        (root/'note.txt').write_text('base\n')
        git('add', '.')
        git('commit', '-qm', 'base')
        base=git('rev-parse', 'HEAD')
        (root/'note.txt').write_text('padding\n'*(size//8))
        # An inert fixture token; output must mask it.
        (root/'source.py').write_text(f'import requests\nrequests.get(url)\nkey = "{FIXTURE_TOKEN}"\n')
        git('add', '.')
        git('commit', '-qm', 'head')
        return base

    def report(self, root, base):
        return subprocess.run([sys.executable, '-B', 'zeronit.py', 'report', str(root),
                               '--base-ref', base, '--format', 'json'],
                              cwd=Path(__file__).resolve().parent.parent,
                              capture_output=True, text=True, timeout=60)

    def test_large_report_keeps_ast_and_secret_checks_without_expanding_ai_context(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            base=self.make_range(root, 1_200_000)
            with self.assertRaises(bridge.BridgeError):
                bridge.range_context(root, base, 'HEAD', include_imports=False)
            result=self.report(root, base)
            self.assertEqual(result.returncode, 0, result.stderr)
            report=json.loads(result.stdout)
            self.assertIn('learned-http-no-timeout-python', [m['ruleId'] for m in report['scan']['matches']])
            self.assertIn('SEC-SECRET-AWS', [m['ruleId'] for m in report['secret_findings']])
            self.assertNotIn(FIXTURE_TOKEN, result.stdout)
            aws_findings = [m for m in report['secret_findings'] if m['ruleId'] == 'SEC-SECRET-AWS']
            self.assertEqual(len(aws_findings), 1)
            self.assertEqual(aws_findings[0]['masked_preview'], 'AKIA...3R2')
            self.assertEqual(bridge.DEEP_LIMIT, 192*1024)
            context=bridge.range_context(root,base,'HEAD',include_imports=False,report_only=True)
            self.assertGreater(len(json.dumps(context,ensure_ascii=False).encode('utf8')),2*1024*1024)

    def test_report_rejects_diff_over_its_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            base=self.make_range(root, bridge.REPORT_CONTEXT_LIMIT+100_000)
            result=self.report(root, base)
            self.assertEqual(result.returncode, 2)
            report=json.loads(result.stdout)
            self.assertFalse(report['scan']['clean'])
            self.assertIn('budget', report['scan']['errorMessage'])

    def test_report_rejects_combined_context_over_its_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            base=self.make_range(root, bridge.REPORT_CONTEXT_LIMIT//2+100_000)
            result=self.report(root, base)
            self.assertEqual(result.returncode, 2)
            report=json.loads(result.stdout)
            self.assertFalse(report['scan']['clean'])
            self.assertIn('Combined commit context', report['scan']['errorMessage'])
