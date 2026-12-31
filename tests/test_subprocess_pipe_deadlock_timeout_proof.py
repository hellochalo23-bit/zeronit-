"""Timeout binding soundness and same-file partial CA6 reporting regressions."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from src.cli.scanner import ZeroNitScanner
from src.cli import subprocess_pipe_deadlock as proof


ROOT = Path(__file__).resolve().parents[1]
RULE = proof.RULE_ID
WAIT = '''    p = subprocess.Popen(cmd, stdout=subprocess.PIPE)
    try:
        p.wait(timeout=limit)
    except subprocess.TimeoutExpired:
        p.communicate()
'''


class SubprocessTimeoutProofTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanner = ZeroNitScanner(scope='all')

    def scan(self, source):
        return self.scanner.scan_snippet(source, language='python')

    def assert_incomplete(self, source, count=0):
        result = self.scan(source)
        self.assertTrue(result.has_error, 'ambiguous timeout must not certify an outage or safety')
        self.assertFalse(result.clean)
        self.assertIn('timeout cannot be proven finite', result.error_message)
        self.assertTrue(result.skipped_files)
        self.assertEqual(sum(m.rule_id == RULE for m in result.matches), count)

    def test_module_rebinding_is_not_an_invariant_constant(self):
        for initial, later in [('.01', 'None'), ('None', '.01'), ('.01', '.05')]:
            with self.subTest(initial=initial, later=later):
                self.assert_incomplete('import subprocess\nlimit = ' + initial + '\ndef run(cmd):\n' + WAIT + '\nlimit = ' + later + '\n')
        for binding in [
            'for limit in [None]:\n    pass\n',
            'def change():\n    global limit\n    limit = None\n',
            'with manager() as limit:\n    pass\n',
        ]:
            with self.subTest(binding=binding):
                self.assert_incomplete('import subprocess\nlimit = .01\ndef run(cmd):\n' + WAIT + '\n' + binding)

    def test_unsupported_local_bindings_invalidate_a_previous_constant(self):
        bindings = [
            'for limit in [None]:\n    pass',
            'for (limit, other) in [(None, 1)]:\n    pass',
            'with manager() as limit:\n    pass',
            'try:\n    call()\nexcept Exception as limit:\n    pass',
            'if (limit := get_timeout()):\n    pass',
            'from settings import timeout as limit',
            'import settings as limit',
            'def limit():\n    pass',
            'class limit:\n    pass',
            'match value:\n    case {"timeout": limit}:\n        pass',
            'def helper(default=(limit := None)):\n    pass',
            'class Helper((limit := get_base())):\n    pass',
            'limit += delta',
            'del limit',
        ]
        for binding in bindings:
            with self.subTest(binding=binding):
                source = 'import subprocess\ndef run(cmd):\n    limit = .01\n' + ''.join('    ' + line + '\n' for line in binding.splitlines()) + WAIT
                self.assert_incomplete(source)

    def test_supported_local_and_invariant_module_constants_stay_quiet(self):
        cases = [
            'import subprocess\nlimit = .01\ndef run(cmd):\n' + WAIT,
            'import subprocess\nbase = .01\nlimit = base\ndef run(cmd):\n' + WAIT,
            'import subprocess\ndef run(cmd):\n    limit = None\n    limit = .01\n' + WAIT,
            'import subprocess\ndef run(cmd):\n    base = .01\n    limit = base\n    base = None\n' + WAIT,
            'import subprocess\ndef run(cmd):\n    limit = .01\n    if False:\n        limit = None\n' + WAIT,
            'import subprocess\ndef run(cmd):\n    limit = .01\n' + WAIT + '    limit = None\n',
        ]
        for source in cases:
            with self.subTest(source=source):
                result = self.scan(source)
                self.assertFalse(result.has_error, result.error_message)
                self.assertTrue(result.clean, [m.rule_id for m in result.matches])

    def test_closure_binding_cannot_resolve_to_an_unrelated_module_constant(self):
        self.assert_incomplete('import subprocess\nlimit = .01\ndef outer():\n    limit = None\n    def run(cmd):\n' + ''.join('    ' + line + '\n' for line in WAIT.splitlines()))

    def test_nonlocal_mutator_invalidates_a_local_constant(self):
        self.assert_incomplete('import subprocess\ndef run(cmd):\n    limit = .01\n    def change():\n        nonlocal limit\n        limit = None\n    change()\n' + WAIT)

    def test_incomplete_timeout_retains_other_ca6_findings_in_either_order(self):
        known = 'def known(cmd):\n    p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n    p.wait()\n'
        unknown = 'def unknown(cmd, limit):\n' + WAIT
        for definitions in [known + unknown, unknown + known]:
            with self.subTest(definitions=definitions):
                self.assert_incomplete('import subprocess\n' + definitions, count=1)
        same_scope = '''import subprocess
def run(cmd, limit):
    first = subprocess.Popen(cmd, stdout=subprocess.PIPE)
    first.wait()
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE)
    try:
        p.wait(timeout=limit)
    except subprocess.TimeoutExpired:
        p.communicate()
    last = subprocess.Popen(cmd, stdout=subprocess.PIPE)
    last.wait()
'''
        self.assert_incomplete(same_scope, count=2)

    def test_cli_retains_finding_with_incomplete_exit_two(self):
        source = 'import subprocess\ndef known(cmd):\n    p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n    p.wait()\ndef unknown(cmd, limit):\n' + WAIT
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'sample.py'
            path.write_text(source, encoding='utf-8')
            cli = subprocess.run([sys.executable, '-B', str(ROOT / 'zeronit.py'), 'scan', str(path), '--scope', 'all', '--json'], capture_output=True, text=True, encoding='utf-8', timeout=40)
            wire = json.loads(cli.stdout)
            self.assertEqual(cli.returncode, 2, cli.stderr)
            self.assertEqual(sum(m['ruleId'] == RULE for m in wire['matches']), 1)
            self.assertTrue(wire['errorMessage'])
            self.assertTrue(wire['skippedFiles'])

    def test_source_change_invalidates_partial_findings_before_publication(self):
        source = 'import subprocess\ndef known(cmd):\n    p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n    p.wait()\ndef unknown(cmd, limit):\n' + WAIT
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'sample.py'
            path.write_text(source, encoding='utf-8')
            original = proof._SubprocessProof.findings
            def change_source(instance):
                findings = original(instance)
                path.write_text('pass\n', encoding='utf-8')
                return findings
            with patch.object(proof._SubprocessProof, 'findings', change_source):
                with self.assertRaisesRegex(ValueError, 'source changed'):
                    proof.analyze_file(path, {}, 5)

    def test_expired_deadline_invalidates_partial_findings_before_publication(self):
        source = 'import subprocess\ndef known(cmd):\n    p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n    p.wait()\ndef unknown(cmd, limit):\n' + WAIT
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'sample.py'
            path.write_text(source, encoding='utf-8')
            original_findings = proof._SubprocessProof.findings
            original_check = proof._check_deadline
            completed = False
            def finish(instance):
                nonlocal completed
                found = original_findings(instance)
                completed = True
                return found
            def check(deadline):
                if completed:
                    raise TimeoutError('verification deadline exceeded')
                original_check(deadline)
            with patch.object(proof._SubprocessProof, 'findings', finish), patch.object(proof, '_check_deadline', check):
                with self.assertRaises(Exception) as caught:
                    proof.analyze_file(path, {}, 5)
                self.assertIsInstance(caught.exception, TimeoutError)
                self.assertIn('deadline exceeded', str(caught.exception))
