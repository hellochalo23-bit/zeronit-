"""Mira implementation tests for ca-6-subprocess-pipe-deadlock-python (Robot Framework #4173)."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from src.cli import subprocess_pipe_deadlock
from src.cli.process_runner import run_captured
from src.cli.scanner import ZeroNitScanner

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / 'tests/fixtures/subprocess_pipe_deadlock'
RULE_ID = 'ca-6-subprocess-pipe-deadlock-python'


class SubprocessPipeDeadlockImpl(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanner = ZeroNitScanner(scope='all')

    def scan(self, source: str):
        return self.scanner.scan_snippet(source, language='python')

    def test_pinned_robot_framework_fixtures_through_ordinary_cli(self):
        manifest = json.loads((FIXTURES / 'manifest.json').read_text(encoding='utf-8'))
        for state, expected in [('parent', 1), ('repair', 0)]:
            with self.subTest(state=state), tempfile.TemporaryDirectory() as td:
                raw = (FIXTURES / f'Process_{state}.txt').read_bytes()
                self.assertNotIn(b'\r', raw)
                self.assertEqual(sha256(raw).hexdigest(), manifest[state]['fixture_sha256'])
                target = Path(td) / f'Process_{state}.py'
                target.write_bytes(raw)
                proc = subprocess.run(
                    [sys.executable, '-B', str(ROOT / 'zeronit.py'), 'scan', str(target), '--scope', 'all', '--json'],
                    capture_output=True, text=True, encoding='utf-8', timeout=30,
                )
                self.assertEqual(proc.returncode, expected, proc.stderr)
                wire = json.loads(proc.stdout)
                self.assertEqual(wire['errorMessage'], None)
                self.assertEqual(wire['skippedFiles'], [])
                self.assertEqual(wire['ruleSuppressedFindings'], 0)
                self.assertEqual(len(wire['matches']), expected)
                if expected:
                    m = wire['matches'][0]
                    self.assertEqual(m['ruleId'], RULE_ID)
                    self.assertEqual(m['match']['range']['start']['line'] + 1, 527)
                    self.assertEqual(m['match']['text'], 'process.wait()')
                    ver = m['match']['verification']
                    self.assertEqual(ver['stage'], 'python-subprocess-pipe-deadlock')
                    self.assertEqual(ver['ownershipForm'], 'same-class-popen-wait')
                    self.assertEqual(ver['pipedStreams'], ['stdout', 'stderr'])

    def test_direct_runtime_witness_with_owned_tree_cleanup(self):
        large = "import sys; sys.stdout.write('x' * 200000); sys.stderr.write('y' * 200000)"
        broken = (
            "import subprocess, sys\n"
            f"p = subprocess.Popen([sys.executable, '-c', {large!r}], stdout=subprocess.PIPE, stderr=subprocess.PIPE)\n"
            "p.wait()\n"
        )
        repaired = (
            "import subprocess, sys\n"
            f"p = subprocess.Popen([sys.executable, '-c', {large!r}], stdout=subprocess.PIPE, stderr=subprocess.PIPE)\n"
            "out, err = p.communicate()\n"
            "assert p.returncode == 0 and len(out) == 200000 and len(err) == 200000\n"
        )
        hang = run_captured([sys.executable, '-B', '-c', broken], timeout=3.0)
        self.assertIsNone(hang.cleanup_error)
        self.assertTrue(hang.timed_out)

        ok = run_captured([sys.executable, '-B', '-c', repaired], timeout=10.0)
        self.assertIsNone(ok.cleanup_error)
        self.assertFalse(ok.timed_out)
        self.assertEqual(ok.returncode, 0, ok.stderr)

        res_b = self.scan(broken)
        self.assertFalse(res_b.has_error, res_b.error_message)
        self.assertEqual([m.rule_id for m in res_b.matches], [RULE_ID])
        res_r = self.scan(repaired)
        self.assertTrue(res_r.clean, res_r.error_message or res_r.matches)

    def test_no_hardcoded_robot_names_in_generic_class_detection(self):
        src = (
            "import subprocess\n"
            "class Spec:\n"
            "    def __init__(self, out=None, err=None):\n"
            "        self.out = self._pick(out)\n"
            "        self.err = self._pick(err)\n"
            "    def _pick(self, target):\n"
            "        if target == 'DEVNULL':\n"
            "            return subprocess.DEVNULL\n"
            "        return subprocess.PIPE\n"
            "    @property\n"
            "    def kwargs(self):\n"
            "        opts = {'stdout': self.out, 'stderr': self.err}\n"
            "        return opts\n"
            "class Runner:\n"
            "    def __init__(self):\n"
            "        self._meta = {}\n"
            "    def launch(self, cmd, **kw):\n"
            "        spec = Spec(**kw)\n"
            "        handle = subprocess.Popen(cmd, **spec.kwargs)\n"
            "        self._meta[handle] = spec\n"
            "        return handle\n"
            "    def finish(self, handle):\n"
            "        meta = self._meta[handle]\n"
            "        rc = handle.wait()\n"
            "        _ = meta\n"
            "        return rc\n"
        )
        res = self.scan(src)
        self.assertFalse(res.has_error, res.error_message)
        self.assertEqual(len(res.matches), 1)
        self.assertEqual(res.matches[0].rule_id, RULE_ID)
        self.assertEqual(res.matches[0].match_data['range']['start']['line'] + 1, 24)
        self.assertEqual(res.matches[0].match_data['verification']['ownershipForm'], 'same-class-popen-wait')

    def test_partial_drain_only_one_piped_stream_still_flags(self):
        src = (
            "import subprocess\n"
            "def f(cmd):\n"
            "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)\n"
            "    _ = proc.stdout.read()\n"
            "    return proc.wait()\n"
        )
        res = self.scan(src)
        self.assertFalse(res.has_error, res.error_message)
        self.assertEqual([m.rule_id for m in res.matches], [RULE_ID])

    def test_only_stdout_piped_and_drained_is_clean(self):
        src = (
            "import subprocess\n"
            "def f(cmd):\n"
            "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)\n"
            "    _ = proc.stdout.read()\n"
            "    return proc.wait()\n"
        )
        res = self.scan(src)
        self.assertTrue(res.clean, res.error_message or res.matches)

    def test_communicate_before_wait_is_clean(self):
        src = (
            "import subprocess\n"
            "def f(cmd):\n"
            "    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)\n"
            "    proc.communicate()\n"
            "    return proc.wait()\n"
        )
        res = self.scan(src)
        self.assertTrue(res.clean, res.error_message or res.matches)

    def test_ineffective_draining_does_not_hide_wait(self):
        prefix = ('import subprocess, threading, selectors\n'
                  'p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n')
        cases = {
            'registered_only': 'sel = selectors.DefaultSelector()\nsel.register(p.stdout, selectors.EVENT_READ)\n',
            'unstarted_thread': 't = threading.Thread(target=p.stdout.read)\n',
            'unstarted_lambda': 't = threading.Thread(target=lambda s: s.read(), args=(p.stdout,))\n',
            'started_bounded_reader': 't = threading.Thread(target=p.stdout.read, args=(1,))\nt.start()\n',
            'started_keyword_bounded_reader': 't = threading.Thread(target=p.stdout.read, kwargs={"size": 1})\nt.start()\n',
            'bounded_read': 'p.stdout.read(1)\n',
            'one_line': 'p.stdout.readline()\n',
            'bounded_lines': 'p.stdout.readlines(1)\n',
            'read1': 'p.stdout.read1()\n',
            'unreachable': 'if False:\n    p.communicate()\n',
            'conditional': 'if drain:\n    p.communicate()\n',
            'short_circuit': 'drain and p.communicate()\n',
            'conditional_start': 't = threading.Thread(target=p.stdout.read)\nif drain:\n    t.start()\n',
            'early_break': 'for line in p.stdout:\n    break\n',
        }
        for label, before in cases.items():
            with self.subTest(label=label):
                result = self.scan(prefix + before + 'p.wait()\n')
                self.assertFalse(result.has_error, result.error_message)
                self.assertEqual([m.rule_id for m in result.matches], [RULE_ID])

    def test_concurrent_reader_must_cover_each_pipe(self):
        prefix = ('import subprocess, threading\n'
                  'p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)\n'
                  't = threading.Thread(target=p.stdout.read)\nt.start()\n')
        broken = self.scan(prefix + 'p.wait()\n')
        self.assertEqual([m.rule_id for m in broken.matches], [RULE_ID])
        clean = self.scan(prefix + 'u = threading.Thread(target=p.stderr.read)\nu.start()\np.wait()\n')
        self.assertTrue(clean.clean, clean.error_message or clean.matches)

    def test_complete_read_forms_remain_clean(self):
        prefix = 'import subprocess\np = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n'
        for drain in ('p.stdout.read()', 'p.stdout.read(-1)', 'p.stdout.readlines()',
                      'p.stdout.close()', 'p.communicate()',
                      'while p.stdout.readline():\n    pass',
                      'for line in p.stdout:\n    pass',
                      'if flag:\n    p.communicate()\nelse:\n    p.communicate()',
                      'if flag:\n    p.stdout.read()\nelse:\n    p.stdout.close()'):
            with self.subTest(drain=drain):
                result = self.scan(prefix + drain + '\np.wait()\n')
                self.assertTrue(result.clean, result.error_message or result.matches)

    def test_ineffective_drain_runtime_and_repair(self):
        prefix = (
            'import subprocess, sys, threading, selectors\n'
            'p = subprocess.Popen([sys.executable, "-c", '
            '"import sys; sys.stdout.buffer.write(b\'x\'*200000)"], stdout=subprocess.PIPE)\n'
        )
        cases = (
            'sel = selectors.DefaultSelector()\nsel.register(p.stdout, selectors.EVENT_READ)\n',
            't = threading.Thread(target=p.stdout.read)\n',
            'p.stdout.read(1)\n',
            'if False:\n    p.communicate()\n',
        )
        for before in cases:
            with self.subTest(before=before):
                result = run_captured([sys.executable, '-B', '-c', prefix + before + 'p.wait()'], timeout=2)
                self.assertTrue(result.timed_out, result.stderr)
                self.assertIsNone(result.cleanup_error)
        repaired = prefix + 'out, err = p.communicate()\nassert len(out) == 200000 and p.returncode == 0\n'
        result = run_captured([sys.executable, '-B', '-c', repaired], timeout=10)
        self.assertFalse(result.timed_out)
        self.assertIsNone(result.cleanup_error)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_source_change_budget_and_timeout_are_incomplete(self):
        sample = (
            "import subprocess\n"
            "def f(cmd):\n"
            "    p = subprocess.Popen(cmd, stdout=subprocess.PIPE)\n"
            "    return p.wait()\n"
        )
        orig = subprocess_pipe_deadlock._SubprocessProof.findings
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'sample.py'
            p.write_text(sample, encoding='utf-8')

            def mutate(self_proof):
                out = orig(self_proof)
                self_proof.path.write_text(sample + '# mutated\n', encoding='utf-8')
                return out

            with patch.object(subprocess_pipe_deadlock._SubprocessProof, 'findings', mutate):
                res = self.scanner.scan_paths([p])
            self.assertTrue(res.has_error)
            self.assertIn('changed during verification', res.error_message)
            self.assertEqual(res.matches, [])

            p.write_text(sample, encoding='utf-8')
            with patch.object(subprocess_pipe_deadlock, 'MAX_SOURCE', 10):
                res = self.scanner.scan_paths([p])
            self.assertTrue(res.has_error)
            self.assertIn('exceeds verification bound', res.error_message)
            self.assertEqual(res.matches, [])

            doc = self.scanner.catalog[RULE_ID]
            with self.assertRaises(TimeoutError):
                subprocess_pipe_deadlock.analyze_file(p, doc, timeout=0.0)


if __name__ == '__main__':
    unittest.main()
