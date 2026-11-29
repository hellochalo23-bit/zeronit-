import argparse
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import zeronit
import codex_bridge as bridge
from src.cli.process_runner import run_captured


class ProcessTransport(unittest.TestCase):
    def test_orphan_stdout_handles_do_not_hold_the_caller(self):
        source="import subprocess,sys;print('partial-out',flush=True);print('partial-error',file=sys.stderr,flush=True);subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)']);sys.exit(7)"
        start=time.perf_counter();result=run_captured([sys.executable,'-c',source],timeout=2)
        self.assertLess(time.perf_counter()-start,5)
        self.assertEqual(result.returncode,7);self.assertIn('partial-out',result.stdout);self.assertIn('partial-error',result.stderr)
        self.assertIsNone(result.cleanup_error);self.assertFalse(result.timed_out)

    def test_timeout_stops_tree_and_retains_output(self):
        source="import subprocess,sys,time;print('before-timeout',flush=True);print('stderr-before-timeout',file=sys.stderr,flush=True);subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)']);time.sleep(60)"
        start=time.perf_counter();result=run_captured([sys.executable,'-c',source],timeout=.5)
        self.assertLess(time.perf_counter()-start,5);self.assertTrue(result.timed_out)
        self.assertIsNone(result.cleanup_error);self.assertIn('before-timeout',result.stdout);self.assertIn('stderr-before-timeout',result.stderr)

    def test_long_identifier_redaction_is_bounded(self):
        source="import codex_bridge as b;print(len(b.model_prompt('review',{'code':'x'*180000})))"
        result=run_captured([sys.executable,'-c',source],cwd=bridge.ROOT,timeout=3)
        self.assertFalse(result.timed_out);self.assertEqual(result.returncode,0,result.stderr)

    def test_invoke_persists_partial_output_on_timeout(self):
        import subprocess
        result=subprocess.CompletedProcess(['codex'],125,'partial-jsonl','allocation error')
        result.timed_out=True
        with tempfile.TemporaryDirectory() as d,patch.object(bridge,'run',side_effect=bridge.BridgeError('timeout',result=result)):
            with self.assertRaises(bridge.BridgeError):bridge.invoke('context',bridge.DEEP_SCHEMA,d,'read-only',d)
            self.assertEqual((Path(d)/'events.jsonl').read_text(),'partial-jsonl')
            self.assertEqual((Path(d)/'stderr.txt').read_text(),'allocation error')
            self.assertTrue(json.loads((Path(d)/'process.json').read_text())['timed_out'])

    def test_cli_dispatch_keeps_local_budgets_and_excludes_review(self):
        cases=[(['review','.'],'cmd_review',False),(['scan','review'],'cmd_scan',True),(['diff','.'],'cmd_scan',True),(['rules'],'cmd_rules',True),(['verify'],'cmd_verify',True),(['--fix'],'cmd_scan',True)]
        for args,handler,expected in cases:
            with self.subTest(args=args),patch.object(sys,'argv',['zeronit',*args]),patch.object(zeronit,handler,return_value=0),patch('src.cli.resource_budget.enforce_cli_memory_budget') as budget:
                self.assertEqual(zeronit.main(enforce_budget=True),0);self.assertEqual(budget.call_count,int(expected))
