"""Task 4 contracts: real fixtures and real compiler, not implementation mirrors."""
import tempfile
import unittest
from pathlib import Path

from src.cli.scanner import ScanResult, ZeroNitScanner
from src.cli.exception_syntax import Node

class StressGuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanner=ZeroNitScanner(scope='all',timeout=2)

    def scan(self,name,data):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/name;path.write_bytes(data)
            return self.scanner.scan_paths([path])

    def test_invalid_utf8_and_nul_fail_closed(self):
        for name,data in [('bad.ts',b'const x="\xff";'),('bad.py',b'x=\x00'),('bad.ts',b'const x=\x00;'),('utf16.ts',b'\xff\xfe'+b'c\x00o\x00n\x00s\x00t\x00')]:
            with self.subTest(name=name,data=data):
                result=self.scan(name,data)
                self.assertEqual(result.exit_code,2)
                self.assertFalse(result.clean)
                self.assertTrue(result.skipped_files)

    def test_broken_syntax_fails_closed(self):
        for name,data in [('bad.ts',b'const = ; @@@'),('bad.py',b'def broken(:\n @@@'),
                          ('bad.ts',b'function f(){'),('bad.ts',b'const x=`unclosed')]:
            with self.subTest(data=data):
                result=self.scan(name,data)
                self.assertEqual(result.exit_code,2)
                self.assertTrue(result.skipped_files)

    def test_oversize_bundle_does_not_drop_other_file_findings(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            (root/'large.ts').write_bytes(b'var x=0;'+b' '*10_000_000)
            (root/'bad.ts').write_text('async function f(pool){const c=await pool.connect();c.query("SELECT 1");}')
            result=self.scanner.scan_paths([root])
            self.assertEqual(result.exit_code,2)
            self.assertTrue(any('large.ts' in s for s in result.skipped_files))
            self.assertTrue(any(m.rule_id=='leak-1-connection-pool-typescript' for m in result.matches))

    def test_skipped_native_files_cannot_be_clean(self):
        result=ScanResult(skipped_files=['native skipped a.ts'])
        self.assertEqual(result.exit_code,2)
        self.assertFalse(result.clean)

    def test_empty_and_regex_template_sources_remain_supported(self):
        for name,data in [('empty.ts',b''),('empty.py',b''),
                          ('good.ts',b'const r=/[{}\\/]/g; const s=`value ${1+2}`;')]:
            with self.subTest(name=name):
                result=self.scan(name,data)
                self.assertEqual(result.exit_code,0,result.error_message)

    def test_unknown_explicit_extension_is_not_clean(self):
        for name in ('code.unknown','code.TS'):
            with self.subTest(name=name):
                result=self.scan(name,b'const value=1;')
                self.assertEqual(result.exit_code,2)
                self.assertTrue(result.skipped_files)

    def test_class_b_walk_handles_deep_trees_and_function_boundaries(self):
        root=Node('program','',0,0)
        current=root
        for index in range(5000):
            node=Node('statement_block','',index,index)
            current.children.append(node);current=node
        self.assertEqual(len(list(root.walk())),5000)
        function=Node('function_declaration','',0,0,children=[root])
        outer=Node('program','',0,0,children=[function])
        self.assertEqual(list(outer.walk(stop_functions=True)),[function])
