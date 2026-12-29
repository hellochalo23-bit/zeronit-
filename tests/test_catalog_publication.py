"""Readers must never see a missing or partial bundle during an identical rebuild."""
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from src.cli import compiler
from src.cli.scanner import ZeroNitScanner

class CatalogPublication(unittest.TestCase):
    @unittest.skipUnless(os.name=='nt', 'Windows native reader sharing mode')
    def test_atomic_publication_waits_for_a_reader_without_delete_sharing(self):
        import ctypes
        from ctypes import wintypes
        kernel=ctypes.WinDLL('kernel32',use_last_error=True)
        kernel.CreateFileW.argtypes=[wintypes.LPCWSTR,wintypes.DWORD,wintypes.DWORD,
                                    ctypes.c_void_p,wintypes.DWORD,wintypes.DWORD,wintypes.HANDLE]
        kernel.CreateFileW.restype=wintypes.HANDLE
        kernel.CloseHandle.argtypes=[wintypes.HANDLE]
        kernel.CloseHandle.restype=wintypes.BOOL
        with tempfile.TemporaryDirectory() as tmp:
            target=Path(tmp)/'bundle.rule';target.write_text('old')
            handle=kernel.CreateFileW(str(target),0x80000000,3,None,3,0x80,None)
            self.assertNotEqual(handle,wintypes.HANDLE(-1).value)
            blocked=threading.Event();released=threading.Event();failures=[]
            def release_reader():
                blocked.wait(2)
                kernel.CloseHandle(handle);released.set()
            reader=threading.Thread(target=release_reader)
            reader.start()
            replace=os.replace
            def publish(source,destination):
                try:return replace(source,destination)
                except PermissionError:
                    failures.append(target.read_text());blocked.set();raise
            try:
                with patch.object(os,'replace',publish):
                    compiler._atomic_text(target,'new')
                self.assertEqual(target.read_text(),'new')
                self.assertTrue(failures)
                self.assertEqual(set(failures),{'old'})
            finally:
                blocked.set();reader.join(timeout=3)
                self.assertTrue(released.is_set())

    def test_reader_observes_valid_bundle_at_every_publication_boundary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            rules=root/"rules";rules.mkdir()
            (rules/"one.yaml").write_text("id: one\nlanguage: python\nmatcher: {rule: {pattern: danger($X)}}\n")
            kwargs=dict(target_compiled_dir=root/"compiled",target_sgconfig=root/"sg.yml",rules_dirs=[rules])
            compiler.compile_rules(**kwargs)
            bundle=compiler.language_bundle(root/"compiled","python")
            source=root/"source.py";source.write_text("danger(value)\n")
            observed=[]
            command=ZeroNitScanner._resolve_ast_grep_command()
            def read_bundle():
                run=subprocess.run([*command,"scan","--rule",str(bundle),str(source),"--json=compact"],
                                   capture_output=True,timeout=10)
                observed.append(run.returncode)
            unlink,replace=Path.unlink,os.replace
            def remove(path,*a,**k):
                result=unlink(path,*a,**k)
                if path==bundle:read_bundle()
                return result
            def publish(src,dst,*a,**k):
                if Path(dst)==bundle:read_bundle()
                result=replace(src,dst,*a,**k)
                if Path(dst)==bundle:read_bundle()
                return result
            with patch.object(Path,"unlink",remove),patch.object(os,"replace",publish):
                compiler.compile_rules(**kwargs,force=True)
            self.assertTrue(observed)
            self.assertEqual(observed,[1]*len(observed))

    def test_permanent_replacement_failure_is_bounded_and_preserves_the_old_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            source=Path(tmp)/'new';source.write_text('new')
            target=Path(tmp)/'old';target.write_text('old')
            # A persistent sharing denial must remain a failure, not success.
            error=PermissionError('replacement denied')
            error.winerror=5
            with patch.object(os,'replace',side_effect=error):
                with self.assertRaises(PermissionError):
                    compiler._replace_file(source,target,timeout=.02)
            self.assertEqual(target.read_text(),'old')
            self.assertEqual(source.read_text(),'new')

    def test_process_lock_times_out_and_is_released_when_owner_exits(self):
        script="from src.cli.compiler import _catalog_guard; import sys; "+               "guard=_catalog_guard(sys.argv[1]); guard.__enter__(); print('held',flush=True); sys.stdin.readline()"
        with tempfile.TemporaryDirectory() as tmp:
            owner=subprocess.Popen([sys.executable,"-c",script,tmp],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            try:
                self.assertEqual(owner.stdout.readline().strip(),"held")
                contender="from src.cli.compiler import _catalog_guard; import sys\ntry:\n with _catalog_guard(sys.argv[1],timeout=.1): print('unexpected')\nexcept TimeoutError: print('blocked')"
                result=subprocess.run([sys.executable,"-c",contender,tmp],capture_output=True,text=True,timeout=5)
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertEqual(result.stdout.strip(),"blocked")
                owner.kill();owner.wait(timeout=5)
                result=subprocess.run([sys.executable,"-c","from src.cli.compiler import _catalog_guard; import sys; g=_catalog_guard(sys.argv[1],timeout=.5); g.__enter__(); print('acquired'); g.__exit__(None,None,None)",tmp],capture_output=True,text=True,timeout=5)
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertEqual(result.stdout.strip(),"acquired")
            finally:
                if owner.poll() is None:owner.kill();owner.wait(timeout=5)
                owner.stdin.close();owner.stdout.close();owner.stderr.close()

    def test_native_reader_with_two_concurrent_rebuilders(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);rules=root/"rules";rules.mkdir()
            (rules/"one.yaml").write_text("id: one\nlanguage: python\nmatcher: {rule: {pattern: danger($X)}}\n")
            kwargs=dict(target_compiled_dir=root/"compiled",target_sgconfig=root/"sg.yml",rules_dirs=[rules])
            compiler.compile_rules(**kwargs)
            (root/"source.py").write_text("danger(value)\n")
            script="from pathlib import Path; import sys,time; from src.cli.compiler import compile_rules; r=Path(sys.argv[1])\nfor _ in range(6):\n compile_rules(r/'compiled',r/'sg.yml',[r/'rules'],force=True,metadata_only=True);time.sleep(.01)"
            writers=[subprocess.Popen([sys.executable,"-c",script,tmp],stdout=subprocess.PIPE,stderr=subprocess.PIPE) for _ in range(2)]
            try:
                command=ZeroNitScanner._resolve_ast_grep_command()
                bundle=compiler.language_bundle(root/"compiled","python")
                for _ in range(20):
                    run=subprocess.run([*command,"scan","--rule",str(bundle),str(root/"source.py"),"--json=compact"],capture_output=True,timeout=10)
                    self.assertEqual(run.returncode,1,run.stderr)
                for writer in writers:
                    out,err=writer.communicate(timeout=10)
                    self.assertEqual(writer.returncode,0,err)
            finally:
                for writer in writers:
                    if writer.poll() is None:writer.kill();writer.wait(timeout=5)
                    writer.stdout.close();writer.stderr.close()

    def test_valid_warm_cache_does_not_require_writable_lock_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);rules=root/"rules";rules.mkdir()
            (rules/"one.yaml").write_text("id: one\nlanguage: python\nmatcher: {rule: {pattern: danger($X)}}\n")
            kwargs=dict(target_compiled_dir=root/"compiled",target_sgconfig=root/"sg.yml",rules_dirs=[rules],metadata_only=True)
            expected=compiler.compile_rules(**kwargs)[0]
            with patch.object(compiler,"_catalog_guard",side_effect=AssertionError("warm cache requested a write lock")):
                self.assertEqual(compiler.compile_rules(**kwargs)[0],expected)
