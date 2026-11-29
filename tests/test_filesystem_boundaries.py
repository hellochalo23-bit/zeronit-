"""Filesystem coverage must fail explicitly, before untrusted targets are read."""
import os
import contextlib
import io
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import time
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from src.cli.scanner import ZeroNitScanner
import zeronit

BAD = "knex.raw('SELECT * FROM users WHERE id=' + input);\n"


def extended(path):
    text = str(path)
    return '\\\\?\\' + text if os.name == 'nt' and not text.startswith('\\\\?\\') else text


class FilesystemBoundaries(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix='zeronit-fs-')).resolve()
        self.links = []
        self.addCleanup(self.clean_workspace)
        self.repo = self.root/'repo'; self.repo.mkdir()
        self.env = {k:v for k,v in os.environ.items() if not k.startswith('GIT_')}
        subprocess.run(['git','init','-q',str(self.repo)],env=self.env,check=True,capture_output=True)
        subprocess.run(['git','config','core.longpaths','true'],cwd=self.repo,env=self.env,check=True)

    def clean_workspace(self):
        # Detach owned links without traversing their targets before recursive cleanup.
        for link in reversed(self.links):
            self.assertTrue(link.is_relative_to(self.root))
            if link.is_junction():os.rmdir(link)
            elif link.is_symlink():link.unlink()
        self.assertEqual(self.root.parent,Path(tempfile.gettempdir()).resolve())
        self.assertTrue(self.root.name.startswith('zeronit-fs-'))
        def writable(function,path,error):
            if not isinstance(error,PermissionError):raise error
            ordinary=Path(str(path).removeprefix('\\\\?\\'))
            self.assertTrue(ordinary.is_relative_to(self.root))
            info=os.lstat(path)
            self.assertFalse(stat.S_ISLNK(info.st_mode) or getattr(info,'st_file_attributes',0)&0x400)
            os.chmod(path,stat.S_IWRITE);function(path)
        shutil.rmtree(extended(self.root),onexc=writable)

    def junction(self, path, target):
        environment=dict(self.env,ZERONIT_FS_LINK=str(path),ZERONIT_FS_TARGET=str(target))
        subprocess.run(['powershell.exe','-NoProfile','-NonInteractive','-Command',
                        'New-Item -ItemType Junction -Path $env:ZERONIT_FS_LINK '
                        '-Target $env:ZERONIT_FS_TARGET -ErrorAction Stop | Out-Null'],
                       env=environment,check=True,capture_output=True,timeout=15)
        self.links.append(path);self.assertTrue(path.is_junction())

    def long_source(self, parent):
        path=parent
        while len(str(path/'bug.ts'))<450:path=path/('segment-'+'x'*42)
        physical=Path(extended(path/'bug.ts'));physical.parent.mkdir(parents=True,exist_ok=True)
        physical.write_text(BAD,encoding='utf8');return path/'bug.ts'

    @unittest.skipUnless(os.name=='nt','Windows long-path policy')
    def test_long_directory_source_is_explicitly_refused(self):
        self.long_source(self.repo)
        result=ZeroNitScanner(scope='all').scan_paths([self.repo])
        self.assertEqual(result.exit_code,2);self.assertIn('long path',result.error_message.lower())

    @unittest.skipUnless(os.name=='nt','Windows long-path policy')
    def test_explicit_long_spellings_have_the_same_refusal(self):
        path=self.long_source(self.repo)
        for spelling in (path,extended(path)):
            with self.subTest(spelling=str(spelling)):
                result=ZeroNitScanner(scope='all').scan_paths([spelling])
                self.assertEqual(result.exit_code,2);self.assertIn('long path',result.error_message.lower())

    @unittest.skipUnless(os.name=='nt','Windows long-path policy')
    def test_plain_directory_long_source_is_not_silently_lost(self):
        plain=self.root/'plain';plain.mkdir();self.long_source(plain)
        result=ZeroNitScanner(scope='all').scan_paths([plain])
        self.assertEqual(result.exit_code,2);self.assertIn('long path',result.error_message.lower())

    @unittest.skipUnless(os.name=='nt','Windows UTF-16 path length')
    def test_unicode_long_path_cannot_bypass_the_refusal(self):
        count=(275-len(str(self.repo)))//2
        path=self.repo/('\U0001f642'*count+'.ts')
        self.assertLess(len(str(path)),260)
        self.assertGreaterEqual(len(str(path).encode('utf-16-le'))//2,260)
        Path(extended(path)).write_text(BAD,encoding='utf8')
        for target in (self.repo,path,extended(path)):
            with self.subTest(target=str(target)):
                result=ZeroNitScanner(scope='all').scan_paths([target])
                self.assertEqual(result.exit_code,2);self.assertIn('long path',result.error_message.lower())

    @unittest.skipUnless(os.name=='nt','Real Windows directory junction')
    def test_outside_junction_is_refused_before_git_in_every_scope(self):
        outside=self.root/'outside';outside.mkdir();(outside/'leak.ts').write_text(BAD)
        self.junction(self.repo/'escape',outside)
        for scope in ('backend','all'):
            with self.subTest(scope=scope):
                calls=[];original=subprocess.run
                def observe(command,*args,**kwargs):
                    if 'ls-files' in command:calls.append(command)
                    return original(command,*args,**kwargs)
                with patch('src.cli.scan_scope.subprocess.run',side_effect=observe):
                    result=ZeroNitScanner(scope=scope).scan_paths([self.repo])
                self.assertEqual(result.exit_code,2);self.assertEqual(calls,[])
                self.assertFalse(any(str(outside) in m.file for m in result.matches))

    @unittest.skipUnless(os.name=='nt','Real Windows directory junction')
    def test_junction_loop_terminates_with_an_explicit_refusal(self):
        self.junction(self.repo/'loop',self.repo);start=time.perf_counter()
        result=ZeroNitScanner(scope='all',timeout=2).scan_paths([self.repo])
        self.assertLess(time.perf_counter()-start,5);self.assertEqual(result.exit_code,2)

    @unittest.skipUnless(os.name=='nt','Real Windows directory junction')
    def test_explicit_alias_cannot_erase_its_repository_boundary(self):
        outside=self.root/'outside';outside.mkdir();(outside/'leak.ts').write_text(BAD)
        self.junction(self.repo/'escape',outside)
        result=ZeroNitScanner(scope='all').scan_paths([self.repo/'escape/leak.ts'])
        self.assertEqual(result.exit_code,2);self.assertEqual(result.matches,[])

    def controlled_link(self, link, destination):
        original_resolve=Path.resolve;original_lstat=Path.lstat
        def resolve(path,*args,**kwargs):
            return destination if path==link else original_resolve(path,*args,**kwargs)
        def lstat(path,*args,**kwargs):
            if path==link:return SimpleNamespace(st_mode=stat.S_IFLNK|0o777,st_file_attributes=0x400)
            return original_lstat(path,*args,**kwargs)
        return patch.object(Path,'resolve',resolve),patch.object(Path,'lstat',lstat)

    def test_controlled_outside_file_symlink_is_refused_before_read(self):
        outside=self.root/'outside.ts';outside.write_text(BAD)
        link=self.repo/'linked.ts';link.write_text('export const n=1;')
        first,second=self.controlled_link(link,outside);reads=[];original=Path.read_bytes
        def read(path):
            if path in (outside,link):reads.append(path)
            return original(path)
        with first,second,patch.object(Path,'read_bytes',read):
            for scope in ('backend','all'):
                for target in (self.repo,link):
                    with self.subTest(scope=scope,target=str(target)):
                        result=ZeroNitScanner(scope=scope).scan_paths([target])
                        self.assertEqual(result.exit_code,2)
                        # Controlled in-process CLI coverage; native symlink creation
                        # is separately attempted and recorded by the live harness.
                        output=io.StringIO();errors=io.StringIO()
                        with patch.object(sys,'argv',['zeronit','scan',str(target),'--scope',scope,'--json']),contextlib.redirect_stdout(output),contextlib.redirect_stderr(errors):
                            self.assertEqual(zeronit.main(),2)
                        self.assertIn('boundary',output.getvalue()+errors.getvalue())
        self.assertEqual(reads,[])

    def test_controlled_policy_symlinks_cannot_suppress_or_import_outside_data(self):
        (self.repo/'live.ts').write_text(BAD)
        for name,text in (('.zeronitignore','*\n'),('.zeronit.yaml','ignore_rules:\n  sec-1: ["**/*"]\n')):
            with self.subTest(policy=name):
                link=self.repo/name;link.write_text(text);outside=self.root/name;outside.write_text(text)
                first,second=self.controlled_link(link,outside)
                try:
                    with first,second:result=ZeroNitScanner(scope='all').scan_paths([self.repo])
                    self.assertEqual(result.exit_code,2)
                finally:link.unlink()

    def test_walk_errors_are_operational_failures(self):
        plain=self.root/'plain';plain.mkdir()
        original=os.walk
        def denied(*args,onerror=None,**kwargs):
            if Path(args[0])!=plain:return original(*args,onerror=onerror,**kwargs)
            if onerror:onerror(PermissionError('boundary fixture denied'))
            return iter(())
        with patch('src.cli.scan_scope.os.walk',side_effect=denied):
            result=ZeroNitScanner(scope='all').scan_paths([plain])
        self.assertEqual(result.exit_code,2);self.assertIn('denied',result.error_message)

    def test_plain_dependency_directory_case_is_still_excluded(self):
        plain=self.root/'plain';plain.mkdir()
        dependency=plain/'NODE_MODULES';dependency.mkdir()
        (dependency/'bundle.ts').write_text(BAD+'x'*1_000_001)
        live=plain/'live.ts';live.write_text(BAD)
        result=ZeroNitScanner(scope='all').scan_paths([plain])
        self.assertFalse(result.has_error,result.error_message)
        self.assertEqual(result.skipped_files,[])
        self.assertEqual({Path(match.file) for match in result.matches},{live})

    @unittest.skipUnless(os.name=='nt','Real Windows directory junction')
    def test_diff_refuses_junction_before_git_status(self):
        outside=self.root/'outside';outside.mkdir();(outside/'leak.ts').write_text(BAD)
        self.junction(self.repo/'escape',outside);calls=[];original=subprocess.run
        def observe(command,*args,**kwargs):
            if 'status' in command:calls.append(command)
            return original(command,*args,**kwargs)
        with patch('src.cli.scanner.subprocess.run',side_effect=observe):
            result=ZeroNitScanner.discover_diff(self.repo)
        self.assertTrue(result.error_message);self.assertEqual(calls,[])

    @unittest.skipUnless(os.name=='nt','Real Windows directory junction')
    def test_revision_policy_cannot_enumerate_a_junction_before_scanning(self):
        (self.repo/'live.ts').write_text(BAD)
        subprocess.run(['git','add','.'],cwd=self.repo,env=self.env,check=True)
        subprocess.run(['git','-c','user.name=Boundary','-c','user.email=boundary@example.invalid','commit','-qm','base'],cwd=self.repo,env=self.env,check=True,capture_output=True)
        revision=subprocess.check_output(['git','rev-parse','HEAD'],cwd=self.repo,env=self.env,text=True).strip()
        (self.repo/'.zeronit.yaml').write_text(f'ignore_rules_revision: {revision}\nignore_rules:\n  sec-1: ["live.ts"]\n')
        outside=self.root/'outside';outside.mkdir();self.junction(self.repo/'escape',outside)
        calls=[];original=subprocess.run
        def observe(command,*args,**kwargs):
            if 'status' in command:calls.append(command)
            return original(command,*args,**kwargs)
        with patch('src.cli.scan_scope.subprocess.run',side_effect=observe),self.assertRaises(OSError):
            ZeroNitScanner(scope='all',policy_roots=[self.repo])
        self.assertEqual(calls,[])
