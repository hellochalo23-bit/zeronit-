"""End-to-end ownership coverage must survive larger sources and compact records."""

from pathlib import Path
import json
import subprocess
import sys
import tempfile
import unittest
import time
import gc
import weakref
from unittest.mock import patch

from src.cli.ownership_transport import RecordPacker, SourceView, materialize
from src.cli.ownership_syntax import _native
from src.cli.resource_budget import run_native, NativeOutputLimitError

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"


class OwnershipTransport(unittest.TestCase):
    def test_large_listener_handoff_is_checked_by_the_ordinary_cli(self):
        source=(FIXTURES/'listener_ownership'/'discarded.ts').read_text(encoding='utf8')
        source+='\n'+'\n'.join(
            f'function unrelated{i}(x: number): number {{ return x + {i}; }}'
            for i in range(3300)
        )
        self.assertGreater(len(source.encode()),200_000)
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/'source.ts'
            path.write_text(source,encoding='utf8')
            run=subprocess.run([sys.executable,'-B',str(ROOT/'zeronit.py'),'scan',str(path),'--scope','all','--json'],
                               cwd=temp,capture_output=True,text=True,timeout=120)
        payload=json.loads(run.stdout)
        self.assertEqual(run.returncode,1,run.stderr+str(payload.get('errorMessage')))
        findings=[m for m in payload['matches'] if m['ruleId']=='leak-3-event-listener-leak-typescript']
        self.assertEqual(len(findings),1)
        self.assertEqual(findings[0]['match']['range']['start']['line'],12)
        self.assertEqual(payload['skippedFiles'],[])
        self.assertIsNone(payload['errorMessage'])

    def test_source_backed_records_preserve_all_fields_and_unicode(self):
        source = '\ufeff// 😀 café\r\r\nconst x = "é";\n'.encode()
        view = SourceView(source)
        start = source.index(b'const')
        end = source.index(b';') + 1
        node = {"text": source[start:end].decode(), "range": view.range((start,end))}
        raw = dict(node, ruleId="call", lines=view.lines((start,end)),
                   charCount=view.counts((start,end)), file="STDIN", language="TypeScript",
                   metaVariables={"single":{"VALUE":node},"multi":{"secondary":[node,node]},"transformed":{}},
                   labels=[dict(node,style="primary")], futureField={"keep":[1,None,True]})
        packer = RecordPacker(source)
        packed = packer.pack(raw)
        self.assertEqual(materialize(packed), raw)
        self.assertEqual(list(packed),list(raw))
        self.assertIsNot(packed,packer.pack(raw))
        self.assertIs(packed['metaVariables']['single']['VALUE'],packed['metaVariables']['multi']['secondary'][0])
        self.assertEqual(materialize(packer.pack(dict(node,style=None))),dict(node,style=None))
        self.assertEqual(view.point(start),{"line":1,"column":0})
        self.assertEqual(view.point(source.index(b'\r')),{"line":0,"column":10})
        self.assertEqual(view.lines((0,start-1)), '\ufeff// 😀 café\r\r')
        # A source view never retains records, so file data releases without GC.
        enabled=gc.isenabled()
        try:
            gc.disable()
            reference=weakref.ref(packer.view)
            del packed,packer
            self.assertIsNone(reference())
        finally:
            if enabled:gc.enable()

    def test_inconsistent_text_or_positions_are_refused(self):
        packer = RecordPacker('é\nabc'.encode())
        valid = {"text":"abc","range":packer.view.range((3,6))}
        for row in (dict(valid,text='abd'),dict(valid,range=packer.view.range((3,5)))):
            with self.assertRaises(ValueError):
                packer.pack(row)
        for offset in (-1,1,7,True):
            with self.assertRaises(ValueError):
                packer.view.point(offset)

    def test_native_retries_whole_source_rules_and_keeps_duplicate_order(self):
        source=b'abc'
        seen=[]
        view=SourceView(source)
        def native(command,**kwargs):
            config=json.loads(Path(command[command.index('--rule')+1]).read_text().split('\n---\n')[0])
            text=Path(command[command.index('--rule')+1]).read_text()
            seen.append(kwargs['input'])
            if '\n---\n' in text:
                return subprocess.CompletedProcess(command,3,b'',b'allocation failed')
            for start,end in ((0,1),(1,2),(0,1)):
                row={'ruleId':config['id'],'text':source[start:end].decode(),'range':view.range((start,end))}
                kwargs['stdout'].write(json.dumps(row).encode()+b'\n')
            return subprocess.CompletedProcess(command,1,None,b'')
        with patch('src.cli.ownership_syntax.run_native',side_effect=native):
            rows=_native(source,['compiler'],[('first',{}),('second',{})],time.monotonic()+5,10000,6)
            self.assertEqual([(r['ruleId'],r['text']) for r in rows],[(name,text) for name in ('first','second') for text in ('a','b','a')])
            self.assertIsNot(rows[0],rows[2])
            self.assertEqual(seen,[source]*3)
            with self.assertRaisesRegex(ValueError,'node budget'):
                _native(source,['compiler'],[('first',{}),('second',{})],time.monotonic()+5,10000,5)

    def test_bounded_native_output_and_timeout_reap_the_process(self):
        import src.cli.resource_budget as budget
        processes=[]
        original=subprocess.Popen
        def spawn(*args,**kwargs):
            process=original(*args,**kwargs)
            processes.append(process)
            return process
        for code,limit,timeout,error in (
            ('import os,time; os.write(1,b"x"*100000); time.sleep(10)',1024,3,NativeOutputLimitError),
            ('import time; time.sleep(10)',1024,.1,subprocess.TimeoutExpired),
        ):
            with tempfile.TemporaryFile() as output, patch.object(budget.subprocess,'Popen',side_effect=spawn):
                with self.assertRaises(error):
                    run_native([sys.executable,'-c',code],stdout=output,stderr=subprocess.PIPE,timeout=timeout,output_limit=limit)
            self.assertIsNotNone(processes[-1].poll())

    def test_malformed_or_partial_native_records_cannot_be_clean(self):
        valid={'ruleId':'call','text':'a','range':SourceView(b'a').range((0,1))}
        for body,exitcode,message in (
            (b'{',1,'Expecting'),(b'',1,'incomplete'),
            (json.dumps(dict(valid,ruleId='unknown')).encode()+b'\n',1,'Malformed'),
            (json.dumps(dict(valid,text='b')).encode()+b'\n',1,'text mismatch'),
        ):
            def native(command,**kwargs):
                kwargs['stdout'].write(body)
                return subprocess.CompletedProcess(command,exitcode,None,b'')
            with self.subTest(message=message),patch('src.cli.ownership_syntax.run_native',side_effect=native):
                with self.assertRaisesRegex(ValueError,message):
                    _native(b'a',['compiler'],[('call',{})],time.monotonic()+5,1000,10)

    def test_large_stream_handoff_is_checked_by_the_ordinary_cli(self):
        source = (FIXTURES / "stream_ownership" / "broken-owner.ts").read_text(encoding="utf8")
        source += "\n" + "\n".join(
            f"function unrelated{i}(value: number) {{ return value + {i}; }}"
            for i in range(1400)
        )
        self.assertGreater(len(source.encode()), 80_000)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "source.ts"
            path.write_text(source, encoding="utf8")
            run = subprocess.run(
                [sys.executable, "-B", str(ROOT / "zeronit.py"), "scan", str(path), "--scope", "all", "--json"],
                cwd=temp, capture_output=True, text=True, timeout=90,
            )
        payload = json.loads(run.stdout)
        self.assertEqual(run.returncode, 1, run.stderr + str(payload.get("errorMessage")))
        findings = [m for m in payload["matches"] if m["ruleId"] == "leak-2-unclosed-stream-descriptor-typescript"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["match"]["range"]["start"]["line"], 11)
        self.assertEqual(payload["skippedFiles"], [])
        self.assertIsNone(payload["errorMessage"])
