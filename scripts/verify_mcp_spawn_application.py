"""Opt-in real MCP/Chromium-extension failure/repair replay on a disposable checkout.

Requires clean Playwright cfe490d, Node24.20.0, pinned installed dependencies and
matching Chromium. Runs upstream builds/tests without watchers; restores source
and the exact preexisting core bundle. Output must be outside the checkout.
"""
import argparse
import ctypes
from hashlib import sha256
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.cli.node_builtin_context import establish
from src.cli.node_build_profile import SPAWN_SOURCE, SPAWN_CONTEXT

REVISION = 'cfe490d941f992655948eee8fd4fd94e1c4234bf'
SOURCE_HASH = '5f19dfb0034a2877029c36e5a4c665082ff27a1b0af22374f8f796f91d98078d'
OLD = """    spawn(executablePath, args, {
      windowsHide: true,
      detached: true,
      shell: false,
      stdio: 'ignore',
    });"""
NEW = """    await new Promise<void>((resolve, reject) => {
      const child = spawn(executablePath, args, {
        windowsHide: true,
        detached: true,
        shell: false,
        stdio: 'ignore',
      });
      child.once('error', reject);
      child.once('spawn', () => resolve());
    });"""


def run(command, checkout, output, label, *, timeout=1200, expected=0):
    kernel = job = child = None
    try:
        kwargs = {}
        if os.name == 'nt':
            from src.cli.resource_budget import _create_memory_job
            kernel, job = _create_memory_job(1_800_000_000, 0x200)
            kwargs['creationflags'] = 4
        else:
            kwargs['start_new_session'] = True
        with (output/(label+'.log')).open('wb') as log:
            child = subprocess.Popen(command, cwd=checkout, stdout=log, stderr=subprocess.STDOUT,
                                     env=dict(os.environ, npm_config_ignore_scripts='true'), **kwargs)
            if job is not None:
                from src.cli.resource_budget import _resume_created_process
                if not kernel.AssignProcessToJobObject(job, ctypes.c_void_p(int(child._handle))):
                    raise ctypes.WinError(ctypes.get_last_error())
                _resume_created_process(kernel, child.pid)
            code = child.wait(timeout=timeout)
        if code != expected:
            raise RuntimeError(f'{label}: exit{code}, expected{expected}; see {output/(label+".log")}')
    finally:
        if job is not None:
            kernel.CloseHandle(job)
        elif child is not None:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if child is not None and child.poll() is None:
            child.kill()
            child.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--checkout', required=True, type=Path)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    checkout, output = args.checkout.resolve(), args.out.resolve()
    assert not output.is_relative_to(checkout), 'Use an external evidence directory'
    assert subprocess.check_output(['node', '--version']).decode().strip() == 'v24.20.0'
    assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=checkout).decode().strip() == REVISION
    assert not subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=no'], cwd=checkout)
    source = checkout/SPAWN_SOURCE
    original = source.read_bytes()
    normalized = original.replace(b'\r\n', b'\n')
    assert sha256(normalized).hexdigest() == SOURCE_HASH and normalized.decode().count(OLD) == 1
    evidence = establish(source, time.monotonic()+10, modules=('node:child_process', 'child_process'), reviewed_build='child-spawn')
    assert evidence.runtime_context == SPAWN_CONTEXT
    bundle = checkout/'packages/playwright-core/lib/coreBundle.js'
    saved_bundle = bundle.read_bytes()
    output.mkdir(parents=True, exist_ok=False)
    (output/'source-recovery.txt').write_bytes(original)
    (output/'bundle-recovery.backup').write_bytes(saved_bundle)
    summary = {'revision': REVISION, 'node': '24.20.0', 'controls': [], 'success_tests': [], 'scan_controls': []}
    try:
        for repaired in (False, True):
            label = 'repair' if repaired else 'original'
            if repaired:
                patch_text = normalized.decode().replace(OLD, NEW)
                source.write_bytes(patch_text.replace('\n', '\r\n').encode() if b'\r\n' in original else patch_text.encode())
                (output/'repair.patch').write_bytes(subprocess.check_output(['git', 'diff', '--', SPAWN_SOURCE], cwd=checkout))
            run(['node', 'utils/build/build.js', '--disable-install'], checkout, output, label+'-build')
            summary[label+'_bundle_sha256'] = sha256(bundle.read_bytes()).hexdigest()
            for index in range(1, 4):
                case = label+'-'+str(index)
                receipt = output/(case+'.json')
                run(['node', str(ROOT/'scripts/mcp-spawn-application.cjs'), str(checkout), str(receipt),
                     str(output/'missing-browser.exe')], checkout, output, case, timeout=30)
                row = json.loads(receipt.read_text())
                assert row['initialized'], row
                if repaired:
                    assert not row['closedBeforeCleanup'] and row['tool']['isError'], row
                    assert 'ENOENT' in json.dumps(row['tool']) and 'browser_tabs' in row['toolsAfterError'], row
                    assert "Unhandled 'error' event" not in row['stderr'], row
                else:
                    assert row['closedBeforeCleanup'] and 'Connection closed' in row['error'], row
                    assert "Unhandled 'error' event" in row['stderr'] and 'ENOENT' in row['stderr'], row
                summary['controls'].append({'case': case, 'pass': True, 'elapsedMs': row['elapsedMs']})
            run(['node', 'packages/playwright/cli.js', 'test', '--config=tests/extension/playwright.config.ts',
                 '--project=chromium', '--workers=1', '--retries=0', '--reporter=list',
                 '--output='+str(output/(label+'-test-results')), '-g', 'navigate with extension$'],
                checkout, output, label+'-extension', timeout=180)
            success_log = (output/(label+'-extension.log')).read_text(encoding='utf8', errors='replace')
            assert '1 passed' in success_log and 'skipped' not in success_log, success_log
            summary['success_tests'].append({'case': label, 'passed': 1, 'actual_chromium_extension': True})
            run([sys.executable, '-B', str(ROOT/'zeronit.py'), 'scan', str(source), '--scope', 'all', '--json'],
                checkout, output, label+'-scan', expected=0 if repaired else 1, timeout=60)
            wire = json.loads((output/(label+'-scan.log')).read_text(encoding='utf8'))
            assert not wire['skippedFiles'] and wire['defectCount'] == int(not repaired), wire
            summary['scan_controls'].append({'case': label, 'findings': wire['defectCount']})
    finally:
        source.write_bytes(original)
        bundle.write_bytes(saved_bundle)
        assert source.read_bytes() == original and bundle.read_bytes() == saved_bundle
        summary['restored_source_sha256'] = sha256(original).hexdigest()
        summary['restored_bundle_sha256'] = sha256(saved_bundle).hexdigest()
        summary['tracked_status'] = subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=no'], cwd=checkout).decode()
        (output/'summary.json').write_text(json.dumps(summary, indent=2), encoding='utf8')
    assert not summary['tracked_status'], summary
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
