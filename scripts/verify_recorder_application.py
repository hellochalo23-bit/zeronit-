"""Opt-in full Playwright recorder build/fault/repair check; requires its pinned deps/browser.

Usage: python scripts/verify_recorder_application.py --checkout PATH --out PATH
Runs the upstream build (no watch), uses genuine route/path/MIME services and
Chromium, then restores the original source, generated asset and original build.
The checkout must be a disposable, clean cfe490d worktree. Never run in parallel
with another build/test using it. This is not part of lightweight scanner CI.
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

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.cli.node_builtin_context import establish
from src.cli.node_build_profile import SOURCE, CONTEXT
import time


def build(checkout, out, label):
    env = dict(os.environ, npm_config_ignore_scripts='true')
    with (out/(label+'.log')).open('wb') as log:
        run = subprocess.run(['node', 'utils/build/build.js', '--disable-install'],
                             cwd=checkout, env=env, stdout=log, stderr=subprocess.STDOUT, timeout=1200)
    if run.returncode:
        raise RuntimeError(f'{label} failed: {run.returncode}; see {out/(label+".log")}')
    return sha256((checkout/'packages/playwright-core/lib/coreBundle.js').read_bytes()).hexdigest()


def application(checkout, out, label, missing):
    asset = checkout/'packages/playwright-core/lib/vite/recorder/index.html'
    backup = asset.with_suffix('.html.fault-backup')
    assert asset.resolve().is_relative_to(checkout) and asset.is_file() and not backup.exists()
    expected = sha256(asset.read_bytes()).hexdigest()
    kernel = job = child = None
    try:
        if missing:
            asset.rename(backup)
        kwargs = {}
        if os.name == 'nt':
            from src.cli.resource_budget import _create_memory_job
            kernel, job = _create_memory_job(1_800_000_000, 0x200)
            kwargs['creationflags'] = 4
        else:
            kwargs['start_new_session'] = True
        env = dict(os.environ, PWTEST_UNDER_TEST='1', PWTEST_CLI_IS_UNDER_TEST='1', PWTEST_CLI_HEADLESS='1')
        child = subprocess.Popen(['node', '--unhandled-rejections=strict',
                                  str(ROOT/'scripts/recorder-application.cjs'), str(checkout)],
                                 cwd=checkout, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs)
        if job is not None:
            from src.cli.resource_budget import _resume_created_process
            if not kernel.AssignProcessToJobObject(job, ctypes.c_void_p(int(child._handle))):
                raise ctypes.WinError(ctypes.get_last_error())
            _resume_created_process(kernel, child.pid)
        stdout, stderr = child.communicate(timeout=40)
        (out/(label+'.stdout')).write_bytes(stdout)
        (out/(label+'.stderr')).write_bytes(stderr)
        return {'case': label, 'missing': missing, 'exit': child.returncode,
                'events': [json.loads(line) for line in stdout.decode('utf-8-sig').splitlines() if line.startswith('{')],
                'expected_asset_sha256': expected}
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
        if missing and backup.exists():
            backup.rename(asset)
        assert sha256(asset.read_bytes()).hexdigest() == expected


def verify(row, repaired):
    fatal = [e for e in row['events'] if e.get('event') == 'fatal']
    if row['missing'] and not repaired:
        assert row['exit'] == 1 and any(e.get('origin') == 'unhandledRejection' and e.get('code') == 'ENOENT' for e in fatal), row
        return
    assert row['exit'] == 0 and not fatal and any(e.get('event') == 'application-settled' for e in row['events']), row
    response = next(e for e in row['events'] if e.get('event') == 'recorder-response')
    assert response['status'] == (404 if row['missing'] else 200), row
    if row['missing']:
        assert 'Recorder asset unavailable' in response['dom']['bodyText'], row
        assert any(e.get('event') == 'handled' and e.get('code') == 'ENOENT' for e in row['events']), row
    else:
        assert response['sha256'] == row['expected_asset_sha256'], row
        assert response['dom']['title'] == 'Playwright Inspector' and response['dom']['rootChildren'] > 0, row
        assert response['headers'].get('content-type') == 'text/html', row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--checkout', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    checkout, out = args.checkout.resolve(), args.out.resolve()
    assert not out.is_relative_to(checkout), 'Keep evidence outside the upstream checkout'
    out.mkdir(parents=True, exist_ok=True)
    source = checkout/SOURCE
    original = source.read_bytes()
    assert sha256(original).hexdigest() == '36df03c094e5bfc04381be11e4104b5cb64adc5badde7af32d42fe060e3a1615', 'Original pinned source required'
    evidence = establish(source, time.monotonic()+15, reviewed_build=True)
    assert evidence.runtime_context == CONTEXT
    assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=checkout).decode().strip() == 'cfe490d941f992655948eee8fd4fd94e1c4234bf'
    assert not subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=no'], cwd=checkout)
    (out/'recorderApp.original.ts').write_bytes(original)
    needle = b'          }).catch(() => {});\n        });\n      });'
    replacement = b'''          }).catch(() => {});
        }).catch(error => {
          console.log(JSON.stringify({event: "handled", code: error.code}));
          route.fulfill({status: 404, body: "Recorder asset unavailable"}).catch(() => {});
        });
      });'''
    assert original.count(needle) == 1
    rows = []
    original_bundle = build(checkout, out, 'build-original')
    try:
        for repaired in (False, True):
            if repaired:
                source.write_bytes(original.replace(needle, replacement))
                (out/'recorderApp.repaired.ts').write_bytes(source.read_bytes())
                build(checkout, out, 'build-repaired')
            for attempt in range(3):
                for missing in (False, True):
                    label = f'{"repaired" if repaired else "original"}-{attempt}-{int(missing)}'
                    row = application(checkout, out, label, missing)
                    rows.append(row)
                    (out/'receipts.json').write_text(json.dumps(rows, indent=2), encoding='utf8')
                    verify(row, repaired)
                    print('PASS', label, row['exit'], flush=True)
    finally:
        source.write_bytes(original)
        restored = build(checkout, out, 'build-restored-original')
    assert restored == original_bundle
    assert not subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=no'], cwd=checkout)
    print('PASS: 12 actual-application controls; source, asset and original bundle restored')


if __name__ == '__main__':
    main()
