"""Offline Requests PR2737 replay; supply exact archives and Python 3.8.10."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
PROBE = r'''
import json, sys
from pathlib import Path
source = Path(sys.argv[1]).resolve()
assert sys.version_info[:3] == (3, 8, 10), sys.version
sys.path.insert(0, str(source))
import requests
assert Path(requests.__file__).resolve().parent == source/'requests'
results = []
for iteration in range(3):
    for mode in ('params-removal', 'headers-removal', 'normal', 'empty', 'replace'):
        session = requests.Session()
        session.trust_env = False
        session.params = {'drop': 'old', 'keep': 'yes'}
        session.headers['X-Drop'] = 'old'
        kwargs = {}
        if mode == 'params-removal': kwargs['params'] = {'drop': None}
        elif mode == 'headers-removal': kwargs['headers'] = {'X-Drop': None}
        elif mode == 'empty': kwargs['params'] = {}
        elif mode == 'replace': kwargs['params'] = {'drop': 'new'}
        try:
            prepared = session.prepare_request(requests.Request('GET', 'http://example.invalid/local', **kwargs))
            if mode == 'params-removal': assert 'drop=' not in prepared.url and 'keep=yes' in prepared.url
            if mode == 'headers-removal': assert 'X-Drop' not in prepared.headers
            if mode == 'replace': assert 'drop=new' in prepared.url
            if mode in ('normal', 'empty'): assert 'drop=old' in prepared.url
            row = {'iteration': iteration, 'case': mode, 'state': 'prepared'}
        except RuntimeError as error:
            row = {'iteration': iteration, 'case': mode, 'state': 'runtime-error', 'error': str(error)}
        finally:
            session.close()
        results.append(row)
print(json.dumps({'python': sys.version, 'requests': requests.__version__, 'results': results}))
'''


def fingerprint(package):
    digest = sha256()
    for path in sorted(package.rglob('*.py')):
        if path.is_symlink():
            raise ValueError('Symlink in application package')
        digest.update(path.relative_to(package).as_posix().encode('utf8') + b'\0' + sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--python', required=True)
    parser.add_argument('--parent', type=Path, required=True)
    parser.add_argument('--repair', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    manifest = json.loads((ROOT/'tests/fixtures/mapping_mutations/manifest.json').read_text(encoding='utf8'))
    receipt = {}
    for state in ('parent', 'repair'):
        source = getattr(args, state).resolve()
        before = fingerprint(source/'requests')
        if before != manifest[state]['package_sha256']:
            raise ValueError(f'{state} package differs from the reviewed exact revision')
        process = subprocess.run([args.python, '-B', '-c', PROBE, str(source)], capture_output=True, text=True, encoding='utf8', timeout=30, check=True)
        data = json.loads(process.stdout)
        for row in data['results']:
            expected = 'runtime-error' if state == 'parent' and row['case'] in ('params-removal', 'headers-removal') else 'prepared'
            if row['state'] != expected or expected == 'runtime-error' and row['error'] not in ('dictionary changed size during iteration', 'OrderedDict mutated during iteration'):
                raise AssertionError(row)
        if fingerprint(source/'requests') != before:
            raise ValueError('Application package changed during replay')
        scan = subprocess.run([sys.executable, '-B', str(ROOT/'zeronit.py'), 'scan', str(source/'requests/sessions.py'), '--scope', 'all', '--json'], capture_output=True, text=True, encoding='utf8', timeout=60)
        wire = json.loads(scan.stdout)
        expected = 1 if state == 'parent' else 0
        if scan.returncode != expected or len(wire['matches']) != expected or wire.get('error') or wire.get('skippedFiles'):
            raise AssertionError({'state': state, 'exit': scan.returncode, 'scan': wire})
        if expected and wire['matches'][0]['ruleId'] != 'logic-4-python':
            raise AssertionError(wire)
        receipt[state] = dict(revision=manifest[state]['revision'], package_sha256=before, application=data, scan=wire)
    args.out.write_text(json.dumps(receipt, indent=2)+'\n', encoding='utf8')
    print('Passed: 6 original failures, 6 repaired cases, 18 clean controls; original scan 1 / repair scan 0.')


if __name__ == '__main__':
    main()
