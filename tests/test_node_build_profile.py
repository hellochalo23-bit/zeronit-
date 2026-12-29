"""Pinned-build policy plumbing; the real build receipts are documented separately."""
from hashlib import sha256
from pathlib import Path
import os
import tempfile
import time
import unittest
import subprocess
from unittest.mock import patch

from src.cli.node_builtin_context import establish
from src.cli import node_build_profile as profile
from src.cli.provider_identity import ProviderUnverified
from tests.test_read_chain_failures import BROKEN, REPAIRED


class NodeBuildProfile(unittest.TestCase):
    def fixture(self, directory, *, source_path=profile.SOURCE, code=BROKEN, additional_pins=None):
        root = Path(directory)
        env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
        run = subprocess.run(['git', 'init', '--quiet', str(root)], env=env, capture_output=True)
        self.assertEqual(run.returncode, 0, run.stderr.decode('utf8', 'replace'))
        files = {name: ('// fixture '+name+'\n').encode() for name in profile.PINS}
        files.update({name: ('// fixture '+name+'\n').encode() for name in additional_pins or ()})
        files['package.json'] = b'{"private":true}\n'
        files['packages/playwright-core/package.json'] = b'{"name":"playwright-core"}\n'
        files['tsconfig.json'] = b'{"compilerOptions":{"moduleResolution":"bundler"}}\n'
        for name, raw in files.items():
            target = root/name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
        source = root/source_path
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_text(code, encoding='utf8')
        return source, {name: sha256(raw).hexdigest() for name, raw in files.items()}

    def test_paired_scanner_context_and_line_endings(self):
        # Substitute only the reviewed contract hashes, not hashing, evidence,
        # source matching or scanner logic. No claim these fixtures are upstream.
        from src.cli.scanner import ZeroNitScanner
        scanner = ZeroNitScanner(scope='all')
        for crlf in (False, True):
            with self.subTest(crlf=crlf), tempfile.TemporaryDirectory() as directory:
                source, pins = self.fixture(directory)
                if crlf:
                    for name in pins:
                        target = Path(directory)/name
                        target.write_bytes(target.read_bytes().replace(b'\n', b'\r\n'))
                with patch.dict(profile.PINS, pins, clear=True):
                    result = scanner.scan_paths([source])
                    self.assertFalse(result.has_error, result.error_message)
                    hits = [m for m in result.matches if m.match_data.get('verification', {}).get('stage') == 'node-read-chain-failure-ownership']
                    self.assertEqual(len(hits), 1)
                    self.assertEqual(hits[0].match_data['verification']['runtimeContext'], profile.CONTEXT)
                    source.write_text(REPAIRED, encoding='utf8')
                    result = scanner.scan_paths([source])
                    self.assertFalse(result.has_error, result.error_message)
                    self.assertFalse(result.matches)

    def test_each_changed_or_missing_build_input_is_unverified(self):
        for name in profile.PINS:
            for missing in (False, True):
                with self.subTest(name=name, missing=missing), tempfile.TemporaryDirectory() as directory:
                    source, pins = self.fixture(directory)
                    target = Path(directory)/name
                    if missing:
                        target.unlink()
                    else:
                        target.write_bytes(target.read_bytes()+b' ')
                    with patch.dict(profile.PINS, pins, clear=True):
                        from src.cli.provider_identity import Evidence
                        with self.assertRaises(ProviderUnverified):
                            profile.establish(Evidence(Path(directory), time.monotonic()+5), profile.SOURCE, 'tsconfig.json')
                        with self.assertRaises(ProviderUnverified):
                            establish(source, time.monotonic()+5, reviewed_build=True)

    def test_profile_is_opt_in_and_source_and_nearest_config_are_bounded(self):
        with tempfile.TemporaryDirectory() as directory:
            source, pins = self.fixture(directory)
            with patch.dict(profile.PINS, pins, clear=True):
                with self.assertRaises(ProviderUnverified):
                    establish(source, time.monotonic()+5)
                other = source.with_name('unreviewed.ts')
                other.write_text(BROKEN, encoding='utf8')
                with self.assertRaises(ProviderUnverified):
                    establish(other, time.monotonic()+5, reviewed_build=True)
                (source.parent/'tsconfig.json').write_text('{"compilerOptions":{"moduleResolution":"bundler"}}', encoding='utf8')
                with self.assertRaises(ProviderUnverified):
                    establish(source, time.monotonic()+5, reviewed_build=True)

    def test_profile_retains_browser_pnp_and_loader_refusal(self):
        for boundary in ('browser', 'pnp', 'loader'):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory() as directory:
                source, pins = self.fixture(directory)
                if boundary == 'browser':
                    (source.parent/'package.json').write_text('{"browser":{"fs":"./fake.js"}}', encoding='utf8')
                elif boundary == 'pnp':
                    (source.parent/'.pnp.cjs').write_text('', encoding='utf8')
                env = dict(os.environ)
                if boundary == 'loader':
                    env['NODE_OPTIONS'] = '--import ./loader.mjs'
                # Replace the Python view only. Clearing/repopulating Windows'
                # native environment loses inherited empty Git config values.
                with patch.dict(profile.PINS, pins, clear=True), patch.object(os, 'environ', env):
                    with self.assertRaises(ProviderUnverified):
                        establish(source, time.monotonic()+5, reviewed_build=True)
                # A later Git process must still inherit the original native
                # environment, including empty GIT_CONFIG_VALUE_* variables.
                run = subprocess.run(['git', '-C', directory, 'rev-parse', '--git-dir'], capture_output=True)
                self.assertEqual(run.returncode, 0, run.stderr.decode('utf8', 'replace'))

    def test_positive_and_negative_receipts_detect_later_mutation(self):
        for changed in ('build', 'config', 'package', 'pnp'):
            with self.subTest(changed=changed), tempfile.TemporaryDirectory() as directory:
                source, pins = self.fixture(directory)
                with patch.dict(profile.PINS, pins, clear=True):
                    evidence = establish(source, time.monotonic()+5, reviewed_build=True)
                    target = {'build': Path(directory)/'utils/build/build.js',
                              'config': source.parent/'tsconfig.json',
                              'package': source.parent/'package.json',
                              'pnp': source.parent/'.pnp.cjs'}[changed]
                    target.write_text('{}', encoding='utf8')
                    with self.assertRaises(ValueError):
                        evidence.verify()

    def spawn_fixture(self, directory):
        from tests.test_child_spawn_failures import BROKEN as SPAWN_BROKEN
        source, pins = self.fixture(directory, source_path=profile.SPAWN_SOURCE, code=SPAWN_BROKEN,
                                    additional_pins=profile.SPAWN_PINS)
        return source, {k: v for k, v in pins.items() if k in profile.PINS}, {k: pins[k] for k in profile.SPAWN_PINS}

    def test_spawn_profile_pairs_and_normalized_pins(self):
        from src.cli.scanner import ZeroNitScanner
        from tests.test_child_spawn_failures import REPAIRED as SPAWN_REPAIRED, STAGE
        scanner = ZeroNitScanner(scope='all')
        for crlf in (False, True):
            with self.subTest(crlf=crlf), tempfile.TemporaryDirectory() as directory:
                source, pins, extras = self.spawn_fixture(directory)
                if crlf:
                    for name in {**pins, **extras}:
                        target = Path(directory)/name
                        target.write_bytes(target.read_bytes().replace(b'\n', b'\r\n'))
                with patch.dict(profile.PINS, pins, clear=True), patch.dict(profile.SPAWN_PINS, extras, clear=True):
                    result = scanner.scan_paths([source])
                    self.assertFalse(result.has_error, result.error_message)
                    hits = [m for m in result.matches if m.match_data.get('verification', {}).get('stage') == STAGE]
                    self.assertEqual(len(hits), 1)
                    self.assertEqual(hits[0].match_data['verification']['runtimeContext'], profile.SPAWN_CONTEXT)
                    source.write_text(SPAWN_REPAIRED, encoding='utf8')
                    result = scanner.scan_paths([source])
                    self.assertFalse(result.has_error, result.error_message)
                    self.assertFalse(result.matches)

    def test_spawn_profile_each_pin_and_missing_config_are_refused(self):
        for name in {**profile.PINS, **profile.SPAWN_PINS}:
            for missing in (False, True):
                with self.subTest(name=name, missing=missing), tempfile.TemporaryDirectory() as directory:
                    source, pins, extras = self.spawn_fixture(directory)
                    target = Path(directory)/name
                    if missing:
                        target.unlink()
                    else:
                        target.write_bytes(target.read_bytes()+b' ')
                    with patch.dict(profile.PINS, pins, clear=True), patch.dict(profile.SPAWN_PINS, extras, clear=True):
                        with self.assertRaises(ProviderUnverified):
                            establish(source, time.monotonic()+5, reviewed_build='child-spawn')

    def test_spawn_profile_purpose_scope_and_ancestor_mutation(self):
        for changed in ('nearest-config', 'browser', 'pnp', 'loader', 'extra-pin'):
            with self.subTest(changed=changed), tempfile.TemporaryDirectory() as directory:
                source, pins, extras = self.spawn_fixture(directory)
                with patch.dict(profile.PINS, pins, clear=True), patch.dict(profile.SPAWN_PINS, extras, clear=True):
                    with self.assertRaises(ProviderUnverified):
                        establish(source, time.monotonic()+5, reviewed_build=True)
                    with self.assertRaises(ProviderUnverified):
                        establish(source, time.monotonic()+5, reviewed_build='unsupported')
                    evidence = establish(source, time.monotonic()+5, reviewed_build='child-spawn')
                    if changed == 'loader':
                        with patch.object(os, 'environ', dict(os.environ, NODE_OPTIONS='--import ./custom.mjs')):
                            with self.assertRaises(ProviderUnverified):
                                establish(source, time.monotonic()+5, reviewed_build='child-spawn')
                        continue
                    target = {'nearest-config': source.parent/'tsconfig.json',
                              'browser': source.parent/'package.json', 'pnp': source.parent/'.pnp.cjs',
                              'extra-pin': Path(directory)/next(iter(extras))}[changed]
                    target.write_text('{"browser":{"child_process":false}}' if changed == 'browser' else '{}')
                    with self.assertRaises(ValueError):
                        evidence.verify()
                    with self.assertRaises(ProviderUnverified):
                        establish(source, time.monotonic()+5, reviewed_build='child-spawn')
