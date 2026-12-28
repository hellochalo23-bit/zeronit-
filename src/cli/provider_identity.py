"""Read-only, bounded identity evidence for one verified Node provider model.

Reuse the project's alias resolver; never execute dependency code or a resolver
subprocess. Unknown graphs/implementations are explicit, not a name-based proof.
"""
from hashlib import sha256
import os
from pathlib import Path
import stat
import time

from .scan_scope import repository_root
from .symbol_graph import (AliasResolver, DiskBackend, ImportEdge, is_reparse,
                           parse_jsonc, safe_rel_path)


class ProviderUnverified(ValueError):
    """The candidate's dependency/runtime context cannot establish the model."""


PINS = {
    'yazl/index.js': '73c9e5b6c10dea1892f13f4180be0c11b061b5d60f9937dd4f5cae6a47ec36c2',
    'yazl/package.json': '7b6bb328a96f05a975445488ccd166bfe2de2988fc6d9929045eb9eafdfaee28',
    'buffer-crc32/dist/index.cjs': 'f6f07fba44d572f4290a306300707ca0ca813199c97b81aa87e7b762bfcc721f',
    'buffer-crc32/package.json': '938f1de0f2ad17d651a4e6f981b3ba56ab47b3c1ec18378d1504dd63fadb70d0',
}


class Evidence(DiskBackend):
    """Canonical resolver backend with positive AND negative read receipts."""
    def __init__(self, root, deadline):
        super().__init__(root, max_file_bytes=1_000_000)
        self.deadline = deadline
        self.receipts = {}

    def check(self):
        if time.monotonic() >= self.deadline:
            raise TimeoutError('Provider identity deadline exceeded')

    def path(self, relative):
        self.check()
        if safe_rel_path(relative) is None:
            raise ProviderUnverified('provider evidence escapes project boundary')
        path = self.contain_root / relative
        for ancestor in (path, *path.parents):
            if not ancestor.is_relative_to(self.contain_root):
                break
            try:
                if is_reparse(ancestor.lstat()):
                    raise ProviderUnverified('provider evidence crosses a reparse entry')
            except FileNotFoundError:
                pass
        return path

    def kind(self, relative):
        path = self.path(relative)
        try:
            mode = path.lstat().st_mode
            result = 'file' if stat.S_ISREG(mode) else 'directory' if stat.S_ISDIR(mode) else 'other'
        except FileNotFoundError:
            result = 'missing'
        self.receipts.setdefault(('kind', relative), result)
        return result

    def raw(self, relative, limit=256 * 1024):
        path = self.path(relative)
        try:
            if not stat.S_ISREG(path.lstat().st_mode):
                raise ProviderUnverified(f'non-file provider evidence: {relative}')
            with path.open('rb') as handle:
                result = handle.read(limit + 1)
            if len(result) > limit:
                raise ProviderUnverified(f'provider evidence exceeds read allowance: {relative}')
        except FileNotFoundError:
            result = None
        self.receipts.setdefault(('raw', relative), result)
        return result

    def exists_file(self, relative):
        return self.kind(relative) == 'file'

    def read_config(self, relative):
        raw = self.raw(relative)
        try:
            return raw.decode('utf-8-sig') if raw is not None else None
        except UnicodeDecodeError as error:
            raise ProviderUnverified(f'invalid provider configuration: {relative}') from error

    def read_source(self, relative):
        raw = self.raw(relative, 1_000_000)
        try:
            return raw.decode('utf-8-sig') if raw is not None else None
        except UnicodeDecodeError as error:
            raise ProviderUnverified(f'invalid local provider source: {relative}') from error

    def mapping(self, relative):
        text = self.read_config(relative)
        data = parse_jsonc(text) if text is not None else None
        if text is not None and data is None:
            raise ProviderUnverified(f'invalid provider configuration: {relative}')
        return data

    def verify(self):
        for (kind, relative), expected in list(self.receipts.items()):
            actual = self.kind(relative) if kind == 'kind' else self.raw(relative, 1_000_000)
            if actual != expected:
                raise ValueError(f'Provider graph changed during analysis: {relative}')


def _config(evidence, relative, seen=(), *, modules=('yazl',)):
    if relative in seen or len(seen) >= 6:
        raise ProviderUnverified('provider config inheritance is cyclic or unsupported')
    data = evidence.mapping(relative)
    if data is None:
        raise ProviderUnverified(f'missing provider config: {relative}')
    parent = data.get('extends')
    if parent:
        if not isinstance(parent, str) or not parent.startswith('.'):
            raise ProviderUnverified('provider config inheritance needs a supported local parent')
        joined = AliasResolver._join_path_pattern(str(Path(relative).parent).replace('\\', '/'), parent)
        if not joined:
            raise ProviderUnverified('provider config parent escapes project')
        if not joined.endswith('.json'):
            joined += '.json'
        _config(evidence, joined, (*seen, relative), modules=modules)
    options = data.get('compilerOptions', {})
    if not isinstance(options, dict):
        raise ProviderUnverified('invalid provider compiler options')
    resolution = options.get('moduleResolution', '')
    if not isinstance(resolution, str):
        raise ProviderUnverified('invalid provider module resolution option')
    if resolution.lower() == 'bundler':
        raise ProviderUnverified('bundler runtime provider identity is unverified')
    paths = options.get('paths', {})
    if 'baseUrl' in options and not isinstance(options['baseUrl'], str):
        raise ProviderUnverified('invalid provider baseUrl')
    if not isinstance(paths, dict):
        raise ProviderUnverified('invalid provider alias paths')
    for key, values in paths.items():
        if not isinstance(key, str) or not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            raise ProviderUnverified('invalid provider alias paths')
        before, star, after = key.partition('*')
        for module in modules:
            if key == module or star and module.startswith(before) and module.endswith(after):
                raise ProviderUnverified(f'configured {module} alias requires different provider evidence')


def _package(evidence, directory, name):
    current = directory
    while current.is_relative_to(evidence.contain_root):
        relative = (current / 'node_modules' / name).relative_to(evidence.contain_root).as_posix()
        kind = evidence.kind(relative)
        if any(evidence.exists_file(relative + ext) for ext in ('.js', '.json', '.node')):
            raise ProviderUnverified(f'file shadows the {name} package directory')
        if kind == 'directory':
            return relative
        if kind != 'missing':
            raise ProviderUnverified(f'nonstandard {name} package resolution')
        if current == evidence.contain_root:
            break
        current = current.parent
    raise ProviderUnverified(f'{name} is not installed inside the project boundary')


def establish(path, deadline):
    """Return immutable file evidence for standard Node resolution, or explain why not."""
    if any(os.environ.get(key) for key in ('NODE_OPTIONS', 'NODE_PATH', 'TS_NODE_PROJECT',
                                          'TS_NODE_COMPILER_OPTIONS', 'TSX_TSCONFIG_PATH')):
        raise ProviderUnverified('custom Node loader/search environment')
    path = Path(path).resolve()
    root = repository_root(path)
    if root is None:
        root = next((p for p in path.parents if (p / 'package.json').is_file()), None)
    if root is None:
        raise ProviderUnverified('provider project boundary is unavailable')
    evidence = Evidence(root, deadline)
    relative = path.relative_to(root).as_posix()
    resolver = AliasResolver(evidence)
    directories = resolver._ancestor_dirs(relative)
    for directory in directories:
        prefix = directory + '/' if directory else ''
        package = evidence.mapping(prefix + 'package.json')
        if package and (package.get('workspaces') or package.get('browser')):
            raise ProviderUnverified('workspace/browser provider resolution is not established')
        for marker in ('.pnp.cjs', '.pnp.js'):
            if evidence.exists_file(prefix + marker):
                raise ProviderUnverified('PnP provider resolution is not established')
    for directory in directories:
        prefix = directory + '/' if directory else ''
        found = next((prefix + f for f in ('tsconfig.json', 'jsconfig.json') if evidence.exists_file(prefix + f)), None)
        if found:
            _config(evidence, found)
            break
    edge = ImportEdge('yazl', ('ZipFile',), False, False, 0, 1)
    if resolver.resolve_edge(relative, edge) is not None:
        raise ProviderUnverified('project resolver identifies a local yazl replacement')
    provider = _package(evidence, path.parent, 'yazl')
    dependency = _package(evidence, root / provider, 'buffer-crc32')
    entries = ((provider, 'yazl', ('index.js', 'package.json')),
               (dependency, 'buffer-crc32', ('dist/index.cjs', 'package.json')))
    for location, package, files in entries:
        for file in files:
            raw = evidence.raw(location + '/' + file)
            if raw is None or sha256(raw).hexdigest() != PINS[package + '/' + file]:
                raise ProviderUnverified(f'{package} implementation/version is not the verified pin')
    evidence.verify()
    return evidence, {'provider': 'yazl', 'version': '3.3.1', 'resolution': 'standard-node',
                      'entrySha256': PINS['yazl/index.js']}
