"""Read-only project evidence for literal Node built-ins; no dependency execution."""
import os
from pathlib import Path

from .provider_identity import Evidence, ProviderUnverified, _config
from .scan_scope import repository_root
from .symbol_graph import AliasResolver

MODULES=('node:http','http','node:fs/promises','fs/promises')


def establish(path, deadline, *, modules=MODULES, reviewed_build=False):
    if reviewed_build not in (False, True, 'child-spawn'):
        raise ProviderUnverified('Node built-in context unverified: unsupported build purpose')
    if any(os.environ.get(key) for key in ('NODE_OPTIONS','NODE_PATH','TS_NODE_PROJECT',
                                          'TS_NODE_COMPILER_OPTIONS','TSX_TSCONFIG_PATH')):
        raise ProviderUnverified('Node built-in context unverified: custom loader/search environment')
    path=Path(path).resolve()
    root=repository_root(path)
    if root is None:root=next((p for p in path.parents if (p/'package.json').is_file()),None)
    if root is None:raise ProviderUnverified('Node built-in context unverified: project boundary unavailable')
    evidence=Evidence(root,deadline)
    evidence.runtime_context='ordinary-node-builtins'
    relative=path.relative_to(root).as_posix()
    directories=AliasResolver(evidence)._ancestor_dirs(relative)
    for directory in directories:
        prefix=directory+'/' if directory else ''
        package=evidence.mapping(prefix+'package.json')
        if package and package.get('browser'):
            raise ProviderUnverified('Node built-in context unverified: browser provider mapping')
        for marker in ('.pnp.cjs','.pnp.js'):
            if evidence.exists_file(prefix+marker):
                raise ProviderUnverified('Node built-in context unverified: custom PnP resolution')
    config=None
    for directory in directories:
        prefix=directory+'/' if directory else ''
        config=next((prefix+n for n in ('tsconfig.json','jsconfig.json') if evidence.exists_file(prefix+n)),None)
        if config:
            break
    if reviewed_build:
        from .node_build_profile import SOURCE, SPAWN_SOURCE, establish as establish_build
        purpose='child-spawn' if reviewed_build=='child-spawn' else 'read-chain'
        expected_source=SPAWN_SOURCE if purpose=='child-spawn' else SOURCE
        if relative==expected_source:
            evidence.runtime_context=establish_build(evidence,relative,config,purpose=purpose)
        elif config:
            _config(evidence,config,modules=modules)
    elif config:
        _config(evidence,config,modules=modules)
    evidence.verify()
    return evidence
