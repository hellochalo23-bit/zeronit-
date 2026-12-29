"""Purpose-scoped reviewed Node build contracts; never infer from 'bundler' alone.

The cfe490d Playwright recorder and MCP relay ran with real Chromium/extension.
These pins cover its Node/CJS esbuild defaults, resolver/load plugins, vendored
mapping, compiler configuration, entry and dependency declaration/lock. They
describe the standard build, not arbitrary invocations or patched dependencies.
"""
from hashlib import sha256

from .provider_identity import ProviderUnverified

CONTEXT = 'playwright-cfe490d-recorder-node-build'
SOURCE = 'packages/playwright-core/src/server/recorder/recorderApp.ts'
SPAWN_SOURCE = 'packages/playwright-core/src/tools/mcp/cdpRelay.ts'
SPAWN_CONTEXT = 'playwright-cfe490d-mcp-node-build'
PINS = {
    'package.json': '4e655559e5a387eea7c3b6d416f52f50825f23ab7f26aaf2b88993539f672cd8',
    'package-lock.json': '478ec38a5b4c6825123880b67475d3229dd2c3a4df49b53d9b5634045a4135d1',
    'tsconfig.json': 'a7f96e890610681237289de72716e723f2791848ea6b04086e837e8f870c74d6',
    'utils/build/build.js': 'ad294e5e4ba51068c19440391b7a9733e7d1491b6c5fb7f0b10bc47bbbfd060e',
    'utils/build/bundle_report.js': '113f4b543b7d1badf2c8cef5583d55f438414a73ad5a548a9a0ab00d99b73727',
    'utils/build/utilsBundleMapping.js': 'd85d5b24ab6cca574e24d79fbf45b527bd1755aa0a4c126e75296e2222f5df02',
    'utils/workspace.js': '145e38fd8dad776df00e5918443769ca0377525894a87786403fb92233471b1f',
    'packages/playwright-core/package.json': '8aa1c9863fa8dea324e674254158cdc79440f4124ef2d84d38053013541cb7d6',
    'packages/playwright-core/src/coreBundle.ts': 'e9edc33ce8896e52f0eb86052fd8c4e8e9d45bf1123b11505033bc236c03582b',
}


SPAWN_PINS = {
    'packages/playwright-core/src/tools/index.ts': 'aa8de71d3061ba5c07ecdf606ed8f9fba8411e7a4f2c24587be4fcabf54493fe',
    'packages/playwright-core/src/tools/mcp/program.ts': '914bf9fa570af77c6f9020e6a12b752a549c23b5879fd84bff786295a3116f32',
    'packages/playwright-core/src/entry/mcp.ts': '40f084a3e8e61f7388fa346fd5e1e03636100469d91184b30ba3967f94ca684e',
}


def establish(evidence, source, config, *, purpose='read-chain'):
    expected_source = SPAWN_SOURCE if purpose == 'child-spawn' else SOURCE
    if purpose not in ('read-chain', 'child-spawn') or source != expected_source or config != 'tsconfig.json':
        raise ProviderUnverified('bundler runtime provider identity has no reviewed Node build profile')
    pins = {**PINS, **SPAWN_PINS} if purpose == 'child-spawn' else PINS
    for relative, expected in pins.items():
        raw = evidence.raw(relative, 1_000_000)
        if raw is None or sha256(raw.replace(b'\r\n', b'\n')).hexdigest() != expected:
            raise ProviderUnverified(f'Node build profile unverified: changed or missing {relative}')
    # All ancestor package/browser/PnP and nearest-config absence receipts are
    # collected by the caller. Evidence.verify rechecks exact bytes, not just
    # normalized pins, so a concurrent line-ending change is also rejected.
    return SPAWN_CONTEXT if purpose == 'child-spawn' else CONTEXT
