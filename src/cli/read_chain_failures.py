"""Discarded fulfillment-only chains from genuine Node promise file reads.

An inner catch in the fulfillment handler does not own the read's rejection.
Unknown provider contexts remain incomplete, rather than publishing a proof.
"""
import ast
from pathlib import Path
import time

from .node_syntax import NodeSyntax
from .node_builtin_context import establish
from .ownership_syntax import query_syntax, span, field
from .ownership_transport import materialize
from .ownership_limits import MAX_SOURCE, MAX_OUTPUT, MAX_NODES
from .provider_identity import ProviderUnverified

MODULES = ('node:fs', 'fs', 'node:fs/promises', 'fs/promises')
PROBE = {'pattern': {'context': '$READ.then($SUCCESS);', 'selector': 'expression_statement'}}


class ReadChainProof(NodeSyntax):
    def reader_names(self, *, raw=False):
        if not raw:
            return self.imports(MODULES[2:], 'readFile'), self.imports(MODULES[:2], '')[1]
        direct, promise_spaces, fs_spaces = set(), set(), set()
        for row in self.rows.get('import', []):
            try:
                module = ast.literal_eval(field(row, 'source')['text'])
            except (ValueError, SyntaxError):
                continue
            if module not in MODULES or not self.module_level(row):
                continue
            if module in MODULES[2:]:
                for spec in self.within('specifier', row):
                    if field(spec, 'name')['text'] == 'readFile':
                        alias = self.at('alias', spec)
                        direct.add(field(alias, 'alias')['text'] if alias else 'readFile')
            spaces = promise_spaces if module in MODULES[2:] else fs_spaces
            for clause in self.within('import-clause', row):
                spaces.update(r['text'] for r in self.within('id', clause)
                              if not self.enclosing('specifier', r))
        return (direct, promise_spaces), fs_spaces

    def is_read(self, call, readers, fs_spaces):
        callee = field(call, 'function')
        if self.named(callee, *readers, 'readFile'):
            return True
        member = self.at('member', callee)
        if member is None or field(member, 'property')['text'] != 'readFile':
            return False
        promises = self.at('member', field(member, 'object'))
        return bool(promises and field(promises, 'property')['text'] == 'promises'
                    and self.identifier(field(promises, 'object')) in fs_spaces)

    def reader_uses(self, readers, fs_spaces):
        if not self.callable_uses(readers[0], readers[1] | fs_spaces):
            return False
        # Do not let a namespace member escape through an opaque consumer that
        # could replace readFile. Admit only direct calls of this verified API.
        for row in self.rows.get('id', []):
            if row['text'] not in readers[1] | fs_spaces or self.enclosing('import', row):
                continue
            members = [m for m in self.enclosing('member', row) if span(field(m, 'object')) == span(row)]
            if len(members) != 1:
                return False
            member = members[0]
            if row['text'] in fs_spaces:
                if field(member, 'property')['text'] != 'promises':
                    return False
                members = [m for m in self.enclosing('member', member) if span(field(m, 'object')) == span(member)]
                if len(members) != 1:
                    return False
                member = members[0]
            if (field(member, 'property')['text'] != 'readFile'
                    or not any(span(field(c, 'function')) == span(member) for c in self.enclosing('call', member))):
                return False
        return True

    def execution_context(self, chain, statement):
        owners = [r for role in ('fn', 'lambda', 'function-expr', 'method') for r in self.enclosing(role, chain)]
        start = max((span(r)[0] for r in owners), default=0)
        for row in self.enclosing('control', chain):
            if span(row)[0] >= start:
                raise ValueError('read chain ownership unverified: conditional or loop execution')
        blocks = self.enclosing('block', statement)
        if blocks:
            block = min(blocks, key=lambda r: span(r)[1] - span(r)[0])
            statements = self.statements(block)
            if statements is None:
                raise ValueError('read chain ownership unverified: unsupported surrounding statements')
            for earlier in statements:
                if span(earlier)[1] <= span(statement)[0] and self.at('abrupt', earlier) is not None:
                    raise ValueError('read chain ownership unverified: prior abrupt completion')
        elif any(self.module_level(r) and span(r)[1] <= span(statement)[0] for r in self.rows.get('abrupt', [])):
            raise ValueError('read chain ownership unverified: prior module-level abrupt completion')

    def results(self):
        raw_readers, raw_fs = self.reader_names(raw=True)
        readers, fs_spaces = self.reader_names()
        findings = []
        for chain in self.rows.get('call', []):
            self.check_deadline()
            then = self.at('member', field(chain, 'function'))
            if then is None or field(then, 'property')['text'] != 'then':
                continue
            read = self.at('call', field(then, 'object'))
            arguments = self.args(chain)
            if read is None or arguments is None or len(arguments) != 1:
                continue
            # Only a complete bare expression statement discards this chain.
            # Await/return/void/joins and subsequent catches are not certified.
            statements = [s for s in self.enclosing('stmt', chain)
                          if self.call_statement(s) is not None
                          and span(self.call_statement(s)) == span(chain)
                          and not self.code(span(s)[0], span(chain)[0]).strip()]
            if not statements:
                continue
            critical = set.union(*raw_readers, raw_fs)
            if critical and any('\\' in r['text'] for r in self.rows.get('id', [])):
                raise ValueError('read chain ownership unverified: escaped identifier environment')
            if not self.is_read(read, raw_readers, raw_fs):
                continue
            self.execution_context(chain, min(statements, key=lambda r: span(r)[1] - span(r)[0]))
            if (not self.is_read(read, readers, fs_spaces)
                    or not self.reader_uses(readers, fs_spaces)):
                raise ValueError('read chain ownership unverified: imported reader binding or use')
            if any(r['text'] in ('eval', 'Function') or '\\' in r['text']
                   for r in self.rows.get('id', [])):
                raise ValueError('read chain ownership unverified: dynamic or escaped identity')
            if any(r['text'] in critical for r in self.rows.get('type-id', [])):
                raise ValueError('read chain ownership unverified: ambiguous type/value identity')
            for role, key in [('loop-binding', 'left'), ('other-value', 'name')]:
                for row in self.rows.get(role, []):
                    target = field(row, key)
                    if target['text'] in critical or any(r['text'] in critical for r in self.within('id', target)):
                        raise ValueError('read chain ownership unverified: loop/namespace/enum binding')
            findings.append((chain, read))
        return findings


def diagnostic_rule(document, verification):
    result = dict(document)
    result['causalWhy'] = (
        'Genuine Node readFile returns a promise. This bare fulfillment-only then call discards the '
        'derived promise, so a read rejection propagates into a chain with no failure owner. '
        'A catch inside the fulfillment callback cannot observe a failed read because that callback '
        'does not run. A synchronous try/catch cannot catch the later rejection. Under strict/throw '
        'rejection policy this can terminate the Node process. Execution of the call and an actual '
        'read failure are runtime conditions; this is not a claim that every invocation fails.')
    result['prescribedFix'] = {'guidance': (
        'Give the entire read chain an explicit failure owner. Attach a nonthrowing final catch, '
        'or join and catch the work at a caller that actually observes completion.\n'
        'For request/route work, settle the failed request using its existing error policy; preserve '
        'success bytes, encoding, headers, timing and status. Check returned promises from the error '
        'handler too. An inner catch, void alone or a blind async callback rewrite does not repair '
        'the discarded chain. No automatic replacement is supplied.')}
    result['guardrails'] = dict(document.get('guardrails', {}), scope='MANUAL_READ_CHAIN_FAILURE_OWNERSHIP',
        verificationDirective='Exercise an actual missing local file under the target Node rejection policy, verify the failure response/reporting and successful payload, and check that the whole chain has a failure owner.')
    return result


def analyze_file(path, command, document, timeout, *, syntax_source=None):
    path = Path(path)
    raw = path.read_bytes()
    if path.suffix != '.ts' or len(raw) > MAX_SOURCE or not all(t in raw for t in (b'readFile', b'then')):
        return []
    deadline = time.monotonic() + min(timeout, 15)
    source = syntax_source if syntax_source is not None else raw
    rows = query_syntax(source, command, deadline, PROBE, max_output=MAX_OUTPUT, max_nodes=MAX_NODES,
        extra_rules=[('type-id', {'kind': 'type_identifier'}),
                     ('method', {'all': [{'kind': 'method_definition'}, {'has': {'field': 'body', 'pattern': '$BODY'}}]}),
                     ('control', {'any': [{'kind': k} for k in ('if_statement', 'for_statement', 'for_in_statement',
                                                               'while_statement', 'do_statement', 'switch_statement')]}),
                     ('abrupt', {'any': [{'kind': 'return_statement'}, {'kind': 'throw_statement'}]}),
                     ('loop-binding', {'all': [{'kind': 'for_in_statement'}, {'has': {'field': 'left', 'pattern': '$LEFT'}}]}),
                     ('other-value', {'all': [{'any': [{'kind': 'enum_declaration'}, {'kind': 'internal_module'}]},
                                             {'has': {'field': 'name', 'pattern': '$NAME'}}]})])
    results = ReadChainProof(source, rows, deadline).results() if rows else []
    findings = []
    if results:
        try:
            evidence = establish(path, deadline, modules=MODULES, reviewed_build=True)
        except ProviderUnverified as error:
            lines = ', '.join(str(read['range']['start']['line'] + 1) for _, read in results)
            raise ProviderUnverified(f'readFile.then candidate at line {lines}: {error}') from error
        for chain, read in results:
            findings.append(dict(materialize(chain), file=str(path), ruleId=document['id'], severity='error',
                message='A discarded readFile.then chain has no owner for a failed read.',
                verification={'stage': 'node-read-chain-failure-ownership',
                              'mechanism': 'discarded-fulfillment-only-node-read',
                              'readLine': read['range']['start']['line'] + 1,
                              'runtimeContext': evidence.runtime_context, 'ioProvider': 'node:fs/promises.readFile'}))
        evidence.verify()
    if path.read_bytes() != raw:
        raise ValueError('Source changed during read chain ownership analysis')
    if time.monotonic() >= deadline:
        raise TimeoutError('Read chain ownership deadline exceeded')
    return findings
