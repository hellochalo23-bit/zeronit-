"""Bare Node spawn calls discard the ChildProcess that owns later error events."""
import ast
from pathlib import Path
import time

from .node_syntax import NodeSyntax
from .node_builtin_context import establish
from .ownership_syntax import query_syntax, span, field
from .ownership_transport import materialize
from .ownership_limits import MAX_SOURCE, MAX_OUTPUT, MAX_NODES
from .provider_identity import ProviderUnverified

RULE = 'logic-6-unowned-child-spawn-typescript'
MODULES = ('node:child_process', 'child_process')
PROBE = {'pattern': {'context': '$CALLEE($$$ARGS);', 'selector': 'expression_statement'}}


class SpawnProof(NodeSyntax):
    def raw_imports(self):
        direct, spaces = set(), set()
        for row in self.rows.get('import', []):
            try:
                module = ast.literal_eval(field(row, 'source')['text'])
            except (ValueError, SyntaxError):
                continue
            if module not in MODULES or not self.module_level(row):
                continue
            for spec in self.within('specifier', row):
                if field(spec, 'name')['text'] == 'spawn':
                    alias = self.at('alias', spec)
                    direct.add(field(alias, 'alias')['text'] if alias else 'spawn')
            for clause in self.within('import-clause', row):
                spaces.update(r['text'] for r in self.within('id', clause)
                              if not self.enclosing('specifier', r))
        return direct, spaces

    def provider_uses(self, direct, spaces):
        if not self.callable_uses(direct, spaces):
            return False
        for row in self.rows.get('id', []):
            if row['text'] not in spaces or self.enclosing('import', row):
                continue
            members = [m for m in self.enclosing('member', row) if span(field(m, 'object')) == span(row)]
            if len(members) != 1:
                return False
            member = members[0]
            if (field(member, 'property')['text'] != 'spawn'
                    or not any(span(field(c, 'function')) == span(member) for c in self.enclosing('call', member))):
                return False
        return True

    def execution_context(self, call, statement):
        owners = [r for role in ('fn', 'lambda', 'function-expr', 'method') for r in self.enclosing(role, call)]
        start = max((span(r)[0] for r in owners), default=0)
        if any(span(r)[0] >= start for r in self.enclosing('control', call)):
            raise ValueError('spawn error ownership unverified: conditional or loop execution')
        blocks = self.enclosing('block', statement)
        if blocks:
            block = min(blocks, key=lambda r: span(r)[1] - span(r)[0])
            statements = self.statements(block)
            if statements is None:
                raise ValueError('spawn error ownership unverified: unsupported surrounding statements')
            if any(span(s)[1] <= span(statement)[0] and self.at('abrupt', s) is not None for s in statements):
                raise ValueError('spawn error ownership unverified: prior abrupt completion')
        elif any(self.module_level(r) and span(r)[1] <= span(statement)[0] for r in self.rows.get('abrupt', [])):
            raise ValueError('spawn error ownership unverified: prior module-level abrupt completion')

    def results(self):
        raw = self.raw_imports()
        trusted = self.imports(MODULES, 'spawn')
        if (raw[0] or raw[1]) and any('\\' in r['text'] for r in self.rows.get('id', [])):
            raise ValueError('spawn error ownership unverified: escaped identifier environment')
        findings = []
        for call in self.rows.get('call', []):
            self.check_deadline()
            if not self.named(field(call, 'function'), *raw, 'spawn'):
                continue
            statements = [s for s in self.enclosing('stmt', call)
                          if self.call_statement(s) is not None
                          and span(self.call_statement(s)) == span(call)
                          and not self.code(span(s)[0], span(call)[0]).strip()]
            if not statements:
                continue
            self.execution_context(call, min(statements, key=lambda r: span(r)[1] - span(r)[0]))
            if any(field(m, 'property')['text'] in ('prototype', 'setUncaughtExceptionCaptureCallback')
                   for m in self.rows.get('member', [])):
                raise ValueError('spawn error ownership unverified: visible global error/prototype policy')
            for other in self.rows.get('call', []):
                member = self.at('member', field(other, 'function'))
                arguments = self.args(other)
                if (member and self.identifier(field(member, 'object')) == 'process'
                        and field(member, 'property')['text'] in ('on', 'once', 'addListener', 'prependListener')
                        and arguments and arguments[0]['text'].strip('"\'') == 'uncaughtException'):
                    raise ValueError('spawn error ownership unverified: visible process error policy')
            for imported in self.rows.get('import', []):
                if field(imported, 'source')['text'].strip('"\'') in ('domain', 'node:domain'):
                    raise ValueError('spawn error ownership unverified: domain error interception')
            if not self.named(field(call, 'function'), *trusted, 'spawn') or not self.provider_uses(*trusted):
                raise ValueError('spawn error ownership unverified: imported binding or provider escape')
            names = raw[0] | raw[1]
            if any(r['text'] in ('eval', 'Function') or '\\' in r['text'] for r in self.rows.get('id', [])):
                raise ValueError('spawn error ownership unverified: dynamic or escaped identity')
            if any(r['text'] in names for r in self.rows.get('type-id', [])):
                raise ValueError('spawn error ownership unverified: ambiguous type/value identity')
            for role, key in [('loop-binding', 'left'), ('other-value', 'name')]:
                for row in self.rows.get(role, []):
                    target = field(row, key)
                    if target['text'] in names or any(r['text'] in names for r in self.within('id', target)):
                        raise ValueError('spawn error ownership unverified: loop/namespace/enum binding')
            args = self.args(call)
            if args is None or not 1 <= len(args) <= 3:
                raise ValueError('spawn error ownership unverified: unsupported arguments')
            # Do not attribute a later ChildProcess error to an obviously invalid
            # command that Node rejects synchronously before creating a child.
            if not self.identifier(args[0]):
                try:
                    command = ast.literal_eval(args[0]['text'])
                except (ValueError, SyntaxError):
                    command = None
                if not isinstance(command, str) or not command or '\x00' in command:
                    raise ValueError('spawn error ownership unverified: unsupported executable expression')
            findings.append(call)
        return findings


def diagnostic_rule(document, verification):
    result = dict(document)
    result['prescribedFix'] = {'guidance': (
        'Retain the ChildProcess and observe startup errors before yielding control. '
        'When callers await startup, bridge error to rejection and spawn to resolution, '
        'then let the existing caller handle/report failure and release startup resources. '
        'Preserve executable, arguments, detached, windowsHide, shell and stdio options. '
        'A synchronous try/catch or a no-op listener does not complete failed startup. '
        'Keep ownership of later errors too. No automatic replacement is supplied.')}
    return result


def analyze_file(path, command, document, timeout, *, syntax_source=None):
    path = Path(path)
    raw = path.read_bytes()
    if path.suffix != '.ts' or len(raw) > MAX_SOURCE or not all(t in raw for t in (b'child_process', b'spawn')):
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
    results = SpawnProof(source, rows, deadline).results() if rows else []
    findings = []
    if results:
        try:
            evidence = establish(path, deadline, modules=MODULES, reviewed_build='child-spawn')
        except ProviderUnverified as error:
            lines = ', '.join(str(call['range']['start']['line'] + 1) for call in results)
            raise ProviderUnverified(f'spawn candidate at line {lines}: {error}') from error
        for call in results:
            findings.append(dict(materialize(call), file=str(path), ruleId=document['id'], severity='error',
                message='A bare Node spawn call discards the child that emits startup errors.',
                verification={'stage': 'node-child-spawn-error-ownership',
                              'mechanism': 'discarded-child-process-error',
                              'runtimeContext': evidence.runtime_context, 'ioProvider': 'node:child_process.spawn'}))
        evidence.verify()
    if path.read_bytes() != raw:
        raise ValueError('Source changed during spawn error ownership analysis')
    if time.monotonic() >= deadline:
        raise TimeoutError('Spawn error ownership deadline exceeded')
    return findings
