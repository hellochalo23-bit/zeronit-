"""Bounded source-error ownership for a fingerprint-verified Node ZIP provider."""
import ast
from pathlib import Path
import time

from .ownership_syntax import OwnershipSyntax, query_syntax, span, field, contains
from .ownership_transport import materialize
from .ownership_limits import MAX_SOURCE, MAX_OUTPUT, MAX_NODES
from .provider_identity import establish, ProviderUnverified


def diagnostic_rule(document, verification):
    """Avoid prescribing the output-only pipeline that this finding disproves."""
    result = dict(document)
    result['founderImpact'] = 'A failed archive input can terminate a Node worker instead of rejecting the operation.'
    result['causalWhy'] = (
        f"The verified yazl {verification['version']} input at line {verification['inputLines'][0]} "
        'reports stat/read failures through its separate ZipFile emitter. No supported local error handler '
        'owns that emitter. A pipeline around outputStream and the destination does not handle those events '
        'under ordinary Node EventEmitter semantics.'
    )
    result['prescribedFix'] = {'guidance': (
        'Register a regular provider error handler before adding inputs or suspending.\n'
        'Join provider failures with the operation promise and cancel every caller-owned input/output stream.\n'
        'Use a provider-aware wrapper when the library hides input resources. An output-only pipeline is insufficient.\n'
        'Review the complete lifecycle before changing code; this diagnostic supplies no automatic replacement.'
    )}
    result['guardrails'] = dict(document.get('guardrails', {}), scope='MANUAL_PROVIDER_OWNERSHIP',
        verificationDirective='Exercise input stat/open and destination write failures, check promise rejection and descriptor closure, and verify successful ZIP content.')
    return result

class ProviderProof(OwnershipSyntax):

    def callable_uses(self, direct, namespaces):
        if self.mutated(direct | namespaces):
            return False
        for row in self.rows.get('id', []):
            if self.enclosing('import', row):
                continue
            if row['text'] in direct:
                if not any(span(field(call, 'function')) == span(row)
                           for call in self.enclosing('call', row)):
                    return False
            elif row['text'] in namespaces:
                members = [m for m in self.enclosing('member', row)
                           if span(field(m, 'object')) == span(row)]
                if not members or any(field(m, 'property')['text'] in ('default', 'posix', 'win32') for m in members):
                    return False
        return True

    def string_path(self, value, seen=()):
        """A string path, under truthful TS annotations and ordinary Node path APIs."""
        if len(seen) >= 4:
            return False
        try:
            literal = ast.literal_eval(value['text'])
            return isinstance(literal, str) and '\x00' not in literal
        except (ValueError, SyntaxError):
            pass
        call = self.at('call', value)
        if call is not None:
            direct, namespaces = self.imports(('node:path', 'path'), 'join')
            return (self.named(field(call, 'function'), direct, namespaces, 'join')
                    and self.callable_uses(direct, namespaces))
        name = self.identifier(value)
        if not name or name in seen:
            return False
        functions = [r for role in ('fn', 'lambda', 'function-expr')
                     for r in self.enclosing(role, value)]
        for parameter in self.rows.get('typedparam', []):
            if self.identifier(field(parameter, 'pattern')) != name:
                continue
            if field(parameter, 'type')['text'].replace(':', '', 1).strip() != 'string':
                continue
            owner = next((f for f in sorted(functions, key=lambda r: span(r)[1] - span(r)[0])
                          if contains(f, parameter)), None)
            if owner is not None:
                bindings = [binding for binding in self.bindings(name)
                            if span(owner)[0] <= binding[1][0] and binding[1][1] <= span(owner)[1]]
                written = any(r['text'] == name for write in self.within('write', owner)
                              for r in self.within('id', write))
                if bindings == [('param', span(parameter))] and not written:
                    return True
        declarations = [d for d in self.rows.get('decl', [])
                        if self.identifier(field(d, 'name')) == name
                        and self.enclosing('const', d)]
        for declaration in declarations:
            blocks = self.enclosing('block', declaration)
            if not blocks:
                continue
            owner = min(blocks, key=lambda r: span(r)[1] - span(r)[0])
            bindings = [binding for binding in self.bindings(name)
                        if span(owner)[0] <= binding[1][0] and binding[1][1] <= span(owner)[1]]
            if (contains(owner, value) and span(declaration)[1] <= span(value)[0]
                    and bindings == [('decl', span(declaration))]
                    and not any(r['text'] == name for w in self.within('write', owner)
                                for r in self.within('id', w))):
                return self.string_path(field(declaration, 'value'), (*seen, name))
        return False

    def valid_entry(self, value, seen=()):
        if len(seen) >= 4:
            return False
        if value['text'] in ('null', 'true', 'false'):
            return False
        try:
            entry = ast.literal_eval(value['text'])
        except (ValueError, SyntaxError):
            name = self.identifier(value)
            if name:
                for declaration in self.rows.get('decl', []):
                    if self.identifier(field(declaration, 'name')) != name:
                        continue
                    blocks = self.enclosing('block', declaration)
                    if blocks and contains(min(blocks, key=lambda r: span(r)[1] - span(r)[0]), value):
                        if span(declaration)[1] > span(value)[0] or name in seen:
                            return False
                        if self.enclosing('const', declaration):
                            return self.valid_entry(field(declaration, 'value'), (*seen, name))
            return True  # Unknown entry values do not establish validity or cleanup.
        if not isinstance(entry, str):
            return False
        entry = entry.replace('\\', '/')
        return bool(entry and not entry.startswith('/') and not entry.endswith('/')
                    and '..' not in entry.split('/')
                    and not (len(entry) > 1 and entry[0].isascii() and entry[0].isalpha() and entry[1] == ':'))

    def pipeline_syntax(self, call):
        """Necessary syntax prefilter only; shadowed bindings remain unverified."""
        function = field(call, 'function')
        for imported in self.rows.get('import', []):
            try:
                module = ast.literal_eval(field(imported, 'source')['text'])
            except (ValueError, SyntaxError):
                continue
            if module not in ('node:stream/promises', 'stream/promises'):
                continue
            for specifier in self.within('specifier', imported):
                if field(specifier, 'name')['text'] == 'pipeline':
                    alias = self.at('alias', specifier)
                    name = field(alias, 'alias')['text'] if alias else 'pipeline'
                    if self.identifier(function) == name:
                        return True
            member = self.at('member', function)
            if member and field(member, 'property')['text'] == 'pipeline':
                for clause in self.within('import-clause', imported):
                    names = [r['text'] for r in self.within('id', clause)
                             if not self.enclosing('specifier', r)]
                    if self.identifier(field(member, 'object')) in names:
                        return True
        return False

    def source_error_bridge(self, call, name):
        """Recognize one direct handler for this emitter mechanism, not all cleanup."""
        member = self.member(call)
        if not member or member[1] not in ('on', 'addListener', 'prependListener'):
            return None
        args = self.args(call)
        if args is None or len(args) != 2:
            return None
        try:
            if ast.literal_eval(args[0]['text']) != 'error':
                return None
        except (ValueError, SyntaxError):
            return None
        callback = self.at('lambda', args[1])
        parameter = self.at('bareparam', args[1])
        if callback is None or parameter is None:
            return None
        error_name = self.identifier(field(parameter, 'parameter'))
        destroy = self.at('call', field(callback, 'body'))
        if not error_name or error_name == name or destroy is None:
            return None
        member = self.at('member', field(destroy, 'function'))
        if not member or field(member, 'property')['text'] != 'destroy':
            return None
        output = self.at('member', field(member, 'object'))
        destroy_args = self.args(destroy)
        if (output and self.identifier(field(output, 'object')) == name
                and field(output, 'property')['text'] == 'outputStream'
                and destroy_args is not None and len(destroy_args) == 1
                and self.identifier(destroy_args[0]) == error_name):
            return callback
        return None

    def bridge_prefix(self, scope, constructor, handler, pipelines):
        """Only constructor/pipeline const setup may precede registration."""
        if scope is None:
            return False
        statements = self.statements(scope)
        if statements is None:
            return False
        found_constructor = False
        for statement in statements:
            if contains(statement, constructor):
                found_constructor = True
                continue
            if not found_constructor:
                continue
            call = self.call_statement(statement)
            if call is not None and span(call) == span(handler):
                return True
            declarations = self.within('decl', statement)
            if (len(declarations) != 1 or not self.at('const', statement)
                    or not any(span(field(declarations[0], 'value')) == span(pipeline) for pipeline in pipelines)):
                return False
        return False

    def imports(self, modules, export):
        direct = self.imported_names(modules, export)
        namespace = set()
        for row in self.rows.get('import', []):
            if not self.module_level(row):
                continue
            try:
                if ast.literal_eval(field(row, 'source')['text']) not in modules:
                    continue
            except (ValueError, SyntaxError):
                continue
            for clause in self.within('import-clause', row):
                ids = [r for r in self.within('id', clause) if not self.enclosing('specifier', r)]
                if len(ids) != 1 or b'type' in self.code(span(row)[0], span(clause)[0]).split():
                    continue
                name = ids[0]['text']
                if self.bindings(name) == [('other-import', span(ids[0]))]:
                    namespace.add(name)
        return (direct, namespace)

    def named(self, node, direct, namespaces, export):
        if self.identifier(node) in direct:
            return True
        member = self.at('member', node)
        return bool(member and self.identifier(field(member, 'object')) in namespaces and (field(member, 'property')['text'] == export))

    def mutated(self, names):
        return any((r['text'] in names for w in self.rows.get('write', []) for r in self.within('id', w)))

    def results(self):
        constructors, namespaces = self.imports(('yazl',), 'ZipFile')
        pipes, pipe_ns = self.imports(('node:stream/promises', 'stream/promises'), 'pipeline')
        writers, fs_ns = self.imports(('node:fs', 'fs'), 'createWriteStream')
        results = []
        if self.rows.get('error'):
            return [{'status': 'unsupported', 'reason': 'native parser recovery/error evidence'}]
        if any(('\\' in r['text'] or r['text'] in ('eval', 'Function') for r in self.rows.get('id', []))):
            return [{'status': 'unsupported', 'reason': 'escaped or dynamic identifier environment'}]
        for new in self.rows.get('new', []):
            if not self.named(field(new, 'constructor'), constructors, namespaces, 'ZipFile'):
                continue
            decls = [d for d in self.enclosing('decl', new) if span(field(d, 'value')) == span(new)]
            if len(decls) != 1:
                results.append({'status': 'unsupported', 'reason': 'constructor is not a direct const initializer'})
                continue
            decl = decls[0]
            name = self.identifier(field(decl, 'name'))
            result = {'name': name, 'constructor_line': new['range']['start']['line'] + 1, 'status': 'unsupported', 'reason': 'instance binding or provider use is not proved'}
            results.append(result)
            blocks = self.enclosing('block', decl)
            scope = min(blocks, key=lambda r: span(r)[1] - span(r)[0]) if blocks else None
            local_calls = self.within('call', scope) if scope else self.rows.get('call', [])
            inputs = [call for call in local_calls if self.member(call) == (name, 'addFile')]
            outputs_in_pipeline = [
                member for member in self.rows.get('member', [])
                if (scope is None or contains(scope, member))
                and self.identifier(field(member, 'object')) == name
                and field(member, 'property')['text'] == 'outputStream'
                and any(self.pipeline_syntax(call)
                        for call in self.enclosing('call', member))
            ]
            if not inputs or not outputs_in_pipeline:
                results.pop()
                continue
            local_bindings = [binding for binding in self.bindings(name) if scope is None or (span(scope)[0] <= binding[1][0] and binding[1][1] <= span(scope)[1])]
            if not name or local_bindings != [('decl', span(decl))] or (not self.enclosing('const', decl)) or (self.args(new) != []):
                continue
            names = constructors | namespaces | pipes | pipe_ns | writers | fs_ns | {name}
            if self.mutated(names) or any((r['text'] in names for r in self.rows.get('type-id', []))) or any((field(r, 'name')['text'] in names for r in self.rows.get('named-function-expr', []))):
                continue
            provider_uses_ok = True
            for row in self.rows.get('id', []):
                if row['text'] not in constructors | namespaces:
                    continue
                if self.enclosing('import', row):
                    continue
                if not any((contains(field(n, 'constructor'), row) and self.named(field(n, 'constructor'), constructors, namespaces, 'ZipFile') for n in self.rows.get('new', []))):
                    provider_uses_ok = False
            if not provider_uses_ok:
                continue
            if not self.callable_uses(pipes | writers, pipe_ns | fs_ns):
                result['reason'] = 'pipeline or output factory escapes its proved binding'
                continue
            files = []
            outputs = []
            handlers = []
            bridges = []
            pipeline_calls = [call for call in local_calls
                              if self.named(field(call, 'function'), pipes, pipe_ns, 'pipeline')]
            for call in local_calls:
                member = self.member(call)
                if member and member[0] == name and member[1] in ('on', 'once', 'addListener', 'prependListener', 'prependOnceListener'):
                    callback = self.source_error_bridge(call, name)
                    statements = self.statements(scope) if scope else []
                    direct = any(self.call_statement(statement) is not None
                                 and span(self.call_statement(statement)) == span(call)
                                 for statement in statements or [])
                    before_inputs = all(span(call)[1] <= span(input_call)[0] for input_call in inputs)
                    paused = any(span(new)[1] <= span(pause)[0] < span(call)[0]
                                 for pause in self.rows.get('pause', []))
                    if (callback is not None and direct and before_inputs and not paused
                            and self.bridge_prefix(scope, new, call, pipeline_calls)):
                        bridges.append(callback)
            unknown = False
            for ident in self.rows.get('id', []):
                if ident['text'] != name or span(ident) == span(field(decl, 'name')) or (scope is not None and (not contains(scope, ident))):
                    continue
                if span(ident)[0] < span(new)[1]:
                    unknown = True
                    break
                if any(contains(callback, ident) for callback in bridges):
                    continue
                members = [m for m in self.enclosing('member', ident) if span(field(m, 'object')) == span(ident)]
                if len(members) != 1:
                    unknown = True
                    break
                member = members[0]
                prop = field(member, 'property')['text']
                calls = [c for c in self.enclosing('call', member) if span(field(c, 'function')) == span(member)]
                if prop == 'outputStream':
                    pipelines = [c for c in self.enclosing('call', member) if self.named(field(c, 'function'), pipes, pipe_ns, 'pipeline')]
                    if len(pipelines) != 1:
                        unknown = True
                        break
                    args = self.args(pipelines[0])
                    if args is None or len(args) != 2 or span(args[0]) != span(member):
                        unknown = True
                        break
                    target = self.at('call', args[1])
                    if not target or not self.named(field(target, 'function'), writers, fs_ns, 'createWriteStream'):
                        unknown = True
                        break
                    target_args = self.args(target)
                    if target_args is None or len(target_args) != 1 or not self.string_path(target_args[0]):
                        unknown = True
                        break
                    outputs.append(pipelines[0])
                elif len(calls) == 1 and prop == 'addFile':
                    args = self.args(calls[0])
                    if args is None or len(args) != 2 or not self.string_path(args[0]) or not self.valid_entry(args[1]):
                        unknown = True
                        break
                    files.append(calls[0])
                elif len(calls) == 1 and prop == 'end' and (self.args(calls[0]) == []):
                    if any(span(calls[0])[0] < span(input_call)[1] for input_call in inputs):
                        unknown = True
                        break
                elif len(calls) == 1 and prop in ('on', 'once', 'addListener', 'prependListener', 'prependOnceListener'):
                    callback = self.source_error_bridge(calls[0], name)
                    if callback is None or not any(span(callback) == span(bridge) for bridge in bridges):
                        handlers.append(calls[0])
                else:
                    unknown = True
                    break
            if unknown:
                result['reason'] = 'instance, input path or output lifecycle usage is not fully proved'
            elif handlers:
                result['reason'] = 'provider handler present or opaque; resource cleanup remains unproved'
            elif len(outputs) != 1 or not files:
                result['reason'] = 'needs one proven output pipeline and addFile input'
            elif bridges:
                result.update(status='handled', reason='provider source error bridged to output; destination/input teardown is a separate scope',
                              constructor_span=span(new), scope_span=span(scope),
                              input_lines=[c['range']['start']['line'] + 1 for c in files],
                              input_spans=[span(c) for c in files], pipeline_span=span(outputs[0]),
                              pipeline_line=outputs[0]['range']['start']['line'] + 1)
            else:
                result.update(status='candidate', reason='separate provider emitter has no local handler', input_lines=[c['range']['start']['line'] + 1 for c in files], input_spans=[span(c) for c in files], pipeline_line=outputs[0]['range']['start']['line'] + 1)
        return results


def query_provider(source, command, deadline, *, extra_rules=()):
    rows = query_syntax(source, command, deadline,
        {"pattern": "new $PROVIDER($$$ARGS)"}, max_output=MAX_OUTPUT, max_nodes=MAX_NODES,
        extra_rules=[("type-id", {"kind": "type_identifier"}),
                     ("pause", {"any": [{"kind": "await_expression"}, {"kind": "yield_expression"}]}), *extra_rules])
    return ProviderProof(source, rows, deadline)


def analyze_file(path, command, document, timeout, *, syntax_source=None):
    path = Path(path)
    raw = path.read_bytes()
    if path.suffix != ".ts" or len(raw) > MAX_SOURCE or not all(
        token in raw for token in (b"yazl", b"ZipFile", b"addFile", b"pipeline", b"createWriteStream")
    ):
        return []
    deadline = time.monotonic() + min(timeout, 15)
    source = syntax_source if syntax_source is not None else raw
    proof = query_provider(source, command, deadline)
    observations = proof.results() if proof.rows else []
    unresolved = [row for row in observations if row["status"] == "unsupported"]
    if unresolved:
        raise ProviderUnverified("provider ownership unverified: " + unresolved[0]["reason"])
    candidates = [row for row in observations if row["status"] == "candidate"]
    findings = []
    if candidates:
        try:
            evidence, identity = establish(path, deadline)
        except ProviderUnverified as error:
            raise ProviderUnverified('provider identity unverified: ' + str(error)) from error
        for candidate in candidates:
            call = proof.index('call').first[candidate['input_spans'][0]]
            findings.append(dict(materialize(call), file=str(path), ruleId=document["id"],
                severity="error",
                message="Verified yazl input errors reach a separate ZipFile emitter without a local error handler; output pipeline does not own that emitter.",
                verification={"stage": "provider-stream-error-ownership", "mechanism": "unhandled-provider-error",
                    **identity, "constructorLine": candidate["constructor_line"],
                    "pipelineLine": candidate["pipeline_line"], "inputLines": candidate["input_lines"]}))
        evidence.verify()
    if path.read_bytes() != raw:
        raise ValueError("Source changed during provider ownership analysis")
    if time.monotonic() >= deadline:
        raise TimeoutError("Provider ownership deadline exceeded")
    return findings
