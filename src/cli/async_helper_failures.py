"""Discarded same-file async write failures at a genuine Node HTTP listener."""
import ast
from pathlib import Path
import time

from .node_syntax import NodeSyntax
from .ownership_syntax import query_syntax,span,field
from .ownership_transport import materialize
from .ownership_limits import MAX_SOURCE,MAX_OUTPUT,MAX_NODES
from .node_builtin_context import establish


def unverified(reason):
    raise ValueError('async helper ownership unverified: '+reason)


class AsyncProof(NodeSyntax):
    def callback_parameters(self, callback, body):
        bare=self.at('bareparam',callback)
        if bare is not None:
            name=self.identifier(field(bare,'parameter'))
            expected=name.encode()+b'=>' if name else None
        else:
            parameters=[p for p in self.within('param',callback) if span(p)[1]<=span(body)[0]]
            names=[self.identifier(field(p,'pattern')) for p in parameters]
            if not all(names) or len(set(names))!=len(names):unverified('HTTP callback parameters are not plain unique identifiers')
            expected=b'('+b','.join(n.encode() for n in names)+b')=>'
        if b''.join(self.code(span(callback)[0],span(body)[0]).split())!=expected:
            unverified('HTTP callback parameter evaluation is outside the supported contract')

    def plain_path(self, value):
        if not self.string_path(value):return False
        try:return isinstance(ast.literal_eval(value['text']),str)
        except (ValueError,SyntaxError):pass
        name=self.identifier(value)
        return bool(name and any(self.identifier(field(p,'pattern'))==name
                    and any(span(f)[0]<=span(p)[0] and span(p)[1]<=span(f)[1]
                            for f in self.enclosing('fn',value))
                    for p in self.rows.get('typedparam',[])))

    def server_setup(self, server):
        owners=self.enclosing('fn',server)
        if owners:
            owner=min(owners,key=lambda f:span(f)[1]-span(f)[0])
            statements=self.statements(field(owner,'body'))
            if (not self.module_level(owner) or self.code(span(owner)[0],span(field(owner,'name'))[0]).split()!=[b'function']
                    or statements is None or len(statements)!=1
                    or self.code(span(statements[0])[0],span(server)[0]).strip()!=b'return'
                    or self.code(span(server)[1],span(statements[0])[1]).strip() not in (b'',b';')):
                unverified('HTTP factory is not the supported unconditional server return')
            return
        for declaration in self.enclosing('decl',server):
            if (self.module_level(declaration) and span(field(declaration,'value'))==span(server)
                    and any(self.code(span(c)[0],span(declaration)[0]).strip()==b'const' for c in self.enclosing('const',declaration))):return
        for statement in self.enclosing('stmt',server):
            if (self.module_level(statement) and self.code(span(statement)[0],span(server)[0]).strip()==b''
                    and self.code(span(server)[1],span(statement)[1]).strip() in (b'',b';')):return
        unverified('HTTP registration is inside unsupported control flow')

    def raw_imports(self, modules, export):
        direct=set();namespaces=set()
        for row in self.rows.get('import',[]):
            try:module=ast.literal_eval(field(row,'source')['text'])
            except (ValueError,SyntaxError):continue
            if module not in modules or not self.module_level(row):continue
            for spec in self.within('specifier',row):
                if field(spec,'name')['text']==export:
                    alias=self.at('alias',spec)
                    direct.add(field(alias,'alias')['text'] if alias else export)
            for clause in self.within('import-clause',row):
                namespaces.update(r['text'] for r in self.within('id',clause) if not self.enclosing('specifier',r))
        return direct,namespaces

    def helper(self, fn, raw_writers, writers):
        statements=self.statements(field(fn,'body'))
        if not statements or len(statements)!=1:return None
        write=self.call_statement(statements[0])
        if write is None or not self.named(field(write,'function'),*raw_writers,'writeFile'):return None
        if self.code(span(statements[0])[0],span(write)[0]).strip()!=b'await':return None
        name=self.identifier(field(fn,'name'))
        if self.code(span(fn)[0],span(field(fn,'name'))[0]).split()!=[b'async',b'function']:return None
        if not self.module_level(fn) or self.bindings(name)!=[('fn',span(fn))]:
            unverified('helper binding is not unique and module-level')
        if not self.named(field(write,'function'),*writers,'writeFile') or not self.callable_uses(*writers):
            unverified('writeFile import binding or use is not proved')
        parameters=self.within('param',field(fn,'parameters'))
        if len(parameters)!=1 or len(self.within('optional',field(fn,'parameters'))):
            unverified('helper parameters are not supported')
        parameter=self.identifier(field(parameters[0],'pattern'))
        args=self.args(write)
        if (not parameter or args is None or len(args)!=2 or self.identifier(args[0])!=parameter
                or not self.string_path(args[0])):
            unverified('write path or arguments are not proved')
        try:data=ast.literal_eval(args[1]['text'])
        except (ValueError,SyntaxError):unverified('write data is not the supported literal string')
        if not isinstance(data,str):unverified('write data is not a string')
        if self.mutated({name}):unverified('helper is reassigned')
        for ident in self.rows.get('id',[]):
            if ident['text']!=name or span(ident)==span(field(fn,'name')):continue
            if not any(span(field(c,'function'))==span(ident) for c in self.enclosing('call',ident)):
                unverified('helper escapes its direct call binding')
        return name,write

    def results(self):
        raw_writers=self.raw_imports(('node:fs/promises','fs/promises'),'writeFile')
        raw_servers=self.raw_imports(('node:http','http'),'createServer')
        if not any(raw_writers) or not any(raw_servers):return []
        if any(r['text'] in ('eval','Function') or '\\' in r['text'] for r in self.rows.get('id',[])):
            unverified('dynamic or escaped identifier environment')
        writers=self.imports(('node:fs/promises','fs/promises'),'writeFile')
        servers=self.imports(('node:http','http'),'createServer')
        names={self.identifier(field(fn,'name')) for fn in self.rows.get('fn',[])}
        consumers=[]
        for server in self.rows.get('call',[]):
            if not self.named(field(server,'function'),*raw_servers,'createServer'):continue
            for argument in self.args(server) or []:
                callback=self.at('lambda',argument)
                if callback is None:continue
                body=field(callback,'body')
                for call in self.within('call',body):
                    if self.identifier(field(call,'function')) not in names:continue
                    parents=[c for c in self.enclosing('call',call) if span(c)!=span(call)
                             and span(body)[0]<=span(c)[0] and span(c)[1]<=span(body)[1]]
                    if not parents:consumers.append((server,callback,call))
        required={self.identifier(field(call,'function')) for _,_,call in consumers}
        helpers={}
        for fn in self.rows.get('fn',[]):
            if self.identifier(field(fn,'name')) not in required:continue
            candidate=self.helper(fn,raw_writers,writers)
            if candidate:helpers[candidate[0]]=(fn,candidate[1])
        if not helpers:return []
        critical=set(helpers)|set.union(*raw_writers,*raw_servers)
        if any(r['text'] in critical for r in self.rows.get('type-id',[])):
            unverified('value identity is ambiguous in type syntax')
        for role,key in [('loop-binding','left'),('other-value','name')]:
            for row in self.rows.get(role,[]):
                target=field(row,key)
                if target['text'] in critical or any(r['text'] in critical for r in self.within('id',target)):
                    unverified('loop or namespace/enum binding affects identity')
        findings=[]
        for server,callback,call in consumers:
            name=self.identifier(field(call,'function'))
            if name not in helpers:continue
            args=self.args(server)
            body=field(callback,'body')
            if (args is None or len(args)!=1 or not self.named(field(server,'function'),*servers,'createServer')
                    or not self.callable_uses(*servers)):
                unverified('HTTP listener or imported createServer identity is not proved')
            self.server_setup(server)
            statements=self.statements(body)
            if statements is None:unverified('HTTP callback body is not a supported block')
            direct=self.call_statement(statements[0]) if statements else None
            if (direct is None or span(direct)!=span(call)
                    or self.code(span(statements[0])[0],span(call)[0]).strip()):
                unverified('helper call is not the first direct bare callback statement')
            if self.code(span(callback)[0],span(body)[0]).lstrip().startswith(b'async'):
                unverified('async HTTP callback requires its own error-owner proof')
            self.callback_parameters(callback,body)
            call_args=self.args(call)
            if call_args is None or len(call_args)!=1 or not self.plain_path(call_args[0]):
                unverified('caller path contract is not proved')
            fn,write=helpers[name]
            findings.append((call,fn,write,server))
        return findings


def diagnostic_rule(document, verification):
    result=dict(document)
    result['causalWhy']=(f"The same-file async helper at line {verification['helperLine']} awaits genuine Node writeFile. "
        'Its rejected promise is discarded by a Node HTTP listener, whose synchronous callback contract does not '
        'observe that rejection. A failed write can therefore become an unhandled rejection and terminate a worker '
        'under strict/throw policy, even when the HTTP callback has a synchronous try/catch.')
    result['prescribedFix']={'guidance':(
        'Give the helper failure an explicit owner. For intentional background work, attach a nonthrowing failure handler.\n'
        'For request-required work, join completion and handle failure using the existing response/error policy.\n'
        'Preserve response timing, status/body, write contents and error reporting; do not blindly return an async '
        'callback to Node HTTP or add void. No automatic replacement is supplied.')}
    result['guardrails']=dict(document.get('guardrails',{}),scope='MANUAL_ASYNC_HELPER_FAILURE_OWNERSHIP',
        verificationDirective='Exercise an actual failed filesystem write through a loopback HTTP request under the target Node rejection policy, check handled background and success controls, and preserve the HTTP response and file payload.')
    return result


def analyze_file(path, command, document, timeout, *, syntax_source=None):
    path=Path(path);raw=path.read_bytes()
    if path.suffix!='.ts' or len(raw)>MAX_SOURCE or not all(t in raw for t in (b'async',b'await',b'writeFile',b'createServer')):return []
    deadline=time.monotonic()+min(timeout,15)
    source=syntax_source if syntax_source is not None else raw
    rows=query_syntax(source,command,deadline,{'kind':'function_declaration'},max_output=MAX_OUTPUT,max_nodes=MAX_NODES,
        extra_rules=[('type-id',{'kind':'type_identifier'}),
                     ('loop-binding',{'all':[{'kind':'for_in_statement'},{'has':{'field':'left','pattern':'$LEFT'}}]}),
                     ('other-value',{'all':[{'any':[{'kind':'enum_declaration'},{'kind':'internal_module'}]},
                                           {'has':{'field':'name','pattern':'$NAME'}}]})])
    results=AsyncProof(source,rows,deadline).results() if rows else []
    findings=[]
    if results:
        evidence=establish(path,deadline)
        for call,fn,write,server in results:
            findings.append(dict(materialize(call),file=str(path),ruleId=document['id'],severity='error',
                message='A discarded same-file async write can reject outside its Node HTTP callback error handling.',
                verification={'stage':'async-helper-failure-ownership','mechanism':'discarded-async-node-write',
                    'helperLine':fn['range']['start']['line']+1,'writeLine':write['range']['start']['line']+1,
                    'serverLine':server['range']['start']['line']+1,'runtimeContext':'ordinary-node-builtins',
                    'ioProvider':'node:fs/promises.writeFile','httpProvider':'node:http.createServer'}))
        evidence.verify()
    if path.read_bytes()!=raw:raise ValueError('Source changed during async helper ownership analysis')
    if time.monotonic()>=deadline:raise TimeoutError('Async helper ownership deadline exceeded')
    return findings
