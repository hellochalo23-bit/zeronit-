"""Bounded FRAME-3 caller proof. Unknown callers never establish client-only loading.

The inventory includes every supported repository source, independently of scan scope.
Literal module names select possible callers; ast-grep confirms their import syntax
and next/dynamic loader shape. Static/re-export/require edges reject the proof.
"""
from __future__ import annotations

import ast
import time
import json
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

import yaml
from .resource_budget import run_native, native_directory

from .scan_scope import supported_files, repository_root, WALK_EXCLUDES

EXTENSIONS = ('.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs')
IMPORT_CALL = re.compile(rb'\bimport(?:\s|/\*[\s\S]*?\*/|//[^\n]*\n)*\(')
REQUIRE_WORD = re.compile(rb'\brequire\b')
MODULE_VALUE = re.compile(rb'''\bmodule\b(?=[^\w./"']|/(?=[/*])|$)''')
SPACE = rb'(?:\s|/\*[\s\S]*?\*/|//[^\n]*\n)*'
ESCAPED = re.compile(rb'\b(?:from|import'+SPACE+rb'\(?|require'+SPACE+rb'\()'+SPACE+
                     rb'''("(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*')''')


def _reparse(info):
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _jsonc(path):
    if path.stat().st_size>1_000_000:
        raise ValueError('FRAME-3 configuration byte budget exceeded')
    text = path.read_text(encoding='utf-8-sig')
    # Keep quoted strings intact while removing comments and trailing commas.
    text = re.sub(r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*[\s\S]*?\*/',
                  lambda m: m[0] if m[0].startswith('"') else '', text)
    text=re.sub(r'"(?:\\.|[^"\\])*"|,\s*(?=[}\]])',
                lambda m:m[0] if m[0].startswith('"') else '',text)
    data=json.loads(text)
    if not isinstance(data,dict):raise ValueError('FRAME-3 configuration must be a mapping')
    return data


def _module_source():
    return {'all':[{'kind':'string'},{'any':[
        {'inside':{'kind':'import_statement','stopBy':'end'}},
        {'inside':{'kind':'export_statement','field':'source'}},
        {'inside':{'kind':'arguments','inside':_loader_call()}}]}]}


def _loader_call():
    return {'all':[{'kind':'call_expression'},
                   {'has':{'field':'function','any':[
                       {'regex':r'^(?:import|require)$'},
                       {'all':[{'kind':'member_expression'},{'has':{'field':'property','regex':'^require$'}}]},
                       {'all':[{'kind':'subscript_expression'},{'has':{'field':'object','regex':'^module$'}}]}]}}]}


class FrameProbeError(RuntimeError):
    """Operational failure, distinct from an unsupported importer shape."""


class ImportProof:
    def __init__(self, root, command, timeout, *, inventory=None):
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError('Importer time budget must be finite and positive')
        self.root, self.command, self.timeout = root, command, timeout
        self.packages, self.configs, self.entries = {}, {}, {}
        self.package_exports = set()
        self.next_roots = set()
        self.incomplete = False
        self.probes = 0
        # The caller already owns a finite overall deadline. A second fixed
        # cutoff can discard an otherwise affordable repository proof on a slow PC.
        self.deadline = time.monotonic() + timeout
        inventory = {} if inventory is None else inventory
        # Populate only the raw Git listing. Re-enumerating supported_files here
        # used to repeat thousands of is_file/relative_to checks from scan scope.
        supported_files(root, root, (), inventory=inventory)
        suffixes=tuple(ext.encode('ascii') for ext in EXTENSIONS)
        # Preserve the entire inventory, but allocate Path objects only for source
        # and configuration entries consumed below (not images/docs/lockfiles).
        listed=[Path(os.fsdecode(name)) for name in inventory[root].split(b'\0') if name and
                (name.lower().endswith(suffixes) or name.rsplit(b'/',1)[-1] in (b'package.json',b'tsconfig.json'))]
        self.files=[]
        total_bytes=0
        for relative in listed:
            if relative.suffix.casefold() not in EXTENSIONS or any(
                    part.casefold() in WALK_EXCLUDES|{'node_modules'} for part in relative.parts[:-1]):
                continue
            if relative.is_absolute() or '..' in relative.parts:
                raise ValueError('FRAME-3 source path boundary is uncertain')
            file=root/relative
            try:
                info=file.lstat()
            except FileNotFoundError:
                # A tracked file deleted in the working tree has no caller body.
                continue
            if _reparse(info):
                raise ValueError('FRAME-3 source escapes repository boundary')
            if not stat.S_ISREG(info.st_mode):
                continue
            total_bytes+=info.st_size
            if info.st_size>1_000_000 or total_bytes>100_000_000:
                raise ValueError('FRAME-3 importer byte budget exceeded')
            self.files.append(file)
        if len(self.files)>10000:
            raise ValueError('FRAME-3 importer file budget exceeded')
        # The pinned native CLI does not infer languages from uppercase suffixes.
        self.incomplete |= any(file.suffix!=file.suffix.casefold() for file in self.files)
        directories = {(root/name).parent for name in listed if name.name in ('package.json','tsconfig.json')}
        del listed
        directories.add(root)
        if len(directories)>2048:
            raise ValueError('FRAME-3 configuration count budget exceeded')
        checked={root}
        for file in self.files:
            for directory in file.parents:
                if directory in checked:break
                if not directory.is_relative_to(root) or _reparse(directory.lstat()):
                    raise ValueError('FRAME-3 source directory boundary is uncertain')
                checked.add(directory)
        # All entries have passed one file/ancestor boundary check. Resolve module
        # candidates against that inventory without restatting every extension.
        self.source_files={os.path.normcase(os.path.normpath(str(file))):file for file in self.files}
        self.indexed_targets = set()
        self.references = []
        self.module_scopes = {}
        self.unsafe_edges = set()
        for directory in sorted(directories):
            package = directory / 'package.json'
            if package.is_file():
                data = _jsonc(package)
                dependency_keys=('dependencies','devDependencies','peerDependencies','optionalDependencies')
                if any(not isinstance(data.get(key,{}),dict) for key in (*dependency_keys,'scripts')):
                    raise ValueError('Unsupported package configuration shape')
                if any('next' in data.get(key,{}) for key in dependency_keys) or any(
                        isinstance(script,str) and re.search(r'\bnext\s+(?:dev|build|start)\b',script)
                        for script in data.get('scripts',{}).values()):
                    self.next_roots.add(directory)
                if isinstance(data.get('name'), str):
                    name = data['name']
                    if name in self.packages:
                        raise ValueError('Ambiguous workspace package name')
                    self.packages[name] = directory
                    self.entries[name]=[directory/data[key] for key in ('main','module','browser') if isinstance(data.get(key),str)]
                    if not self.entries[name]:self.entries[name]=[directory/'index']
                    if data.get('exports') or data.get('imports') or isinstance(data.get('browser'),dict):
                        self.package_exports.add(directory)
            config = directory / 'tsconfig.json'
            if config.is_file():
                self.configs[directory] = _jsonc(config)
        self.options = {directory:self._options(directory/'tsconfig.json',set()) for directory in self.configs}
        self.alias_names = {key for options in self.options.values() for key in options if '*' not in key}

    def _options(self, config, seen):
        config = config.resolve()
        if not config.is_relative_to(self.root) or config in seen or len(seen)>=8:
            raise ValueError('FRAME-3 config inheritance incomplete')
        data=_jsonc(config); options={}
        parent=data.get('extends')
        if parent:
            if not isinstance(parent,str):
                raise ValueError('Unsupported tsconfig inheritance')
            path=config.parent/parent if parent.startswith('.') else None
            if path is None:
                for name,directory in self.packages.items():
                    if parent.startswith(name+'/'):
                        path=directory/parent[len(name)+1:];break
            if path is None:
                raise ValueError(f'Unresolved tsconfig inheritance: {config}: {parent}')
            if path.suffix!='.json':path=path.with_suffix('.json')
            options=self._options(path,seen|{config})
        compiler=data.get('compilerOptions',{})
        if not isinstance(compiler,dict) or not isinstance(compiler.get('paths',{}),dict):
            raise ValueError('Invalid tsconfig compilerOptions/paths')
        if 'paths' in compiler:
            base=config.parent/compiler.get('baseUrl','.')
            import os
            options={key:[Path(os.path.normpath(str(base/value))) for value in values] for key,values in compiler['paths'].items()}
        return options

    def _file(self, path):
        candidates = [path] if path.suffix.casefold() in EXTENSIONS else [Path(str(path)+ext) for ext in EXTENSIONS]
        candidates += [path / ('index' + ext) for ext in EXTENSIONS]
        found = [self.source_files[key] for p in candidates
                 if (key:=os.path.normcase(os.path.normpath(str(p)))) in self.source_files]
        return found[0] if len(set(found)) == 1 else None

    def resolve(self, source, spec):
        if spec.startswith('.'):
            return self._file(source.parent / spec)
        for directory in source.parents:
            if directory in self.options:
                for key, paths in self.options[directory].items():
                    before, _, after = key.partition('*')
                    if spec == key or '*' in key and spec.startswith(before) and spec.endswith(after):
                        middle = spec[len(before):len(spec)-len(after) if after else None]
                        found = [self._file(Path(str(value).replace('*', middle)))
                                 for value in paths]
                        return found[0] if len(found) == 1 else None
                break
        for name, directory in self.packages.items():
            if spec==name:
                found=[self._file(value) for value in self.entries[name]]
                return found[0] if len(found)==1 else None
            if spec.startswith(name + '/'):
                return self._file(directory / spec[len(name)+1:])
        return None

    def _query(self, file, queries):
        try:
            return self._query_batches(file, queries)
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise FrameProbeError("malformed native importer response") from exc

    def _query_batches(self, file, queries):
        paths = file if isinstance(file,list) else [file]
        relative=isinstance(file,list)
        if relative:paths=[path.relative_to(self.root) for path in paths]
        with native_directory(prefix='zeronit-import-') as directory:
            rule = Path(directory) / 'proof.yml'
            rule.write_text(yaml.safe_dump_all(queries), encoding='utf8')
            prefix=[*self.command, 'scan', '--rule', str(rule), '--json=stream', '--threads','1',
                    *[arg for kind in ('hidden','dot','exclude','global','parent','vcs')
                      for arg in ('--no-ignore',kind)]]
            batches=[];batch=[]
            base=len(subprocess.list2cmdline(prefix).encode('utf-16-le'))//2+2
            length=base
            for path in paths:
                cost=len(subprocess.list2cmdline([str(path)]).encode('utf-16-le'))//2+1
                if batch and (len(batch)>=500 or length+cost>30000):
                    batches.append(batch);batch=[];length=base
                batch.append(str(path))
                length+=cost
            if batch:batches.append(batch)
            matches=[]
            for batch in batches:
                remaining=self.deadline-time.monotonic()
                self.probes += 1
                if remaining <= 0:
                    raise FrameProbeError("importer deadline exceeded")
                if self.probes > 128:
                    raise FrameProbeError("importer probe count limit exceeded")
                with tempfile.TemporaryFile() as output:
                    result=run_native(prefix+batch,stdout=output,stderr=subprocess.PIPE,timeout=remaining,
                                          cwd=self.root if relative else None)
                    if result.returncode not in (0,1) or result.stderr.strip():
                        raise FrameProbeError(f"native importer probe exit {result.returncode}: "
                                              + result.stderr.decode("utf8", "replace").strip()[:300])
                    if result.returncode == 1 and output.tell() == 0:
                        raise FrameProbeError("empty response from importer probe with exit 1")
                    output.seek(0)
                    while line:=output.readline(2_000_001):
                        if len(line)>2_000_000:raise FrameProbeError('importer row size limit exceeded')
                        raw=json.loads(line)
                        # Internal proof consumers need coordinates and single captures,
                        # not duplicated source lines/secondary labels for every import.
                        row={key:raw[key] for key in ('file','ruleId','text','range')}
                        single=raw.get('metaVariables',{}).get('single',{})
                        row['metaVariables']={'single':{key:({'range':value['range']} if key=='SCOPE' else value)
                                                        for key,value in single.items()},
                                              'multi':{key:value for key,value in raw.get('metaVariables',{}).get('multi',{}).items()
                                                       if key!='secondary'}}
                        if relative:row['file']=str(self.root/row['file'])
                        matches.append(row)
            return matches

    def _index(self, targets):
        names={target.stem for target in targets}|{t.parent.name for t in targets if t.stem=='index'}
        names.update(name for name,entries in self.entries.items() if any(self._file(value) in targets for value in entries))
        for options in self.options.values():
            for key,values in options.items():
                if '*' not in key:
                    if any(self._file(value) in targets for value in values):names.add(key)
                    continue
                for value in values:
                    pattern=re.escape(str(value)).replace(r'\*','(.*)')
                    for target in targets:
                        for candidate in (str(target),str(target.with_suffix('')),str(target.parent) if target.stem=='index' else str(target)):
                            match=re.fullmatch(pattern,candidate,re.IGNORECASE)
                            if match:names.add(key.replace('*',match[1]))
        regex='(?i:'+'|'.join(re.escape(name) for name in sorted(names))+r'|\\)'
        needles=[name.lower().encode('utf8') for name in names]
        selected=[]
        for file in self.files:
            if time.monotonic() >= self.deadline:
                raise FrameProbeError("importer deadline exceeded")
            raw=file.read_bytes()
            # This is a superset filter, never a verdict. Escaped module names
            # and opaque imports always reach the AST probe, even without a name hit.
            lower=raw.lower()
            escaped=b'\\' in raw and any(b'\\' in m[1] for m in ESCAPED.finditer(raw))
            if escaped or IMPORT_CALL.search(raw) or REQUIRE_WORD.search(raw) or b'createRequire' in raw or MODULE_VALUE.search(raw) or b'\\u' in raw or any(needle in lower for needle in needles):
                selected.append(file)
        queries=[]
        for language in ('typescript','tsx','javascript'):
            source=_module_source()
            queries.append(dict(id='source-'+language,language=language,rule={'all':[source,{'regex':regex}]}))
            queries.append(dict(id='computed-'+language,language=language,rule={'all':[
                {'kind':'arguments'},
                {'has':{'all':[{'pattern':'$SOURCE'},{'nthChild':1},{'not':{'kind':'string'}},
                               {'inside':{'kind':'arguments'}}]}},
                {'inside':_loader_call()}]}))
            queries.append(dict(id='escaped-loader-'+language,language=language,rule={'any':[
                {'all':[{'kind':'identifier'},{'regex':r'\\u'}]},
                {'all':[{'kind':'import_specifier'},{'has':{'field':'name','regex':'^createRequire$'}},
                        {'has':{'field':'alias','regex':'.'}}]},
                {'all':[{'kind':'identifier'},{'regex':'^createRequire$'},
                    {'not':{'inside':{'kind':'import_statement','stopBy':'end'}}},
                    {'not':{'inside':{'kind':'call_expression','field':'function'}}}]},
                {'all':[{'kind':'identifier'},{'regex':'^require$'},
                    {'not':{'inside':{'kind':'variable_declarator','field':'name'}}},
                    {'not':{'inside':{'all':[{'kind':'member_expression'},
                        {'has':{'field':'property','regex':'^(?:main|cache|extensions|resolve)$'}}],'field':'object'}}},
                    {'not':{'inside':{'kind':'call_expression','field':'function'}}}]},
                {'all':[{'any':[{'kind':'member_expression'},{'kind':'subscript_expression'}]},
                    {'regex':r'^module(?:\.require|\s*\[)'},
                    {'not':{'inside':{'kind':'call_expression','field':'function'}}}]}]}))
            queries.append(dict(id='factory-'+language,language=language,rule={'any':[
                {'pattern':'const $LOADER = createRequire($BASE);'}, {'pattern':'let $LOADER = createRequire($BASE);'},
                {'pattern':'var $LOADER = createRequire($BASE);'}]}))
            queries.append(dict(id='escaped-loader-returned-factory-'+language,language=language,rule={'all':[
                {'pattern':'createRequire($BASE)'},
                {'not':{'inside':{'kind':'variable_declarator','field':'value'}}}]}))
            queries.append(dict(id='escaped-loader-exported-factory-'+language,language=language,rule={'all':[
                {'kind':'export_statement'}, {'has':{'pattern':'createRequire($BASE)','stopBy':'end'}}]}))
            queries.append(dict(id='module-escape-'+language,language=language,rule={'all':[
                {'kind':'identifier'},{'regex':'^module$'},
                {'not':{'inside':{'any':[{'kind':'member_expression'},{'kind':'subscript_expression'}],'field':'object'}}},
                {'not':{'inside':{'kind':'formal_parameters','stopBy':'end'}}},
                {'not':{'inside':{'any':[{'pattern':'require.main === module'},{'pattern':'require.main == module'}]}}},
                {'not':{'inside':{'kind':'variable_declarator','field':'name'}}}]}))
        pending=self._query(selected,queries)
        for match in pending:
            if match['ruleId'].startswith('factory-'):
                captures=match['metaVariables']['single']
                rows=self._factory_calls(Path(match['file']),captures['LOADER']['text'])
                if rows and captures['BASE']['text']!='import.meta.url':
                    self.incomplete=True
                pending.extend(rows)
                continue
            if match['ruleId'].startswith('module-escape-'):
                self.incomplete |= not self._local_module(match);continue
            if match['ruleId'].startswith('escaped-loader-'):
                self.incomplete=True;continue
            if match['ruleId'].startswith('computed-'):
                expression=match['metaVariables']['single']['SOURCE']['text']
                basename=self._computed_basename(Path(match['file']),expression,match['range']['byteOffset']['start'])
                disjoint=basename and all(t.stem.casefold()!=Path(basename).stem.casefold() for t in targets)
                if not disjoint and not (expression.startswith('`') and re.search(r'\.(?:json|css|svg|png)`$',expression)):
                    self.incomplete=True
                continue
            spec=ast.literal_eval(match['text'])
            if '\\' in match['text']:
                self.incomplete=True
            if not isinstance(spec,str):
                raise ValueError('Unsupported module literal')
            self.references.append((Path(match['file']).resolve(),spec))
            if match['ruleId']=='source-factory':self.unsafe_edges.add((Path(match['file']).resolve(),spec))
        self.indexed_targets.update(targets)

    def _factory_calls(self,file,alias):
        if not re.fullmatch(r'[A-Za-z_$][A-Za-z0-9_$]*',alias):raise ValueError('Unsupported require alias')
        language='typescript' if file.suffix.casefold() in ('.ts','.mts','.cts') else 'tsx' if file.suffix.casefold() in ('.tsx','.jsx') else 'javascript'
        loader={'all':[{'kind':'call_expression'},{'has':{'field':'function','regex':'^'+re.escape(alias)+'$'}}]}
        rows=self._query(file,[dict(id='source-factory',language=language,rule={'all':[{'kind':'string'},
            {'inside':{'kind':'arguments','inside':loader}}]}),
            dict(id='computed-factory',language=language,rule={'all':[{'kind':'arguments'},
                {'has':{'all':[{'pattern':'$SOURCE'},{'nthChild':1},{'not':{'kind':'string'}},{'inside':{'kind':'arguments'}}]}},
                {'inside':loader}]}),
            dict(id='escaped-loader-factory',language=language,rule={'all':[{'kind':'identifier'},{'regex':'^'+re.escape(alias)+'$'},
                {'not':{'inside':{'kind':'variable_declarator','field':'name'}}},
                {'not':{'inside':{'kind':'call_expression','field':'function'}}},
                {'not':{'inside':{'all':[{'kind':'member_expression'},{'has':{'field':'property','regex':'^resolve$'}}],'field':'object'}}} ]})])
        return rows

    def _local_module(self,match):
        file=Path(match['file']);language='typescript' if file.suffix in ('.ts','.mts','.cts') else 'tsx' if file.suffix in ('.tsx','.jsx') else 'javascript'
        position=match['range']['byteOffset']['start']
        if file in self.module_scopes:
            return any(start<=position<end for start,end in self.module_scopes[file])
        functions={'any':[{'kind':k} for k in ('function_declaration','function_expression','arrow_function','method_definition')]}
        parameter={'has':{'field':'parameters','kind':'formal_parameters','has':{'kind':'identifier','regex':'^module$'}}}
        if language!='javascript':
            parameter={'has':{'field':'parameters','kind':'formal_parameters','has':{'all':[
                {'any':[{'kind':'required_parameter'},{'kind':'optional_parameter'}]},
                {'has':{'field':'pattern','any':[{'kind':'identifier','regex':'^module$'},
                    {'has':{'kind':'shorthand_property_identifier_pattern','regex':'^module$','stopBy':'end'}}]}}]}}}
        rows=self._query(file,[dict(id='local',language=language,rule={'all':[
            {'kind':'variable_declarator'},{'has':{'field':'name','kind':'identifier','regex':'^module$'}},
            {'inside':{'kind':'lexical_declaration','inside':{'all':[
                {'any':[{'kind':'program'},{'kind':'statement_block'}]},{'pattern':'$SCOPE'}]}}}]}),
            dict(id='parameter',language=language,rule={'all':[functions,parameter]})])
        spans=[]
        for row in rows:
            span=row['metaVariables']['single']['SCOPE']['range']['byteOffset'] if row['ruleId']=='local' else row['range']['byteOffset']
            spans.append((span['start'],span['end']))
        self.module_scopes[file]=spans
        return any(start<=position<end for start,end in spans)

    def _computed_basename(self,file,expression,call_start=None):
        if not re.fullmatch(r'[A-Za-z_$][A-Za-z0-9_$]*',expression):
            return None
        language='typescript' if file.suffix in ('.ts','.mts','.cts') else 'tsx' if file.suffix in ('.tsx','.jsx') else 'javascript'
        queries=[dict(id='definition',language=language,rule={'pattern':'const $MODULE = $PATH.join($$$ARGS);'}),
                 dict(id='import',language=language,rule={'any':[{'pattern':'import $PATH from "path";'},
                                                                           {'pattern':'import $PATH from "node:path";'}]}),
                 dict(id='binding',language=language,rule={'all':[{'kind':'variable_declarator'},
                                                             {'has':{'field':'name','pattern':'$BINDING'}}]})]
        rows=self._query(file,queries)
        definitions=[m for m in rows if m['ruleId']=='definition' and
                     m['metaVariables']['single']['MODULE']['text']==expression]
        if len(definitions)!=1:
            return None
        captures=definitions[0]['metaVariables']['single']
        path_name=captures['PATH']['text']
        if not re.fullmatch(r'[A-Za-z_$][A-Za-z0-9_$]*',path_name):return None
        imports=[m for m in rows if m['ruleId']=='import' and
                 m['metaVariables']['single']['PATH']['text']==path_name]
        if len(imports)!=1:return None
        text=file.read_text(encoding='utf8')
        # Require unique const binding and no parameter/declaration shadowing of
        # either the Node path import or the computed module variable.
        definition_start=definitions[0]['range']['byteOffset']['start']
        names='^(?:'+re.escape(expression)+'|'+re.escape(path_name)+')$'
        scopes=self._query(file,[dict(id='shadow',language=language,rule={'all':[
            {'any':[{'kind':kind} for kind in ('function_declaration','function_expression','arrow_function','method_definition')]},
            {'any':[{'has':{'field':'parameters','kind':'formal_parameters','has':{'kind':'identifier','regex':names,'stopBy':'end'}}},
                    {'has':{'field':'parameter','kind':'identifier','regex':names}}]}]})])
        for scope in scopes:
            span=scope['range']['byteOffset']
            if (span['start']<=definition_start<span['end'] or call_start is not None and span['start']<=call_start<span['end']):
                return None
        for row in rows:
            if row['ruleId']=='binding':
                declaration=row['metaVariables']['single']['BINDING']['text']
                if re.search(r'\b'+re.escape(path_name)+r'\b',declaration):return None
                if re.search(r'\b'+re.escape(expression)+r'\b',declaration) and not (
                        definitions[0]['range']['byteOffset']['start']<=row['range']['byteOffset']['start']<
                        definitions[0]['range']['byteOffset']['end']):return None
        references=self._query(file,[dict(id='escape',language=language,rule={'all':[
            {'kind':'identifier'},{'regex':'^'+re.escape(path_name)+'$'},
            {'not':{'inside':{'kind':'import_statement','stopBy':'end'}}},
            {'not':{'inside':{'kind':'formal_parameters','stopBy':'end'}}},
            {'not':{'inside':{'kind':'member_expression','field':'object'}}}]}),
            dict(id='catch-shadow',language=language,rule={'all':[{'kind':'catch_clause'},
                {'has':{'field':'parameter','regex':r'\b(?:'+re.escape(path_name)+'|'+re.escape(expression)+r')\b'}}]}),
            dict(id='mutation',language=language,rule={'any':[
                {'all':[{'any':[{'kind':'assignment_expression'},{'kind':'augmented_assignment_expression'}]},
                        {'has':{'field':'left','regex':'^'+re.escape(path_name)+r'(?:\.|\[|$)'}}]},
                {'all':[{'kind':'update_expression'},{'has':{'field':'argument','regex':'^'+re.escape(path_name)+r'(?:\.|\[|$)'}}]}]})])
        for reference in references:
            if reference['ruleId'] in ('escape','mutation'):return None
            span=reference['range']['byteOffset']
            if (span['start']<=definition_start<span['end'] or call_start is not None and span['start']<=call_start<span['end']):return None
        arguments=definitions[0]['metaVariables'].get('multi',{}).get('ARGS',[])
        if not arguments:return None
        try:
            tail=ast.literal_eval(arguments[-1]['text'])
        except (ValueError,SyntaxError):
            return None
        return tail if isinstance(tail,str) and Path(tail).suffix in EXTENSIONS and '/' not in tail and '\\' not in tail else None

    def _caller(self, file, target):
        language = 'tsx' if file.suffix in ('.tsx', '.jsx') else 'typescript' if file.suffix in ('.ts','.mts','.cts') else 'javascript'
        for directory in file.parents:
            if directory in self.options:
                if any(re.fullmatch(re.escape(key).replace(r'\*','.*'),'next/dynamic') for key in self.options[directory]):return False
                break
        if 'next' in self.packages:return False
        queries = [dict(id='source', language=language, rule=_module_source())]
        for kind, pattern in [('safe',' $DYNAMIC(() => import($SOURCE), { ssr: false })'),
                ('safe-then','$DYNAMIC(() => import($SOURCE).then(($MOD) => $MOD.$EXPORT), { ssr: false })'),
                ('binding','import $DYNAMIC from "next/dynamic";')]:
            queries.append(dict(id=kind, language=language, rule={'pattern':pattern.strip()}))
        queries.append(dict(id='error', language=language, rule={'kind':'ERROR'}))
        matches = self._query(file,queries)
        bindings = {m['metaVariables']['single']['DYNAMIC']['text'] for m in matches if m['ruleId']=='binding'}
        if len(bindings) != 1 or any(m['ruleId']=='error' for m in matches):
            return False
        binding = next(iter(bindings))
        text = file.read_text(encoding='utf-8-sig')
        if not re.fullmatch(r'[A-Za-z_$][A-Za-z0-9_$]*',binding) or re.search(r'\\[uUxX]',text):
            return False
        shadows=self._query(file,[dict(id='shadow',language=language,rule={'any':[
            {'all':[{'kind':'variable_declarator'},{'has':{'field':'name','regex':r'\b'+re.escape(binding)+r'\b'}}]},
            {'all':[{'kind':'formal_parameters'},{'has':{'regex':'^'+re.escape(binding)+'$','stopBy':'end'}}]},
            {'all':[{'kind':'arrow_function'},{'has':{'field':'parameter','regex':'^'+re.escape(binding)+'$'}}]},
            {'all':[{'kind':'catch_clause'},{'has':{'field':'parameter','regex':r'\b'+re.escape(binding)+r'\b'}}]}]})])
        if shadows:return False
        # Conservative shadow/mutation barrier. String/comment false hits retain a finding.
        if re.search(r'\b(?:const|let|var|function|class)\s+' + re.escape(binding) + r'\b', text):
            return False
        if re.search(r'(?:\(|,)\s*'+re.escape(binding)+r'\s*[:,)]', text):
            return False
        safe = [m['range']['byteOffset'] for m in matches if m['ruleId'] in ('safe','safe-then') and
                m['metaVariables']['single']['DYNAMIC']['text'] == binding]
        found = 0
        for match in matches:
            kind = match['ruleId']
            if kind != 'source':
                continue
            literal = match['text']
            try:
                spec = ast.literal_eval(literal)
            except (ValueError, SyntaxError):
                return False
            if not isinstance(spec,str):
                return False
            if self.resolve(file,spec) != target:
                continue
            found += 1
            span = match['range']['byteOffset']
            if not any(s['start'] <= span['start'] and span['end'] <= s['end'] for s in safe):
                return False
        return found > 0

    def client_only(self, target):
        # Framework route trees have implicit importers outside the literal
        # source graph. Keep these findings even if all written callers opt out.
        for root in self.next_roots:
            if target.is_relative_to(root):
                parts=target.relative_to(root).parts
                if parts and parts[0]=='src':parts=parts[1:]
                if parts and parts[0] in ('app','pages'):return False
        if any(self._file(entry)==target for entries in self.entries.values() for entry in entries):
            return False
        if self.incomplete or any(target.is_relative_to(directory) for directory in self.package_exports):
            return False
        if target not in self.indexed_targets:
            self._index([target])
        if self.incomplete:
            return False
        names = {target.stem, target.parent.name if target.stem=='index' else target.stem}
        callers = []
        for file,spec in self.references:
            if file == target:
                continue
            resolved=self.resolve(file,spec)
            if resolved == target:
                if (file,spec) in self.unsafe_edges:return False
                callers.append(file)
            elif resolved is None and (Path(spec).stem in names or spec in self.alias_names or spec in self.packages or
                    any(re.fullmatch(re.escape(key).replace(r'\*','.*'),spec) for options in self.options.values() for key in options)):
                return False
        callers=list(dict.fromkeys(callers))
        return bool(callers) and all(self._caller(file,target) for file in callers)


def filter_client_only(matches, command, timeout, *, inventory=None):
    # Do not publish a partially built index. A failed lookup must never
    # turn a later candidate in the same repository into a proven suppression.
    deadline = time.monotonic() + timeout
    by_root = {}
    candidates = {}
    for index, match in enumerate(matches):
        if match.get("ruleId", "").startswith("frame-3-"):
            file = Path(match["file"]).resolve()
            root = repository_root(file)
            if root is not None:
                candidates[index] = file
                by_root.setdefault(root, set()).add(file)

    suppressed = set()
    for root, files in by_root.items():
        try:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise FrameProbeError("importer deadline exceeded")
            proof = ImportProof(root, command, remaining, inventory=inventory)
            targets = sorted(files)
            proof._index(targets)
            proven = {file for file in targets if proof.client_only(file)}
            if time.monotonic() >= proof.deadline:
                raise FrameProbeError("importer deadline exceeded")
        except subprocess.TimeoutExpired as exc:
            raise FrameProbeError("native importer timeout") from exc
        except (OSError, subprocess.SubprocessError) as exc:
            raise FrameProbeError(f"importer I/O failed: {exc}") from exc
        except (ValueError, SyntaxError, KeyError, TypeError):
            # Ambiguous configuration or unsupported syntax cannot prove safety.
            continue
        suppressed.update(proven)
    return [match for index, match in enumerate(matches) if candidates.get(index) not in suppressed]
