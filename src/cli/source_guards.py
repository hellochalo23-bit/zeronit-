"""Explicit completeness guards before native matching and Class B allocation."""
import ast
import json
import os
import re
from pathlib import Path
import subprocess
import tempfile
import unicodedata
from .resource_budget import run_native, native_directory
from .ownership_limits import MAX_SOURCE as MAX_OWNERSHIP_SOURCE

MAX_SOURCE_BYTES=1_000_000
MAX_SYNTAX_ROW_BYTES=2_000_000
LANGUAGES={'.ts':'typescript','.tsx':'tsx','.js':'javascript','.jsx':'jsx',
           '.mjs':'javascript','.cjs':'javascript','.py':'python','.rb':'ruby'}
DELIMITER_PAIRS=dict(zip(b')}]',b'({['))
DELIMITERS=re.compile(rb'[(){}\[\]]')

def normalize_typescript(raw, spans, exports, type_slots=(), *, jsx_comments=False, jsx_attributes=(), generic_calls=()):
    """Byte-preserving parser views for explicitly recognized TS/TSX grammar gaps.

    Opaque ranges and top-level export/type/attribute nodes come from the original parser.
    The result must still pass the complete syntax/delimiter checks.
    """
    edits=[]
    query=rb'''<\s*(typeof\s+import\(\s*(['"])[^'"\\\r\n]+\2\s*\))\s*>\s*\('''
    opaque=sorted(spans)
    for m in re.finditer(query,raw):
        start,end=m.start(),m.end()-1  # erase the complete type argument list, keep the call '(' 
        if any(a<=start<b for a,b in opaque):continue
        # The pinned parser represents this valid call as a binary '<' ending
        # at its typeof-import operand. Do not erase malformed declarations or
        # type-parameter lists merely because their text resembles a call.
        if not any(b==m.end(1) and a<=start and not raw[a:start].strip() for a,b in generic_calls):continue
        edits.append((start,end,b''))
    export=rb'''export[ \t]+(type)[ \t]+\*[ \t]+(?:as[ \t]+[A-Za-z_$][\w$]*[ \t]+)?from[ \t]+(['"])[^'"\\\r\n]+\2[ \t]*;?'''
    for start,end in exports:
        m=re.fullmatch(export,raw[start:end])
        if m:edits.append((start+m.start(1),start+m.end(1),b''))
    imported=rb'''(?<![\w$.\x80-\xff])import\(\s*(['"])[^'"\\\r\n]+\1\s*\)(?:\.[A-Za-z_$][\w$]*)+'''
    for start,end in type_slots:
        for m in re.finditer(imported,raw[start:end]):
            a,b=start+m.start(),start+m.end()
            if not any(x<=a<y for x,y in opaque):edits.append((a,b,b'unknown'))
    if jsx_comments:
        # Pinned TSX lexer mistakes HTML comment markers inside quoted html props
        # for JSX comments. Change only the four literal bytes for parser input.
        for pattern in (rb'\bhtml\s*=\s*"(<!--[^"\r\n]*)"',rb"\bhtml\s*=\s*'(<!--[^'\r\n]*)'"):
            for m in re.finditer(pattern,raw):edits.append((m.start(1),m.start(1)+4,b'xxxx'))
        for start,end in jsx_attributes:
            attr=raw[start:end]
            m=re.fullmatch(rb'''[\w$.:/-]+\s*=\s*(?:"([^"\r\n]*)"|'([^'\r\n]*)')''',attr)
            if m:
                group=1 if m.group(1) is not None else 2
                a,b=m.span(group)
                for i in range(a,b):
                    if attr[i]==38:edits.append((start+i,start+i+1,b'_'))
    if not edits:return None
    result=bytearray(raw)
    for start,end,text in edits:
        replacement=bytearray(b' '*(end-start));replacement[:len(text)]=text
        for i,c in enumerate(raw[start:end]):
            if c in (10,13):replacement[i]=c
        result[start:end]=replacement
    return bytes(result)

def _delimiter_problem(raw,spans):
    stack=[]
    cursor=0
    max_depth=128 if b'finally' in raw and (b'release' in raw or b'putconn' in raw) else 256
    for start,end in sorted(spans)+[(len(raw),len(raw))]:
        if start<cursor:continue
        for token in DELIMITERS.finditer(raw,cursor,start):
            char=token.group()[0]
            if char in b'({[':
                stack.append(char)
                if len(stack)>max_depth:
                    return f'source nesting budget exceeded ({max_depth}); analysis incomplete'
            elif char in DELIMITER_PAIRS and (not stack or stack.pop()!=DELIMITER_PAIRS[char]):
                return 'unbalanced source delimiters; analysis incomplete'
        cursor=end
    return 'unclosed source delimiters; analysis incomplete' if stack else None

def source_problem(path, *, class_b_candidates=None, stream_candidates=None, listener_candidates=None, async_candidates=None, read_chain_candidates=None, spawn_candidates=None, timing_candidates=None, subprocess_pipe_candidates=None, re_positional_flags_candidates=None):
    try:
        if path.suffix.lower() not in LANGUAGES:
            return 'unsupported explicit source extension'
        if path.suffix!=path.suffix.lower():
            return 'native compiler cannot infer uppercase source extension; analysis incomplete'
        with path.open('rb') as handle:
            raw=handle.read(MAX_SOURCE_BYTES+1)
        if len(raw)>MAX_SOURCE_BYTES:
            return 'source byte budget exceeded (1,000,000 bytes); analysis incomplete'
        source=raw.decode('utf-8-sig')
        if '\x00' in source:
            return 'NUL bytes in source; analysis incomplete'
        if path.suffix.lower()=='.py':
            ast.parse(source,filename=str(path))
    except (OSError,UnicodeError,SyntaxError,ValueError,RecursionError,MemoryError) as error:
        return f'{type(error).__name__}: {error}'
    if class_b_candidates is not None and b'finally' in raw and any(t in raw for t in (b'release',b'putconn')):
        class_b_candidates.add(str(path))
    if stream_candidates is not None and path.suffix=='.ts' and len(raw)<=MAX_OWNERSHIP_SOURCE and (
            all(token in raw for token in (b'createReadStream',b'pipe',b'function')) or
            all(token in raw for token in (b'yazl',b'ZipFile',b'addFile',b'pipeline',b'createWriteStream'))):
        stream_candidates.add(str(path))
    if listener_candidates is not None and path.suffix=='.ts' and len(raw)<=MAX_OWNERSHIP_SOURCE and all(
            token in raw for token in (b'EventEmitter',b'function')) and any(token in raw for token in (b'.on',b'.addListener')):
        listener_candidates.add(str(path))
    if async_candidates is not None and path.suffix=='.ts' and len(raw)<=MAX_OWNERSHIP_SOURCE and all(
            token in raw for token in (b'async',b'await',b'writeFile',b'createServer')):
        async_candidates.add(str(path))
    if read_chain_candidates is not None and path.suffix=='.ts' and len(raw)<=MAX_OWNERSHIP_SOURCE and all(
            token in raw for token in (b'readFile',b'then')):
        read_chain_candidates.add(str(path))
    if spawn_candidates is not None and path.suffix=='.ts' and len(raw)<=MAX_OWNERSHIP_SOURCE and all(
            token in raw for token in (b'child_process',b'spawn')):
        spawn_candidates.add(str(path))
    if timing_candidates is not None and path.suffix in ('.ts','.tsx','.js','.jsx','.mjs','.cjs') and len(raw)<=MAX_OWNERSHIP_SOURCE and b'timingSafeEqual' in raw:
        timing_candidates.add(str(path))
    if subprocess_pipe_candidates is not None and path.suffix=='.py' and len(raw)<=MAX_OWNERSHIP_SOURCE and b'Popen' in raw and b'.wait' in raw:
        subprocess_pipe_candidates.add(str(path))
    if re_positional_flags_candidates is not None and path.suffix=='.py':
        check_text = source if raw.isascii() else unicodedata.normalize('NFKC', source)
        if 're' in check_text and ('sub' in check_text or 'split' in check_text):
            re_positional_flags_candidates.add(str(path))
    return None

def syntax_queries(language, _normalized=False):
    opaque=language in ('typescript','tsx','javascript','jsx')
    kinds='string, string_fragment, escape_sequence, regex, comment' if opaque else None
    if language in ('tsx','javascript','jsx'):kinds+=', jsx_text'
    queries=[dict(id='source-error',language=language,severity='hint',rule={'kind':'ERROR'})]
    if opaque:queries.append(dict(id='source-opaque',language=language,severity='hint',rule={
        'all':[{'kind':kinds},{'regex':r'[(){}\[\]]'},
               {'not':{'inside':{'kind':kinds,'stopBy':'neighbor'}}}]}))
    if language in ('typescript','tsx') and not _normalized:
        queries.append(dict(id='source-generic',language=language,severity='hint',rule={
            'pattern':'$CALLEE < typeof import($MODULE)'}))
        queries.append(dict(id='source-export',language=language,severity='hint',rule={
            'all':[{'kind':'export_statement'},{'regex':r'^export\s+type\s+\*'},
                   {'inside':{'kind':'program','stopBy':'neighbor'}}]}))
        queries.append(dict(id='source-type-slot',language=language,severity='hint',rule={
            'all':[{'kind':'type_annotation'},{'regex':r'\bimport\('}]}))
        if language=='tsx':
            queries.append(dict(id='source-attribute',language=language,severity='hint',rule={
                'all':[{'kind':'jsx_attribute'},{'regex':'&'}]}))
    return queries

def consume_syntax(output, command, paths, timeout, *, cwd=None, repairs=None, _normalized=False, matches=None, defer_repairs=False):
    language=LANGUAGES[Path(paths[0]).suffix.lower()]
    opaque=language in ('typescript','tsx','javascript','jsx')
    output.seek(0);bad={};spans={};exports={};type_slots={};attributes={};generic_calls={};path_cache={};rows=0
    while line:=output.readline(MAX_SYNTAX_ROW_BYTES+1):
        if len(line)>MAX_SYNTAX_ROW_BYTES:
            return [],'Syntax diagnostic byte budget exceeded; analysis incomplete'
        row=json.loads(line)
        if not row['ruleId'].startswith('source-'):
            if matches is not None:
                if callable(matches):matches(row)
                else:matches.append(row)
            continue
        emitted=row['file']
        if emitted not in path_cache:
            path=Path(emitted)
            if not path.is_absolute() and cwd:path=Path(cwd)/path
            path_cache[emitted]=str(path.resolve())
        key=path_cache[emitted]
        rows+=1
        if rows>250_000:return [],'Syntax record count budget exceeded'
        if row['ruleId']=='source-opaque':
            offset=row['range']['byteOffset']
            spans.setdefault(key,[]).append((offset['start'],offset['end']))
        elif row['ruleId']=='source-export':
            offset=row['range']['byteOffset'];exports.setdefault(key,[]).append((offset['start'],offset['end']))
        elif row['ruleId']=='source-type-slot':
            offset=row['range']['byteOffset'];type_slots.setdefault(key,[]).append((offset['start'],offset['end']))
        elif row['ruleId']=='source-attribute':
            offset=row['range']['byteOffset'];attributes.setdefault(key,[]).append((offset['start'],offset['end']))
        elif row['ruleId']=='source-generic':
            end=row['range']['byteOffset']['end'];callee=row['metaVariables']['single']['CALLEE']['range']['byteOffset']['end']
            generic_calls.setdefault(key,[]).append((callee,end))
        else:bad[key]='syntax errors; analysis incomplete'
    normalized_sources={}
    if opaque:
        for name in paths:
            path=Path(cwd)/name if cwd else Path(name)
            key=path_cache.get(name) or str(path.resolve())
            with path.open('rb') as handle:raw=handle.read(MAX_SOURCE_BYTES+1)
            if len(raw)>MAX_SOURCE_BYTES:
                bad[key]='source grew beyond byte budget during validation; analysis incomplete';continue
            normalized=(normalize_typescript(raw,spans.get(key,[]),exports.get(key,[]),type_slots.get(key,[]),
                                            jsx_comments=language=='tsx' and key in bad,
                                            jsx_attributes=attributes.get(key,[]),generic_calls=generic_calls.get(key,[]))
                        if language in ('typescript','tsx') and not _normalized else None)
            if normalized is not None:
                normalized_sources[key]=(raw,normalized)
            elif key not in bad and (problem:=_delimiter_problem(raw,spans.get(key,[]))):
                bad[key]=problem
    # These sources already share a bounded input batch and language. Revalidate
    # the parser views together rather than starting one native process per file.
    if normalized_sources and defer_repairs:
        # The scanner will run completeness and matching together on these views.
        # This is provisional; callers must verify them before exposing findings.
        if repairs is None:raise ValueError('Deferred parser views require a repair sink')
        repairs.update(normalized_sources)
        for key in normalized_sources:bad.pop(key,None)
        return dict(sorted(bad.items())),None
    if normalized_sources:
        with native_directory(prefix='zeronit-ts-grammar-') as directory:
            staged_map={}
            for key,(_,normalized) in normalized_sources.items():
                staged=Path(directory)/(str(len(staged_map))+Path(key).suffix)
                staged.write_bytes(normalized);staged_map[str(staged.resolve())]=key
            errors,error=syntax_problems(command,list(staged_map),timeout,_normalized=True)
        for staged,key in staged_map.items():
            if error or staged in errors:
                bad[key]=error or errors[staged]
            else:
                if repairs is not None:repairs[key]=normalized_sources[key]
                bad.pop(key,None)
    return dict(sorted(bad.items())),None

def syntax_problems(command,paths,timeout,*,cwd=None,repairs=None,_normalized=False):
    if not paths:return {},None
    language=LANGUAGES[Path(paths[0]).suffix.lower()]
    if language=='python':return {},None
    rules='\n---\n'.join(json.dumps(query) for query in syntax_queries(language,_normalized))
    try:
        prefix=[*command,'scan','--inline-rules',rules,'--json=stream','--threads','1']
        batches=[paths]
        if os.name=='nt':
            limit=8000 if command[0].lower().endswith(('.cmd','.bat')) else 32767
            units=lambda args:len(subprocess.list2cmdline(args).encode('utf-16-le','surrogatepass'))//2
            base=units(prefix)+2;batches=[];batch=[];length=base
            for path in paths:
                cost=units([path])+1
                if base+cost>limit:raise ValueError('Syntax validation command-line byte budget exceeded')
                if batch and length+cost>limit:
                    batches.append(batch);batch=[];length=base
                batch.append(path);length+=cost
            if batch:batches.append(batch)
        with tempfile.TemporaryFile() as output:
            for batch in batches:
                result=run_native(prefix+batch,stdout=output,stderr=subprocess.PIPE,cwd=cwd,timeout=timeout)
                if result.returncode not in (0,1):
                    return {},f'Syntax check failed with exit {result.returncode}: '+result.stderr.decode('utf8','replace')[:300]
            return consume_syntax(output,command,paths,timeout,cwd=cwd,repairs=repairs,_normalized=_normalized)
    except (OSError,ValueError,KeyError,subprocess.SubprocessError,MemoryError) as error:
        return {},f'Syntax validation incomplete: {error}'
