"""Bounded AST proof for unguarded Node crypto.timingSafeEqual buffer-length crashes.

Detects Node.js/TypeScript/JavaScript calls to genuine `crypto.timingSafeEqual`
where variable-length encoded buffers (such as `Buffer.from(...)` or
`TextEncoder.encode(...)`) or provably unequal fixed-length buffers are passed
without a byte-length equality guard or enclosing `try/catch`, including the
subtle UTF-16 `string.length` guard bug (e.g., `stripe/stripe-node#2928`).
"""
from __future__ import annotations

import ast
from contextlib import ExitStack
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time

from .filesystem_boundary import checked_target
from .ownership_index import RowIndex, span
from .ownership_limits import MAX_NODES, MAX_OUTPUT, MAX_SOURCE
from .ownership_syntax import contains, field
from .ownership_transport import RecordPacker, materialize
from .resource_budget import NativeOutputLimitError, native_directory, run_native

NODE_CRYPTO_MODULES = frozenset({'crypto', 'node:crypto'})
NODE_BUFFER_MODULES = frozenset({'buffer', 'node:buffer'})
FIXED_WIDTH_ENCODINGS = frozenset({'ascii', 'latin1', 'binary', 'utf16le', 'ucs2', 'ucs-2', 'utf-16le'})
EXACT_BYTELENGTH_ENCODINGS = frozenset({
    'utf8', 'utf-8', 'ascii', 'latin1', 'binary', 'utf16le', 'ucs2', 'ucs-2', 'utf-16le',
})
HASH_DIGEST_BYTES = {
    'md5': 16,
    'sha1': 20,
    'sha224': 28,
    'sha256': 32,
    'sha384': 48,
    'sha512': 64,
    'sha3-256': 32,
    'sha3-384': 48,
    'sha3-512': 64,
    'blake2b512': 64,
    'blake2s256': 32,
}
FN_KINDS = ('function_declaration', 'function_expression', 'arrow_function', 'method_definition')
DYNAMIC_IDS = frozenset({'eval', 'Function'})
IDENT_RE = re.compile(r'^[A-Za-z_$][A-Za-z0-9_$]*$')
PARAM_MOD_RE = re.compile(r'^(?:(?:public|private|protected|readonly|override)\s+)+')
DECL_KW_RE = re.compile(r'^(?:var|let|const)\s+')


def _fields(kind: str, *names: str) -> dict:
    return {
        'all': [
            {'kind': kind},
            *[{'has': {'field': name, 'pattern': '$' + name.upper()}} for name in names],
        ]
    }


RULES = (
    ('error', {'kind': 'ERROR'}),
    ('comment', {'kind': 'comment'}),
    ('import', {'kind': 'import_statement'}),
    ('import-clause', {'kind': 'import_clause'}),
    ('specifier', {'kind': 'import_specifier'}),
    ('namespace-import', {'kind': 'namespace_import'}),
    ('call', _fields('call_expression', 'function', 'arguments')),
    ('new', _fields('new_expression', 'constructor', 'arguments')),
    ('member', _fields('member_expression', 'object', 'property')),
    ('decl', _fields('variable_declarator', 'name', 'value')),
    ('vdecl', _fields('variable_declarator', 'name')),
    ('binary', _fields('binary_expression', 'left', 'right')),
    ('ternary', _fields('ternary_expression', 'condition', 'consequence', 'alternative')),
    ('if', _fields('if_statement', 'condition', 'consequence')),
    ('if-else', _fields('if_statement', 'condition', 'consequence', 'alternative')),
    ('for', {'kind': 'for_statement'}),
    ('for-in', _fields('for_in_statement', 'left')),
    ('while', {'kind': 'while_statement'}),
    ('do', {'kind': 'do_statement'}),
    ('switch', {'kind': 'switch_statement'}),
    ('try', _fields('try_statement', 'body', 'handler')),
    ('try-any', {'kind': 'try_statement'}),
    ('block', {'kind': 'statement_block'}),
    ('fn', {'any': [{'kind': k} for k in FN_KINDS]}),
    ('class', {'any': [{'kind': 'class_declaration'}, {'kind': 'class'}]}),
    ('write', {'any': [
        {'kind': 'assignment_expression'},
        {'kind': 'augmented_assignment_expression'},
        {'kind': 'update_expression'},
    ]}),
    ('formal-params', {'kind': 'formal_parameters'}),
    ('bare-param', _fields('arrow_function', 'parameter')),
    ('catch', {'kind': 'catch_clause'}),
    ('with', {'kind': 'with_statement'}),
    ('ret', {'kind': 'return_statement'}),
    ('throw', {'kind': 'throw_statement'}),
    ('id', {'any': [
        {'kind': 'identifier'},
        {'kind': 'property_identifier'},
        {'kind': 'shorthand_property_identifier_pattern'},
    ]}),
)


def _check_deadline(deadline: float) -> None:
    if time.monotonic() >= deadline:
        raise TimeoutError('timingSafeEqual verification deadline exceeded')


def _query_ast(source: bytes, language: str, command: list[str], deadline: float) -> list[dict]:
    ast_lang = 'javascript' if language == 'jsx' else language
    with ExitStack() as stack:
        directory = stack.enter_context(native_directory(prefix='zeronit-tse-'))
        config = Path(directory) / 'proof.yml'
        outputs = []
        total = 0

        def collect(batch):
            nonlocal total
            output = stack.enter_context(tempfile.TemporaryFile())
            config.write_text(
                '\n---\n'.join(
                    json.dumps(dict(id=name, language=ast_lang, severity='hint', rule=rule))
                    for name, rule in batch
                ),
                encoding='utf-8',
            )
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('timingSafeEqual verification deadline exceeded')
            try:
                result = run_native(
                    [*command, 'scan', '--rule', str(config), '--stdin', '--json=stream', '--threads', '1'],
                    input=source,
                    stdout=output,
                    stderr=subprocess.PIPE,
                    timeout=remaining,
                    output_limit=min(MAX_OUTPUT, 16_000_000),
                )
                if (
                    result.returncode not in (0, 1)
                    or result.stderr
                    or (result.returncode == 1 and output.tell() == 0)
                ):
                    raise NativeOutputLimitError('timingSafeEqual native query incomplete')
            except NativeOutputLimitError:
                output.close()
                if len(batch) == 1:
                    raise
                mid = len(batch) // 2
                collect(batch[:mid])
                collect(batch[mid:])
                return
            total += output.tell()
            if total > MAX_OUTPUT:
                raise ValueError('timingSafeEqual AST output budget exceeded')
            output.seek(0)
            outputs.append(output)

        collect(list(RULES))
        packer = RecordPacker(source)
        rows = []
        roles = {name for name, _ in RULES}
        for output in outputs:
            for line in output:
                if len(rows) % 128 == 0:
                    _check_deadline(deadline)
                row = json.loads(line)
                if (
                    not isinstance(row, dict)
                    or not {'ruleId', 'range', 'text'} <= row.keys()
                    or row['ruleId'] not in roles
                ):
                    raise ValueError('Malformed timingSafeEqual AST response')
                if row['ruleId'] == 'error':
                    raise ValueError('timingSafeEqual source syntax incomplete')
                if len(rows) >= MAX_NODES:
                    raise ValueError('timingSafeEqual AST node budget exceeded')
                rows.append(packer.pack(row))
        return rows


def _parse_str_literal(text: str) -> str | None:
    text = text.strip()
    if len(text) >= 2 and text[0] in ("'", '"') and text[-1] == text[0]:
        try:
            val = ast.literal_eval(text)
            return val if isinstance(val, str) else None
        except (ValueError, SyntaxError):
            return None
    if len(text) >= 2 and text[0] == '`' and text[-1] == '`' and '${' not in text:
        return text[1:-1]
    return None


def _parse_nonneg_int(text: str) -> int | None:
    s = _strip_parens(text).replace('_', '')
    if re.fullmatch(r'(?:0|[1-9][0-9]*|0[xX][0-9a-fA-F]+)', s):
        try:
            val = int(s, 0)
            return val if val >= 0 else None
        except ValueError:
            return None
    return None


def _split_top_level_commas(inner: str) -> list[str] | None:
    """Split comma-separated items at nesting depth 0, ignoring quotes and comments."""
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    quote: str | None = None
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if quote is not None:
            buf.append(ch)
            if ch == '\\' and i + 1 < n:
                i += 1
                buf.append(inner[i])
            elif ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"', '`'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == '/' and i + 1 < n and inner[i + 1] == '/':
            while i < n and inner[i] != '\n':
                i += 1
            continue
        if ch == '/' and i + 1 < n and inner[i + 1] == '*':
            end = inner.find('*/', i + 2)
            if end < 0:
                return None
            i = end + 2
            continue
        if ch in '([{':
            depth += 1
            buf.append(ch)
        elif ch in ')]}':
            depth -= 1
            if depth < 0:
                return None
            buf.append(ch)
        elif ch == ',' and depth == 0:
            item = ''.join(buf).strip()
            if item:
                parts.append(item)
            buf = []
        else:
            buf.append(ch)
        i += 1
    if quote is not None or depth != 0:
        return None
    tail = ''.join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _split_top_level_args(args_text: str) -> list[str] | None:
    """Split `(a, b)` into trimmed top-level argument strings, stripping comments & trailing commas."""
    s = args_text.strip()
    if not (s.startswith('(') and s.endswith(')')):
        return None
    return _split_top_level_commas(s[1:-1])


def _is_single_paren_group(s: str) -> bool:
    if not (s.startswith('(') and s.endswith(')')):
        return False
    depth = 0
    quote: str | None = None
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if quote is not None:
            if ch == '\\' and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"', '`'):
            quote = ch
            i += 1
            continue
        if ch == '(':
            depth += 1
        elif ch == ')':
            depth -= 1
            if depth == 0 and i < n - 1:
                return False
            if depth < 0:
                return False
        i += 1
    return quote is None and depth == 0


def _strip_parens(text: str) -> str:
    s = text.strip()
    while _is_single_paren_group(s):
        s = s[1:-1].strip()
    return s


def _find_top_level_keyword(s: str, keyword: str) -> int:
    """Return index of the rightmost top-level ` <keyword> ` outside delimiters/quotes, or -1."""
    depth = 0
    quote: str | None = None
    i = 0
    n = len(s)
    kw_len = len(keyword)
    found = -1
    while i < n:
        ch = s[i]
        if quote is not None:
            if ch == '\\' and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"', '`'):
            quote = ch
            i += 1
            continue
        if ch in '([{':
            depth += 1
        elif ch in ')]}':
            depth -= 1
        elif depth == 0 and s[i:i + kw_len] == keyword:
            prev_ok = i > 0 and s[i - 1].isspace()
            next_ok = (i + kw_len < n) and s[i + kw_len].isspace()
            if prev_ok and next_ok:
                found = i
        i += 1
    return found


def _strip_ts_cast(text: str) -> str:
    """Strip outer parens, trailing TS `as Type` / `satisfies Type`, and non-null `!`."""
    s = text.strip()
    while True:
        prev = s
        s = _strip_parens(s)
        if s.endswith('!') and not s.endswith('!='):
            s = s[:-1].strip()
            continue
        for kw in ('as', 'satisfies'):
            idx = _find_top_level_keyword(s, kw)
            if idx > 0:
                s = s[:idx].strip()
                break
        if s == prev:
            break
    return s


def _split_top_level_logical(expr: str, op: str) -> list[str]:
    """Split `expr` by top-level binary operator `op` ('&&' or '||'), respecting delimiters/quotes."""
    parts: list[str] = []
    start = 0
    depth = 0
    quote: str | None = None
    i = 0
    n = len(expr)
    op_len = len(op)
    while i < n:
        ch = expr[i]
        if quote is not None:
            if ch == '\\' and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"', '`'):
            quote = ch
            i += 1
            continue
        if ch in '([{':
            depth += 1
        elif ch in ')]}':
            depth -= 1
        elif depth == 0 and expr[i:i + op_len] == op:
            # Ensure '||' doesn't match inside anything else (valid in JS)
            parts.append(expr[start:i].strip())
            i += op_len
            start = i
            continue
        i += 1
    parts.append(expr[start:].strip())
    return parts


def _split_first_top_level_char(text: str, target: str) -> tuple[str, str] | None:
    """Split `text` at the first top-level occurrence of single char `target`."""
    depth = 0
    quote: str | None = None
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if quote is not None:
            if ch == '\\' and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"', '`'):
            quote = ch
            i += 1
            continue
        if ch in '([{<':
            # Only treat '<' as angle bracket when not preceded by space? Avoid '<' complexity; track ()[]{}
            if ch != '<':
                depth += 1
        elif ch in ')]}':
            depth -= 1
        elif depth == 0 and ch == target:
            if target == '=':
                # Ignore '==', '===', '=>', '!=', '<=', '>='
                nxt = text[i + 1] if i + 1 < n else ''
                prv = text[i - 1] if i > 0 else ''
                if nxt in ('=', '>') or prv in ('!', '<', '>', '='):
                    i += 1
                    continue
            return text[:i].strip(), text[i + 1:].strip()
        i += 1
    return None


def _matching_close(text: str, open_ch: str, close_ch: str) -> int:
    """Return index of matching `close_ch` for `open_ch` at index 0, or -1."""
    if not text or text[0] != open_ch:
        return -1
    depth = 0
    quote: str | None = None
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if quote is not None:
            if ch == '\\' and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"', '`'):
            quote = ch
            i += 1
            continue
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _extract_binding_names(pattern_text: str) -> set[str]:
    """Extract only lexically bound variable identifiers from a JS/TS binding pattern or parameter."""
    s = pattern_text.strip()
    if not s:
        return set()
    s = DECL_KW_RE.sub('', s).strip()
    s = PARAM_MOD_RE.sub('', s).strip()
    if s.startswith('...'):
        s = s[3:].strip()
    # Strip top-level default initializer `= ...`
    eq_split = _split_first_top_level_char(s, '=')
    if eq_split is not None:
        s = eq_split[0].strip()
    if not s:
        return set()

    if s[0] == '{':
        close_idx = _matching_close(s, '{', '}')
        if close_idx < 0:
            return set()
        inner = s[1:close_idx]
        items = _split_top_level_commas(inner)
        if not items:
            return set()
        names: set[str] = set()
        for item in items:
            item = item.strip()
            if not item:
                continue
            if item.startswith('...'):
                names.update(_extract_binding_names(item[3:]))
                continue
            colon_split = _split_first_top_level_char(item, ':')
            if colon_split is not None:
                # `propKey: localBinding [= default]` -> ignore propKey, extract from localBinding
                names.update(_extract_binding_names(colon_split[1]))
            else:
                names.update(_extract_binding_names(item))
        return names

    if s[0] == '[':
        close_idx = _matching_close(s, '[', ']')
        if close_idx < 0:
            return set()
        inner = s[1:close_idx]
        items = _split_top_level_commas(inner)
        if not items:
            return set()
        names = set()
        for item in items:
            names.update(_extract_binding_names(item))
        return names

    # Simple identifier, possibly with TS optional `?` and `: Type` annotation
    colon_split = _split_first_top_level_char(s, ':')
    if colon_split is not None:
        s = colon_split[0].strip()
    if s.endswith('?'):
        s = s[:-1].strip()
    if IDENT_RE.match(s) and s != 'this':
        return {s}
    return set()


def _extract_formal_param_names(fp_text: str) -> set[str]:
    args = _split_top_level_args(fp_text)
    if not args:
        return set()
    names: set[str] = set()
    for param in args:
        names.update(_extract_binding_names(param))
    return names


def _extract_destructured_prop_aliases(lhs_text: str) -> list[tuple[str, str]]:
    """From `{ timingSafeEqual: tse, randomBytes = x }`, return [('timingSafeEqual', 'tse'), ...]."""
    s = lhs_text.strip()
    if not (s.startswith('{') and s.endswith('}')):
        return []
    items = _split_top_level_commas(s[1:-1])
    if not items:
        return []
    pairs: list[tuple[str, str]] = []
    for item in items:
        item = item.strip()
        if not item or item.startswith('...'):
            continue
        colon_split = _split_first_top_level_char(item, ':')
        if colon_split is not None:
            key = colon_split[0].strip()
            val_part = colon_split[1].strip()
            eq_split = _split_first_top_level_char(val_part, '=')
            local = eq_split[0].strip() if eq_split is not None else val_part
        else:
            eq_split = _split_first_top_level_char(item, '=')
            key = eq_split[0].strip() if eq_split is not None else item
            local = key
        if IDENT_RE.match(key) and IDENT_RE.match(local):
            pairs.append((key, local))
    return pairs


def _norm_ws(text: str) -> str:
    return re.sub(r'\s+', '', text)


def _root_ident(expr: str) -> str | None:
    m = re.match(r'^([A-Za-z_$][A-Za-z0-9_$]*)', _strip_ts_cast(expr))
    return m.group(1) if m else None


def _byte_len_for_encoding(value: str, encoding: str) -> int | None:
    enc = encoding.lower()
    if enc in ('utf8', 'utf-8'):
        return len(value.encode('utf-8'))
    if enc in ('ascii', 'latin1', 'binary'):
        return len(value)
    if enc in ('utf16le', 'ucs2', 'ucs-2', 'utf-16le'):
        return len(value) * 2
    if enc == 'hex':
        cleaned = re.match(r'^[0-9a-fA-F]*', value)
        return (len(cleaned.group(0)) // 2) if cleaned else 0
    return None


def _write_lhs_and_rhs(write_text: str) -> tuple[str, str | None]:
    """Return (lhs_text, simple_assignment_rhs_or_None) for a write expression."""
    s = write_text.strip()
    # Update expression (`++x`, `x++`, `--x`, `x--`)
    if s.startswith(('++', '--')):
        return s[2:].strip(), None
    if s.endswith(('++', '--')):
        return s[:-2].strip(), None
    # Augmented assignment (`+=`, `-=`, `??=`, `||=`, `&&=`, etc.)
    m_aug = re.match(r'^(.+?)\s*(?:\*\*|<<|>>|>>>|\|\||&&|\?\?|[+\-*/%&|^])=\s*([\s\S]+)$', s)
    if m_aug:
        return m_aug.group(1).strip(), None
    eq_split = _split_first_top_level_char(s, '=')
    if eq_split is not None:
        return eq_split[0].strip(), eq_split[1].strip()
    return s, None


class TimingSafeEqualProof:
    def __init__(self, path: Path, source: bytes, rows: list[dict], deadline: float):
        self.path = path
        self.source = source
        self.deadline = deadline
        self.rows: dict[str, list[dict]] = {}
        for row in rows:
            self.rows.setdefault(row['ruleId'], []).append(row)
        check = lambda: _check_deadline(self.deadline)
        self._indexes: dict[str, RowIndex] = {
            role: RowIndex(items, check) for role, items in self.rows.items()
        }
        self._esm_node_buffer_imports: set[tuple[int, int]] = set()
        self._cjs_node_buffer_decls: set[tuple[int, int]] = set()

    def _enclosing(self, role: str, row: dict) -> list[dict]:
        idx = self._indexes.get(role)
        if idx is None:
            return []
        start, end = span(row)
        return idx.enclosing(start, end)

    def _within(self, role: str, row: dict) -> list[dict]:
        idx = self._indexes.get(role)
        if idx is None:
            return []
        start, end = span(row)
        return idx.within(start, end)

    def _at(self, role: str, row: dict) -> dict | None:
        idx = self._indexes.get(role)
        if idx is None:
            return None
        return idx.first.get(span(row))

    def _code(self, start: int, end: int) -> bytes:
        text = bytearray(self.source[start:end])
        idx = self._indexes.get('comment')
        if idx is not None:
            for comment in idx.within(start, end):
                a, b = span(comment)
                if start <= a and b <= end:
                    text[a - start:b - start] = b' ' * (b - a)
        return bytes(text)

    def _node_code(self, row: dict) -> str:
        a, b = span(row)
        return self._code(a, b).decode('utf-8', errors='replace')

    def _module_level(self, row: dict) -> bool:
        pos = span(row)
        return not (
            any(span(r) != pos for r in self._enclosing('fn', row))
            or any(span(r) != pos for r in self._enclosing('block', row))
            or any(span(r) != pos for r in self._enclosing('class', row))
        )

    def _nearest_fn(self, row: dict) -> dict | None:
        fns = self._enclosing('fn', row)
        if not fns:
            return None
        return min(fns, key=lambda r: span(r)[1] - span(r)[0])

    def _nearest_block(self, row: dict) -> dict | None:
        blocks = self._enclosing('block', row)
        if not blocks:
            return None
        return min(blocks, key=lambda r: span(r)[1] - span(r)[0])

    def _same_fn(self, fn_a: dict | None, fn_b: dict | None) -> bool:
        if fn_a is None and fn_b is None:
            return True
        if fn_a is None or fn_b is None:
            return False
        return span(fn_a) == span(fn_b)

    def _check_dynamic_environment(self) -> None:
        if self.rows.get('with'):
            raise ValueError('with statement creates dynamic timingSafeEqual scope')
        for ident in self.rows.get('id', []):
            text = ident['text']
            if '\\' in text:
                raise ValueError('Unicode-escaped identifier in timingSafeEqual source')
            if text in DYNAMIC_IDS:
                if any(span(field(c, 'function')) == span(ident) for c in self._enclosing('call', ident)):
                    raise ValueError('dynamic eval/Function environment in timingSafeEqual source')
                if any(span(field(n, 'constructor')) == span(ident) for n in self._enclosing('new', ident)):
                    raise ValueError('dynamic Function constructor in timingSafeEqual source')

    def _extract_require_module(self, node: dict) -> str | None:
        call = self._at('call', node)
        if call is None:
            return None
        if self._node_code(field(call, 'function')).strip() != 'require':
            return None
        req_args = _split_top_level_args(self._node_code(field(call, 'arguments')))
        if not req_args or len(req_args) != 1:
            return None
        return _parse_str_literal(req_args[0])

    def _extract_crypto_bindings(self) -> dict:
        """Extract module-level ESM and scoped CJS bindings for crypto/timingSafeEqual/randomBytes."""
        esm_node_direct: set[str] = set()
        esm_node_ns: set[str] = set()
        esm_node_random_bytes: set[str] = set()
        esm_unknown_direct: set[str] = set()
        esm_unknown_ns: set[str] = set()
        cjs_entries: list[dict] = []
        destr_entries: list[dict] = []

        # 1. Module-level ESM imports
        for imp in self.rows.get('import', []):
            if not self._module_level(imp):
                continue
            raw_imp = self._node_code(imp).strip()
            if re.match(r'^import\s+type\b', raw_imp):
                continue
            m = re.search(r"""from\s+(['"])([^'"]+)\1""", raw_imp)
            if not m:
                continue
            mod = m.group(2)
            is_node = mod in NODE_CRYPTO_MODULES
            is_node_buf = mod in NODE_BUFFER_MODULES

            for spec in self._within('specifier', imp):
                spec_text = self._node_code(spec).strip()
                if re.match(r'^type\b', spec_text):
                    continue
                parts = [p.strip() for p in re.split(r'\bas\b', spec_text)]
                orig = parts[0]
                local = parts[1] if len(parts) == 2 else orig
                if orig == 'timingSafeEqual':
                    (esm_node_direct if is_node else esm_unknown_direct).add(local)
                elif is_node and orig == 'randomBytes':
                    esm_node_random_bytes.add(local)
                elif is_node_buf and orig == 'Buffer' and local == 'Buffer':
                    self._esm_node_buffer_imports.add(span(imp))

            for ns in self._within('namespace-import', imp):
                m_ns = re.search(r'\*\s+as\s+([A-Za-z_$][A-Za-z0-9_$]*)', self._node_code(ns))
                if m_ns:
                    (esm_node_ns if is_node else esm_unknown_ns).add(m_ns.group(1))

            for clause in self._within('import-clause', imp):
                clause_text = self._node_code(clause).strip()
                m_def = re.match(r'^([A-Za-z_$][A-Za-z0-9_$]*)(?:\s*,|$)', clause_text)
                if m_def:
                    (esm_node_ns if is_node else esm_unknown_ns).add(m_def.group(1))

        # 2. Scoped CommonJS require(...) and namespace destructuring (`const { timingSafeEqual: tse } = crypto`)
        for decl in self.rows.get('decl', []):
            val = field(decl, 'value')
            lhs = self._node_code(field(decl, 'name')).strip()
            d_span = span(decl)
            d_fn = self._nearest_fn(decl)
            d_block = self._nearest_block(decl)
            mod = self._extract_require_module(val)
            if mod is not None:
                is_node = mod in NODE_CRYPTO_MODULES
                is_node_buf = mod in NODE_BUFFER_MODULES
                if IDENT_RE.match(lhs):
                    cjs_entries.append({
                        'name': lhs, 'kind': 'ns', 'is_node': is_node,
                        'decl_span': d_span, 'owner_fn': d_fn, 'scope_block': d_block,
                    })
                elif lhs.startswith('{') and lhs.endswith('}'):
                    for key, local in _extract_destructured_prop_aliases(lhs):
                        if key == 'timingSafeEqual':
                            cjs_entries.append({
                                'name': local, 'kind': 'direct', 'is_node': is_node,
                                'decl_span': d_span, 'owner_fn': d_fn, 'scope_block': d_block,
                            })
                        elif is_node and key == 'randomBytes':
                            cjs_entries.append({
                                'name': local, 'kind': 'randomBytes', 'is_node': True,
                                'decl_span': d_span, 'owner_fn': d_fn, 'scope_block': d_block,
                            })
                        elif is_node_buf and key == 'Buffer' and local == 'Buffer':
                            self._cjs_node_buffer_decls.add(d_span)
            else:
                # Local destructuring from an existing namespace variable: `const { timingSafeEqual: tse } = crypto`
                rhs = _strip_ts_cast(self._node_code(val))
                if IDENT_RE.match(rhs) and lhs.startswith('{') and lhs.endswith('}'):
                    for key, local in _extract_destructured_prop_aliases(lhs):
                        if key in ('timingSafeEqual', 'randomBytes'):
                            destr_entries.append({
                                'name': local, 'prop': key, 'source_ns': rhs,
                                'decl_span': d_span, 'owner_fn': d_fn, 'scope_block': d_block,
                            })

        return {
            'esm_node_direct': esm_node_direct,
            'esm_node_ns': esm_node_ns,
            'esm_node_random_bytes': esm_node_random_bytes,
            'esm_unknown_direct': esm_unknown_direct,
            'esm_unknown_ns': esm_unknown_ns,
            'cjs_entries': cjs_entries,
            'destr_entries': destr_entries,
        }

    def _entry_visible_at(self, entry: dict, pos_row: dict) -> bool:
        d_span = entry['decl_span']
        target_start = span(pos_row)[0]
        owner_fn = entry['owner_fn']
        scope_block = entry['scope_block']
        if owner_fn is None and scope_block is None:
            # Module-level CJS binding
            return True
        if owner_fn is not None and not contains(owner_fn, pos_row):
            return False
        if scope_block is not None and not contains(scope_block, pos_row):
            return False
        return d_span[1] <= target_start

    def _visible_bindings_for_call(self, bindings: dict, call: dict) -> dict:
        node_direct = set(bindings['esm_node_direct'])
        node_ns = set(bindings['esm_node_ns'])
        node_random_bytes = set(bindings['esm_node_random_bytes'])
        unknown_direct = set(bindings['esm_unknown_direct'])
        unknown_ns = set(bindings['esm_unknown_ns'])
        own_decl_spans: dict[str, set[tuple[int, int]]] = {}
        destr_sources: dict[str, str] = {}

        for entry in bindings['cjs_entries']:
            if not self._entry_visible_at(entry, call):
                continue
            name = entry['name']
            own_decl_spans.setdefault(name, set()).add(entry['decl_span'])
            if entry['kind'] == 'ns':
                (node_ns if entry['is_node'] else unknown_ns).add(name)
            elif entry['kind'] == 'direct':
                (node_direct if entry['is_node'] else unknown_direct).add(name)
            elif entry['kind'] == 'randomBytes' and entry['is_node']:
                node_random_bytes.add(name)

        for entry in bindings['destr_entries']:
            if not self._entry_visible_at(entry, call):
                continue
            src = entry['source_ns']
            name = entry['name']
            if src in node_ns:
                own_decl_spans.setdefault(name, set()).add(entry['decl_span'])
                if entry['prop'] == 'timingSafeEqual':
                    node_direct.add(name)
                    destr_sources[name] = src
                elif entry['prop'] == 'randomBytes':
                    node_random_bytes.add(name)
            elif src in unknown_ns and entry['prop'] == 'timingSafeEqual':
                own_decl_spans.setdefault(name, set()).add(entry['decl_span'])
                unknown_direct.add(name)

        return {
            'node_direct': node_direct,
            'node_ns': node_ns,
            'node_random_bytes': node_random_bytes,
            'unknown_direct': unknown_direct,
            'unknown_ns': unknown_ns,
            'own_decl_spans': own_decl_spans,
            'destr_sources': destr_sources,
        }

    def _is_shadowed_in_scope(
        self,
        name: str,
        call: dict,
        *,
        allow_module_import: bool = True,
        allowed_decl_spans: set[tuple[int, int]] | None = None,
    ) -> bool:
        """Return True if `name` is shadowed by a parameter, catch, local decl, for-in, function, or class."""
        allowed = allowed_decl_spans or set()
        call_span = span(call)

        # 1. Enclosing functions' parameters (handles nested functions + destructuring/defaults accurately)
        for fn in self._enclosing('fn', call):
            fn_span = span(fn)
            for bp in self._within('bare-param', fn):
                if span(bp) == fn_span and self._node_code(field(bp, 'parameter')).strip() == name:
                    return True
            for fp in self._within('formal-params', fn):
                if span(fp)[0] >= call_span[0]:
                    continue
                fp_owner = self._nearest_fn(fp)
                if fp_owner is not None and span(fp_owner) == fn_span:
                    if name in _extract_formal_param_names(self._node_code(fp)):
                        return True

        # 2. Enclosing catch clauses (`catch (e)` and destructured `catch ({ Buffer })`)
        for catch in self._enclosing('catch', call):
            c_text = self._node_code(catch).strip()
            m = re.match(r'^catch\s*\(([\s\S]*?)\)\s*\{', c_text)
            if m and name in _extract_binding_names(m.group(1)):
                return True

        # 3. Enclosing for-in / for-of and for-loop bindings (`for (const Buffer of list)`)
        for fi in self._enclosing('for-in', call):
            if name in _extract_binding_names(self._node_code(field(fi, 'left'))):
                return True
        for fl in self._enclosing('for', call):
            for decl in self._within('vdecl', fl):
                d_span = span(decl)
                if d_span[0] >= call_span[0]:
                    continue
                if allow_module_import and d_span in allowed:
                    continue
                decl_block = self._nearest_block(decl)
                if decl_block is not None and not contains(decl_block, call):
                    continue
                if name in _extract_binding_names(self._node_code(field(decl, 'name'))):
                    return True

        # 4. Local declarations (including uninitialized `let x;`, destructuring, local fn/class) in enclosing blocks
        enclosing_blocks = self._enclosing('block', call)
        for block in enclosing_blocks:
            block_span = span(block)
            for decl in self._within('vdecl', block):
                d_span = span(decl)
                if allow_module_import and d_span in allowed:
                    continue
                if not allow_module_import and name == 'Buffer' and d_span in self._cjs_node_buffer_decls:
                    continue
                decl_fn = self._nearest_fn(decl)
                if decl_fn is not None and not contains(decl_fn, call):
                    continue
                decl_block = self._nearest_block(decl)
                if decl_block is not None and span(decl_block) != block_span and not contains(decl_block, call):
                    continue
                if name in _extract_binding_names(self._node_code(field(decl, 'name'))):
                    return True
            for fn in self._within('fn', block):
                if span(fn) == block_span:
                    continue
                fn_block = self._nearest_block(fn)
                if fn_block is not None and not contains(fn_block, call):
                    continue
                m = re.match(r'^(?:async\s+)?function\s*\*?\s*([A-Za-z_$][A-Za-z0-9_$]*)', self._node_code(fn).strip())
                if m and m.group(1) == name:
                    return True
            for cls in self._within('class', block):
                cls_block = self._nearest_block(cls)
                if cls_block is not None and not contains(cls_block, call):
                    continue
                m = re.match(r'^class\s+([A-Za-z_$][A-Za-z0-9_$]*)', self._node_code(cls).strip())
                if m and m.group(1) == name:
                    return True

        # 5. Module-level declarations/imports when checking built-in globals (Buffer, TextEncoder, Uint8Array, require)
        if not allow_module_import:
            for decl in self.rows.get('vdecl', []):
                if not self._module_level(decl):
                    continue
                d_span = span(decl)
                if name == 'Buffer' and d_span in self._cjs_node_buffer_decls:
                    continue
                if name in _extract_binding_names(self._node_code(field(decl, 'name'))):
                    return True
            for fn in self.rows.get('fn', []):
                if self._module_level(fn):
                    m = re.match(r'^(?:async\s+)?function\s*\*?\s*([A-Za-z_$][A-Za-z0-9_$]*)', self._node_code(fn).strip())
                    if m and m.group(1) == name:
                        return True
            for cls in self.rows.get('class', []):
                if self._module_level(cls):
                    m = re.match(r'^class\s+([A-Za-z_$][A-Za-z0-9_$]*)', self._node_code(cls).strip())
                    if m and m.group(1) == name:
                        return True
            for imp in self.rows.get('import', []):
                if not self._module_level(imp):
                    continue
                if name == 'Buffer' and span(imp) in self._esm_node_buffer_imports:
                    continue
                raw_imp = self._node_code(imp).strip()
                if re.match(r'^import\s+type\b', raw_imp):
                    continue
                # Extract only locally bound names from ESM import (ignore `type` specifiers and original names)
                for spec in self._within('specifier', imp):
                    spec_text = self._node_code(spec).strip()
                    if re.match(r'^type\b', spec_text):
                        continue
                    parts = [p.strip() for p in re.split(r'\bas\b', spec_text)]
                    local = parts[1] if len(parts) == 2 else parts[0]
                    if local == name:
                        return True
                for ns in self._within('namespace-import', imp):
                    m_ns = re.search(r'\*\s+as\s+([A-Za-z_$][A-Za-z0-9_$]*)', self._node_code(ns))
                    if m_ns and m_ns.group(1) == name:
                        return True
                for clause in self._within('import-clause', imp):
                    m_def = re.match(r'^([A-Za-z_$][A-Za-z0-9_$]*)(?:\s*,|$)', self._node_code(clause).strip())
                    if m_def and m_def.group(1) == name:
                        return True
        return False

    def _has_provider_or_builtin_mutation(self, watched_roots: set[str]) -> bool:
        globals_watched = ('Buffer', 'TextEncoder', 'Uint8Array', 'crypto')
        targets = watched_roots | {'Buffer', 'TextEncoder', 'Uint8Array', 'globalThis', 'global'}
        for write in self.rows.get('write', []):
            lhs, _ = _write_lhs_and_rhs(self._node_code(write))
            lhs_clean = re.sub(r'\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s+as\s+[^)]+\)', r'\1', lhs)
            lhs_clean = _strip_parens(lhs_clean)
            for root in targets:
                if lhs_clean == root or lhs_clean.startswith(root + '.') or lhs_clean.startswith(root + '['):
                    if root in ('globalThis', 'global'):
                        rest = lhs_clean[len(root):]
                        for g in globals_watched:
                            if re.match(rf'^\.{g}(?:$|[.\[])', rest):
                                return True
                            if re.match(rf"""^\[\s*(['"]){g}\1\s*\]""", rest):
                                return True
                    else:
                        return True
        return False

    def _is_locally_defined_function(self, name: str, bindings: dict) -> bool:
        own_spans = {e['decl_span'] for e in bindings['cjs_entries']} | {e['decl_span'] for e in bindings['destr_entries']}
        for fn in self.rows.get('fn', []):
            m = re.match(r'^(?:async\s+)?function\s*\*?\s*([A-Za-z_$][A-Za-z0-9_$]*)', self._node_code(fn).strip())
            if m and m.group(1) == name:
                return True
        for decl in self.rows.get('decl', []):
            if span(decl) in own_spans:
                continue
            if self._node_code(field(decl, 'name')).strip() == name:
                val = self._node_code(field(decl, 'value')).strip()
                if '=>' in val or val.startswith('function') or val.startswith('async'):
                    return True
        return False

    def _is_inside_same_fn_try_catch(self, call: dict, owner_fn: dict | None) -> bool:
        for tr in self._enclosing('try', call):
            if not self._same_fn(self._nearest_fn(tr), owner_fn):
                continue
            if contains(field(tr, 'body'), call):
                return True
        return False

    def _has_write_in_range(self, name: str, start: int, end: int, owner_fn: dict | None) -> bool:
        """Return True if `name` is assigned/updated in `[start, end)` inside `owner_fn`."""
        for write in self.rows.get('write', []):
            w_span = span(write)
            if not (start <= w_span[0] < end):
                continue
            w_fn = self._nearest_fn(write)
            if owner_fn is not None and not self._same_fn(w_fn, owner_fn):
                continue
            lhs, _ = _write_lhs_and_rhs(self._node_code(write))
            lhs_clean = _strip_parens(lhs)
            if lhs_clean == name:
                return True
            if (lhs_clean.startswith('{') or lhs_clean.startswith('[')) and name in _extract_binding_names(lhs_clean):
                return True
        return False

    def _find_var_init(self, name: str, call: dict, owner_fn: dict | None) -> tuple[str | None, int | None, int | None, bool]:
        """Return (init_text, decl_start, decl_end, reassigned) for `name` before `call` inside `owner_fn`."""
        call_start = span(call)[0]
        candidates: list[tuple[int, int, str | None]] = []
        for decl in self.rows.get('vdecl', []):
            lhs = self._node_code(field(decl, 'name')).strip()
            if lhs != name:
                continue
            d_span = span(decl)
            if d_span[1] > call_start:
                continue
            d_fn = self._nearest_fn(decl)
            if owner_fn is not None:
                if d_fn is None:
                    if not self._module_level(decl):
                        continue
                elif span(d_fn) != span(owner_fn):
                    continue
            else:
                if d_fn is not None:
                    continue
            d_block = self._nearest_block(decl)
            if d_block is not None and not contains(d_block, call):
                continue
            full_decl = self._at('decl', decl)
            val_text = self._node_code(field(full_decl, 'value')).strip() if full_decl is not None else None
            candidates.append((d_span[0], d_span[1], val_text))

        if not candidates:
            return None, None, None, False
        candidates.sort(key=lambda item: item[0])
        decl_start, decl_end, init_text = candidates[-1]

        reassigned = False
        last_assign_rhs: str | None = None
        last_assign_start: int | None = None
        for write in self.rows.get('write', []):
            w_span = span(write)
            if not (decl_end <= w_span[0] < call_start):
                continue
            w_fn = self._nearest_fn(write)
            if owner_fn is not None and not self._same_fn(w_fn, owner_fn):
                continue
            lhs, rhs = _write_lhs_and_rhs(self._node_code(write))
            lhs_clean = _strip_parens(lhs)
            if lhs_clean == name or (
                (lhs_clean.startswith('{') or lhs_clean.startswith('['))
                and name in _extract_binding_names(lhs_clean)
            ):
                reassigned = True
                if lhs_clean == name and rhs is not None:
                    last_assign_rhs = rhs
                    last_assign_start = w_span[0]

        if init_text is None and last_assign_rhs is not None:
            return last_assign_rhs, last_assign_start, decl_end, True
        if reassigned and last_assign_rhs is not None:
            return last_assign_rhs, last_assign_start, decl_end, True
        return init_text, decl_start, decl_end, reassigned

    def _is_text_encoder_expr(self, expr: str, call: dict, owner_fn: dict | None, depth: int = 0) -> bool:
        if depth > 3:
            return False
        s = _strip_ts_cast(expr)
        if re.fullmatch(r'new\s+TextEncoder\s*\(\s*\)', s):
            if self._is_shadowed_in_scope('TextEncoder', call, allow_module_import=False):
                raise ValueError('TextEncoder global is shadowed')
            return True
        if IDENT_RE.match(s):
            init_text, _, _, reassigned = self._find_var_init(s, call, owner_fn)
            if init_text is not None and not reassigned:
                return self._is_text_encoder_expr(init_text, call, owner_fn, depth + 1)
        return False

    def _fixed_digest_info(self, expr: str, crypto_ns: set[str]) -> tuple[int, str | None] | None:
        """Return (byte_len_of_result, digest_encoding_or_None) for createHash/createHmac .digest(...)."""
        s = _strip_ts_cast(expr)
        m = re.match(
            r"""^(?:([A-Za-z_$][A-Za-z0-9_$]*)\.)?(createHash|createHmac)\s*\(\s*(['"])([^'"]+)\3""",
            s,
        )
        if not m:
            return None
        prefix, _, _, alg = m.groups()
        if prefix and prefix not in crypto_ns:
            return None
        raw_bytes = HASH_DIGEST_BYTES.get(alg.lower())
        if raw_bytes is None:
            return None
        dm = re.search(r'\.digest\s*\(([^)]*)\)\s*$', s)
        if not dm:
            return None
        digest_arg = dm.group(1).strip()
        if not digest_arg:
            return raw_bytes, None
        enc = _parse_str_literal(digest_arg)
        if enc is None:
            return None
        enc_low = enc.lower()
        if enc_low == 'hex':
            return raw_bytes * 2, 'hex'
        if enc_low == 'base64':
            return ((raw_bytes + 2) // 3) * 4, 'base64'
        if enc_low == 'base64url':
            return (raw_bytes * 4 + 2) // 3, 'base64url'
        return None

    def _resolve_digest_for_src(self, src: str, call: dict, owner_fn: dict | None, crypto_ns: set[str]) -> tuple[int, str | None] | None:
        info = self._fixed_digest_info(src, crypto_ns)
        if info is not None:
            return info
        if IDENT_RE.match(src):
            src_init, _, _, src_reassigned = self._find_var_init(src, call, owner_fn)
            if src_init is not None and not src_reassigned:
                return self._fixed_digest_info(src_init, crypto_ns)
        return None

    def _classify_buffer_expr(
        self,
        expr: str,
        call: dict,
        owner_fn: dict | None,
        crypto_ns: set[str],
        random_bytes_fns: set[str],
        depth: int = 0,
    ) -> dict:
        """Classify a timingSafeEqual operand."""
        s = _strip_ts_cast(expr)
        buf_name = s if IDENT_RE.match(s) else None
        base = {
            'kind': 'unknown',
            'expr': s,
            'buf_name': buf_name,
            'decl_start': None,
            'src_expr': None,
            'src_decl_start': None,
            'encoding': None,
            'fixed_len': None,
        }
        if depth > 4:
            return base

        # 1. Buffer.alloc(N) / Buffer.allocUnsafe(N) / Buffer.allocUnsafeSlow(N)
        m_alloc = re.match(r'^Buffer\.(?:alloc|allocUnsafe|allocUnsafeSlow)\s*(\([\s\S]*\))$', s)
        if m_alloc:
            if self._is_shadowed_in_scope('Buffer', call, allow_module_import=False):
                raise ValueError('Buffer global is shadowed')
            args = _split_top_level_args(m_alloc.group(1))
            if args:
                n = _parse_nonneg_int(args[0])
                if n is not None:
                    return {**base, 'kind': 'fixed-bytes', 'encoding': 'raw', 'fixed_len': n}
            return base

        # 2. new Uint8Array(N)
        m_u8 = re.match(r'^new\s+Uint8Array\s*(\([\s\S]*\))$', s)
        if m_u8:
            if self._is_shadowed_in_scope('Uint8Array', call, allow_module_import=False):
                raise ValueError('Uint8Array global is shadowed')
            args = _split_top_level_args(m_u8.group(1))
            if args and len(args) == 1:
                n = _parse_nonneg_int(args[0])
                if n is not None:
                    return {**base, 'kind': 'fixed-bytes', 'encoding': 'raw', 'fixed_len': n}
            return base

        # 3. crypto.randomBytes(N) / randomBytes(N)
        m_rb = re.match(r'^(?:([A-Za-z_$][A-Za-z0-9_$]*)\.)?([A-Za-z_$][A-Za-z0-9_$]*)\s*(\([\s\S]*\))$', s)
        if m_rb:
            rb_ns, rb_fn, rb_args_txt = m_rb.groups()
            is_node_rb = (
                (rb_ns is not None and rb_ns in crypto_ns and rb_fn == 'randomBytes')
                or (rb_ns is None and rb_fn in random_bytes_fns)
            )
            if is_node_rb:
                args = _split_top_level_args(rb_args_txt)
                if args and len(args) == 1:
                    n = _parse_nonneg_int(args[0])
                    if n is not None:
                        return {**base, 'kind': 'fixed-bytes', 'encoding': 'raw', 'fixed_len': n}

        # 4. Buffer.from(arg0[, encoding])
        m_buf = re.match(r'^Buffer\.from\s*(\([\s\S]*\))$', s)
        if m_buf:
            if self._is_shadowed_in_scope('Buffer', call, allow_module_import=False):
                raise ValueError('Buffer global is shadowed')
            args = _split_top_level_args(m_buf.group(1))
            if args and 1 <= len(args) <= 2:
                src = _strip_ts_cast(args[0])
                src_decl_start = None
                if IDENT_RE.match(src):
                    _, src_decl_start, _, _ = self._find_var_init(src, call, owner_fn)
                enc = 'utf8'
                if len(args) == 2:
                    parsed_enc = _parse_str_literal(args[1])
                    if parsed_enc is None:
                        return {**base, 'kind': 'var-buffer', 'src_expr': src, 'src_decl_start': src_decl_start, 'encoding': 'dynamic'}
                    enc = parsed_enc.lower()
                lit = _parse_str_literal(src)
                if lit is not None:
                    blen = _byte_len_for_encoding(lit, enc)
                    if blen is not None:
                        return {**base, 'kind': 'fixed-bytes', 'src_expr': src, 'src_decl_start': src_decl_start, 'encoding': enc, 'fixed_len': blen}
                dinfo = self._resolve_digest_for_src(src, call, owner_fn, crypto_ns)
                if dinfo is not None:
                    d_len, d_enc = dinfo
                    if d_enc is not None:
                        if enc in ('utf8', 'utf-8', 'ascii', 'latin1', 'binary'):
                            return {**base, 'kind': 'fixed-bytes', 'src_expr': src, 'src_decl_start': src_decl_start, 'encoding': enc, 'fixed_len': d_len}
                        if enc == d_enc:
                            # e.g. Buffer.from(createHash('sha256')...digest('hex'), 'hex') -> raw digest bytes
                            raw_len = d_len // 2 if d_enc == 'hex' else (d_len * 3) // 4
                            # Recompute exact raw_bytes from algorithm
                            raw_info = self._fixed_digest_raw_bytes(src, call, owner_fn, crypto_ns)
                            if raw_info is not None:
                                raw_len = raw_info
                            return {**base, 'kind': 'fixed-bytes', 'src_expr': src, 'src_decl_start': src_decl_start, 'encoding': enc, 'fixed_len': raw_len}
                if IDENT_RE.match(src):
                    src_init, _, _, src_reassigned = self._find_var_init(src, call, owner_fn)
                    if src_init is not None and not src_reassigned:
                        slit = _parse_str_literal(src_init)
                        if slit is not None:
                            blen = _byte_len_for_encoding(slit, enc)
                            if blen is not None:
                                return {**base, 'kind': 'fixed-bytes', 'src_expr': src, 'src_decl_start': src_decl_start, 'encoding': enc, 'fixed_len': blen}
                return {**base, 'kind': 'var-buffer', 'src_expr': src, 'src_decl_start': src_decl_start, 'encoding': enc}

        # 5. <encoder>.encode(arg0)
        m_enc = re.match(r'^([\s\S]+?)\.encode\s*(\([\s\S]*\))$', s)
        if m_enc:
            recv = m_enc.group(1).strip()
            args = _split_top_level_args(m_enc.group(2))
            if args and len(args) == 1 and self._is_text_encoder_expr(recv, call, owner_fn):
                src = _strip_ts_cast(args[0])
                src_decl_start = None
                if IDENT_RE.match(src):
                    _, src_decl_start, _, _ = self._find_var_init(src, call, owner_fn)
                lit = _parse_str_literal(src)
                if lit is not None:
                    return {**base, 'kind': 'fixed-bytes', 'src_expr': src, 'src_decl_start': src_decl_start, 'encoding': 'utf8', 'fixed_len': len(lit.encode('utf-8'))}
                dinfo = self._resolve_digest_for_src(src, call, owner_fn, crypto_ns)
                if dinfo is not None and dinfo[1] is not None:
                    return {**base, 'kind': 'fixed-bytes', 'src_expr': src, 'src_decl_start': src_decl_start, 'encoding': 'utf8', 'fixed_len': dinfo[0]}
                if IDENT_RE.match(src):
                    src_init, _, _, src_reassigned = self._find_var_init(src, call, owner_fn)
                    if src_init is not None and not src_reassigned:
                        slit = _parse_str_literal(src_init)
                        if slit is not None:
                            return {**base, 'kind': 'fixed-bytes', 'src_expr': src, 'src_decl_start': src_decl_start, 'encoding': 'utf8', 'fixed_len': len(slit.encode('utf-8'))}
                return {**base, 'kind': 'var-buffer', 'src_expr': src, 'src_decl_start': src_decl_start, 'encoding': 'utf8'}

        # 6. Direct fixed-size raw digest buffer: crypto.createHash('sha256')...digest()
        raw_dinfo = self._fixed_digest_info(s, crypto_ns)
        if raw_dinfo is not None and raw_dinfo[1] is None:
            return {**base, 'kind': 'fixed-bytes', 'encoding': 'raw', 'fixed_len': raw_dinfo[0]}

        # 7. Local const/let variable referencing a buffer expression
        if buf_name is not None:
            init_text, decl_start, _, _ = self._find_var_init(buf_name, call, owner_fn)
            if init_text is not None:
                inner = self._classify_buffer_expr(init_text, call, owner_fn, crypto_ns, random_bytes_fns, depth + 1)
                inner = dict(inner)
                inner['buf_name'] = buf_name
                inner['expr'] = s
                inner['decl_start'] = decl_start
                return inner
            if decl_start is not None:
                base['decl_start'] = decl_start

        return base

    def _fixed_digest_raw_bytes(self, src: str, call: dict, owner_fn: dict | None, crypto_ns: set[str]) -> int | None:
        expr = src
        if IDENT_RE.match(src):
            init_text, _, _, reassigned = self._find_var_init(src, call, owner_fn)
            if init_text is not None and not reassigned:
                expr = init_text
        s = _strip_ts_cast(expr)
        m = re.match(
            r"""^(?:([A-Za-z_$][A-Za-z0-9_$]*)\.)?(createHash|createHmac)\s*\(\s*(['"])([^'"]+)\3""",
            s,
        )
        if not m:
            return None
        prefix, _, _, alg = m.groups()
        if prefix and prefix not in crypto_ns:
            return None
        return HASH_DIGEST_BYTES.get(alg.lower())

    def _length_expr_targets(self, info: dict) -> set[str]:
        """Normalized expressions that measure the exact BYTE length of `info`."""
        targets: set[str] = set()
        if info['buf_name']:
            targets.add(f"{info['buf_name']}.length")
            targets.add(f"{info['buf_name']}.byteLength")
        norm_e = _norm_ws(info['expr'])
        targets.add(f"{norm_e}.length")
        targets.add(f"{norm_e}.byteLength")
        if info['src_expr']:
            norm_s = _norm_ws(info['src_expr'])
            enc = info['encoding']
            # Buffer.byteLength is only exact for utf8/ascii/latin1/binary/utf16le/ucs2
            # (NOT hex/base64/base64url, where malformed chars produce shorter decoded buffers).
            if enc in ('utf8', 'utf-8'):
                targets.add(f"Buffer.byteLength({norm_s})")
                targets.add(f"Buffer.byteLength({norm_s},'utf8')")
                targets.add(f'Buffer.byteLength({norm_s},"utf8")')
                targets.add(f"Buffer.byteLength({norm_s},'utf-8')")
                targets.add(f'Buffer.byteLength({norm_s},"utf-8")')
            elif enc in EXACT_BYTELENGTH_ENCODINGS:
                targets.add(f"Buffer.byteLength({norm_s},'{enc}')")
                targets.add(f'Buffer.byteLength({norm_s},"{enc}")')
        return targets

    def _condition_checks_byte_length(self, cond_text: str, info_a: dict, info_b: dict, want_equal: bool) -> bool:
        """Check whether `cond_text` soundly guarantees byte-length equality (or inequality when want_equal=False)."""
        c = _strip_parens(cond_text)
        if not c:
            return False

        # 1. Lowest precedence first: `||`
        or_parts = _split_top_level_logical(c, '||')
        if len(or_parts) > 1:
            if want_equal:
                return all(self._condition_checks_byte_length(p, info_a, info_b, True) for p in or_parts)
            return any(self._condition_checks_byte_length(p, info_a, info_b, False) for p in or_parts)

        # 2. Next precedence: `&&`
        and_parts = _split_top_level_logical(c, '&&')
        if len(and_parts) > 1:
            if want_equal:
                return any(self._condition_checks_byte_length(p, info_a, info_b, True) for p in and_parts)
            return all(self._condition_checks_byte_length(p, info_a, info_b, False) for p in and_parts)

        # 3. Unary negation `!(...)` (only when parens span the full negated expression)
        if c.startswith('!') and not c.startswith('!='):
            inner = c[1:].strip()
            if _is_single_paren_group(inner):
                return self._condition_checks_byte_length(inner, info_a, info_b, not want_equal)
            return False

        # 4. Atomic equality / inequality comparison
        m = re.fullmatch(r'(.+?)\s*(===|==|!==|!=)\s*(.+)', c)
        if not m:
            return False
        left, op, right = _norm_ws(m.group(1)), m.group(2), _norm_ws(m.group(3))
        is_eq = op in ('===', '==')
        if is_eq != want_equal:
            return False

        ta = self._length_expr_targets(info_a)
        tb = self._length_expr_targets(info_b)
        if (left in ta and right in tb) or (left in tb and right in ta):
            return True

        # Fixed-width encoding exception: both buffers use the SAME fixed-width encoding (latin1/ascii/binary/utf16le)
        if (
            info_a['src_expr']
            and info_b['src_expr']
            and info_a['encoding'] in FIXED_WIDTH_ENCODINGS
            and info_a['encoding'] == info_b['encoding']
        ):
            sa = f"{_norm_ws(info_a['src_expr'])}.length"
            sb = f"{_norm_ws(info_b['src_expr'])}.length"
            if (left == sa and right == sb) or (left == sb and right == sa):
                return True

        # Fixed-size known constant byte length on one side (e.g. sha256 = 32 bytes)
        if info_a['fixed_len'] is not None:
            const_s = str(info_a['fixed_len'])
            if (left in tb and right == const_s) or (right in tb and left == const_s):
                return True
        if info_b['fixed_len'] is not None:
            const_s = str(info_b['fixed_len'])
            if (left in ta and right == const_s) or (right in ta and left == const_s):
                return True
        return False

    def _condition_checks_string_length_only(self, cond_text: str, info_a: dict, info_b: dict) -> bool:
        """Detect UTF-16 string `.length` guard like Stripe's `if (a.length !== b.length)`."""
        if not (info_a['src_expr'] and info_b['src_expr']):
            return False
        sa = f"{_norm_ws(info_a['src_expr'])}.length"
        sb = f"{_norm_ws(info_b['src_expr'])}.length"
        c = _strip_parens(cond_text)
        m = re.fullmatch(r'(.+?)\s*(===|==|!==|!=)\s*(.+)', c)
        if not m:
            return False
        left, right = _norm_ws(m.group(1)), _norm_ws(m.group(3))
        return (left == sa and right == sb) or (left == sb and right == sa)

    def _guard_is_fresh_for_call(
        self,
        guard_start: int,
        call_start: int,
        owner_fn: dict | None,
        cond_text: str,
        info_a: dict,
        info_b: dict,
    ) -> bool:
        """Verify operands were not declared after the guard or mutated between guard and call."""
        norm_cond = _norm_ws(cond_text)
        for info in (info_a, info_b):
            bname = info['buf_name']
            if bname:
                if self._has_write_in_range(bname, guard_start, call_start, owner_fn):
                    return False
                if (
                    info['decl_start'] is not None
                    and info['decl_start'] >= guard_start
                    and (f'{bname}.length' in norm_cond or f'{bname}.byteLength' in norm_cond)
                ):
                    return False
            src = info['src_expr']
            if src:
                root = _root_ident(src)
                if root and self._has_write_in_range(root, guard_start, call_start, owner_fn):
                    return False
                if info['src_decl_start'] is not None and info['src_decl_start'] >= guard_start:
                    return False
        return True

    def _stmt_always_exits(self, stmt: dict) -> bool:
        """Return True if `stmt` unconditionally returns or throws (not break/continue/nested-if/caught-throw)."""
        def _is_direct_unconditional(exit_row: dict, container: dict, is_throw: bool) -> bool:
            c_span = span(container)
            if not self._same_fn(self._nearest_fn(exit_row), self._nearest_fn(container)):
                return False
            for role in ('if', 'for', 'for-in', 'while', 'do', 'switch'):
                for ctl in self._enclosing(role, exit_row):
                    if contains(container, ctl) and span(ctl) != c_span:
                        return False
            if is_throw:
                for tr in self._enclosing('try', exit_row):
                    if contains(container, tr) and span(tr) != c_span and contains(field(tr, 'body'), exit_row):
                        return False
            return True

        if self._at('ret', stmt) is not None or self._at('throw', stmt) is not None:
            return True
        block = self._at('block', stmt)
        if block is not None:
            for r in self._within('ret', block):
                if _is_direct_unconditional(r, block, is_throw=False):
                    return True
            for t in self._within('throw', block):
                if _is_direct_unconditional(t, block, is_throw=True):
                    return True
        return False

    def _preceding_if_dominates_call(self, if_node: dict, call: dict, owner_fn: dict | None) -> bool:
        """Return True only if `if_node` executes unconditionally on every path reaching `call`."""
        if_span = span(if_node)
        if if_span[1] > span(call)[0]:
            return False
        if not self._same_fn(self._nearest_fn(if_node), owner_fn):
            return False
        # Must share an enclosing block with `call` (if inside a block)
        if_block = self._nearest_block(if_node)
        if if_block is not None and not contains(if_block, call):
            return False
        # Must NOT be nested inside any intervening control statement (`if`/`else if`/loop/`switch`/`try`)
        # that does not also enclose `call`.
        for role in ('if', 'for', 'for-in', 'while', 'do', 'switch'):
            for ctl in self._enclosing(role, if_node):
                if span(ctl) == if_span:
                    continue
                if not contains(ctl, call):
                    return False
        for tr in self._enclosing('try-any', if_node):
            if not contains(tr, call):
                return False
            tr_with_catch = self._at('try', tr)
            if tr_with_catch is not None and contains(field(tr_with_catch, 'body'), if_node):
                if not contains(field(tr_with_catch, 'body'), call):
                    return False
        return True

    def _is_byte_length_guarded(self, call: dict, owner_fn: dict | None, info_a: dict, info_b: dict) -> tuple[bool, bool]:
        """Return (is_guarded, saw_string_length_guard_only)."""
        saw_str_guard = False
        call_start = span(call)[0]

        # 1. Short-circuit binary expressions enclosing call (`a.length === b.length && timingSafeEqual(a, b)`)
        for binary in self._enclosing('binary', call):
            if not self._same_fn(self._nearest_fn(binary), owner_fn):
                continue
            left = field(binary, 'left')
            right = field(binary, 'right')
            if not contains(right, call):
                continue
            op = self._code(span(left)[1], span(right)[0]).decode('utf-8', errors='replace').strip()
            cond = self._node_code(left)
            if op == '&&' and self._condition_checks_byte_length(cond, info_a, info_b, True):
                if self._guard_is_fresh_for_call(span(left)[0], call_start, owner_fn, cond, info_a, info_b):
                    return True, False
            if op == '||' and self._condition_checks_byte_length(cond, info_a, info_b, False):
                if self._guard_is_fresh_for_call(span(left)[0], call_start, owner_fn, cond, info_a, info_b):
                    return True, False
            if op in ('&&', '||') and self._condition_checks_string_length_only(cond, info_a, info_b):
                saw_str_guard = True

        # 2. Ternary expression enclosing call (`a.length === b.length ? timingSafeEqual(a, b) : false`)
        for tern in self._enclosing('ternary', call):
            if not self._same_fn(self._nearest_fn(tern), owner_fn):
                continue
            cond_node = field(tern, 'condition')
            cond = self._node_code(cond_node)
            if contains(field(tern, 'consequence'), call):
                if self._condition_checks_byte_length(cond, info_a, info_b, True):
                    if self._guard_is_fresh_for_call(span(cond_node)[0], call_start, owner_fn, cond, info_a, info_b):
                        return True, False
                if self._condition_checks_string_length_only(cond, info_a, info_b):
                    saw_str_guard = True
            elif contains(field(tern, 'alternative'), call):
                if self._condition_checks_byte_length(cond, info_a, info_b, False):
                    if self._guard_is_fresh_for_call(span(cond_node)[0], call_start, owner_fn, cond, info_a, info_b):
                        return True, False
                if self._condition_checks_string_length_only(cond, info_a, info_b):
                    saw_str_guard = True

        # 3. Enclosing `if (byteLenEq) { ... call ... }` or `if (byteLenNeq) ... else { ... call ... }`
        for if_node in self._enclosing('if', call):
            if not self._same_fn(self._nearest_fn(if_node), owner_fn):
                continue
            cond_node = field(if_node, 'condition')
            cond = self._node_code(cond_node)
            if contains(field(if_node, 'consequence'), call):
                if self._condition_checks_byte_length(cond, info_a, info_b, True):
                    if self._guard_is_fresh_for_call(span(cond_node)[0], call_start, owner_fn, cond, info_a, info_b):
                        return True, False
                if self._condition_checks_string_length_only(cond, info_a, info_b):
                    saw_str_guard = True
        for if_else in self._enclosing('if-else', call):
            if not self._same_fn(self._nearest_fn(if_else), owner_fn):
                continue
            cond_node = field(if_else, 'condition')
            cond = self._node_code(cond_node)
            if contains(field(if_else, 'alternative'), call):
                if self._condition_checks_byte_length(cond, info_a, info_b, False):
                    if self._guard_is_fresh_for_call(span(cond_node)[0], call_start, owner_fn, cond, info_a, info_b):
                        return True, False
                if self._condition_checks_string_length_only(cond, info_a, info_b):
                    saw_str_guard = True

        # 4. Preceding unconditional early-exit `if (byteLenNeq) return/throw`
        for if_node in self.rows.get('if', []):
            if not self._preceding_if_dominates_call(if_node, call, owner_fn):
                continue
            cond_node = field(if_node, 'condition')
            cond = self._node_code(cond_node)
            cons = field(if_node, 'consequence')
            if self._stmt_always_exits(cons):
                if self._condition_checks_byte_length(cond, info_a, info_b, False):
                    if self._guard_is_fresh_for_call(span(cond_node)[0], call_start, owner_fn, cond, info_a, info_b):
                        return True, False
                if self._condition_checks_string_length_only(cond, info_a, info_b):
                    saw_str_guard = True

        return False, saw_str_guard

    def findings(self) -> list[tuple[dict, dict]]:
        """Return [(call_row, verification_dict), ...]."""
        bindings = self._extract_crypto_bindings()
        results: list[tuple[dict, dict]] = []

        for call in self.rows.get('call', []):
            _check_deadline(self.deadline)
            func = field(call, 'function')
            func_text = self._node_code(func).strip()
            vis = self._visible_bindings_for_call(bindings, call)
            node_direct = vis['node_direct']
            node_ns = vis['node_ns']
            node_random_bytes = vis['node_random_bytes']
            unknown_direct = vis['unknown_direct']
            unknown_ns = vis['unknown_ns']
            own_decl_spans = vis['own_decl_spans']

            style: str | None = None
            root_sym: str | None = None
            inline_require = False

            if IDENT_RE.match(func_text):
                if func_text in node_direct:
                    style = 'direct'
                    root_sym = func_text
                elif func_text in unknown_direct:
                    raise ValueError('timingSafeEqual provider import is unverified')
                elif func_text == 'timingSafeEqual':
                    if self._is_locally_defined_function('timingSafeEqual', bindings):
                        continue
                    raise ValueError('timingSafeEqual provider import is unverified')
                else:
                    continue
            else:
                member = self._at('member', func)
                if member is None or self._node_code(field(member, 'property')).strip() != 'timingSafeEqual':
                    continue
                obj_node = field(member, 'object')
                obj_text = self._node_code(obj_node).strip()
                if obj_text in ('this', 'super'):
                    continue
                req_mod = self._extract_require_module(obj_node)
                if req_mod is not None:
                    if req_mod in NODE_CRYPTO_MODULES:
                        style = 'member'
                        root_sym = 'require'
                        inline_require = True
                    else:
                        raise ValueError(f'timingSafeEqual module {req_mod!r} is unverified')
                elif '.' in obj_text or '(' in obj_text:
                    # e.g. crypto.subtle.timingSafeEqual (WebCrypto) — outside Node crypto.timingSafeEqual scope
                    continue
                elif obj_text in node_ns:
                    style = 'member'
                    root_sym = obj_text
                elif obj_text in unknown_ns:
                    raise ValueError(f'timingSafeEqual module {obj_text!r} is unverified')
                else:
                    # Local helper object (e.g. `helper.timingSafeEqual(...)`) — stay quiet
                    continue

            # Recognized Node crypto.timingSafeEqual candidate — enforce dynamic/shadow/mutation invariants
            self._check_dynamic_environment()
            if inline_require:
                if self._is_shadowed_in_scope('require', call, allow_module_import=False):
                    raise ValueError("timingSafeEqual binding 'require' is shadowed in scope")
            elif root_sym:
                if self._is_shadowed_in_scope(
                    root_sym,
                    call,
                    allow_module_import=True,
                    allowed_decl_spans=own_decl_spans.get(root_sym),
                ):
                    raise ValueError(f'timingSafeEqual binding {root_sym!r} is shadowed in scope')
                src_ns = vis['destr_sources'].get(root_sym)
                if src_ns and self._is_shadowed_in_scope(
                    src_ns,
                    call,
                    allow_module_import=True,
                    allowed_decl_spans=own_decl_spans.get(src_ns),
                ):
                    raise ValueError(f'timingSafeEqual binding {src_ns!r} is shadowed in scope')
            if self._has_provider_or_builtin_mutation(node_direct | node_ns):
                raise ValueError('timingSafeEqual provider or Buffer/TextEncoder global is visibly modified')

            args = _split_top_level_args(self._node_code(field(call, 'arguments')))
            if not args or len(args) != 2:
                continue
            arg_a, arg_b = args
            if arg_a.startswith('...') or arg_b.startswith('...'):
                continue
            if _norm_ws(arg_a) == _norm_ws(arg_b):
                continue

            owner_fn = self._nearest_fn(call)
            if self._is_inside_same_fn_try_catch(call, owner_fn):
                continue

            info_a = self._classify_buffer_expr(arg_a, call, owner_fn, node_ns, node_random_bytes)
            info_b = self._classify_buffer_expr(arg_b, call, owner_fn, node_ns, node_random_bytes)

            if info_a['kind'] == 'fixed-bytes' and info_b['kind'] == 'fixed-bytes':
                if info_a['fixed_len'] == info_b['fixed_len']:
                    continue
                # Provably unequal constant byte lengths (e.g., sha256 vs sha512, or Buffer.from('abc') vs 'abcd')
            elif info_a['kind'] != 'var-buffer' and info_b['kind'] != 'var-buffer':
                # Opaque Buffer/Uint8Array parameters without local variable-length provenance stay quiet
                continue

            guarded, saw_str_guard = self._is_byte_length_guarded(call, owner_fn, info_a, info_b)
            if guarded:
                continue

            provider = 'node:crypto.timingSafeEqual' if style == 'member' else 'node:crypto#timingSafeEqual'
            verification = {
                'stage': 'node-timing-safe-equal-length',
                'provider': provider,
                'mechanism': 'unguarded-buffer-length-mismatch',
            }
            if saw_str_guard:
                verification['stringLengthGuardOnly'] = True
            results.append((call, verification))

        return results


def analyze_file(
    path: Path,
    language: str,
    ast_grep_cmd: list[str],
    document: dict,
    timeout: float,
    *,
    syntax_source: bytes | None = None,
) -> list[dict]:
    """Run bounded Node timingSafeEqual buffer-length verification on one file."""
    deadline = time.monotonic() + timeout
    target = checked_target(path)
    raw = target.read_bytes()
    if len(raw) > MAX_SOURCE:
        raise ValueError('timingSafeEqual source exceeds verification bound')
    parse_source = syntax_source if syntax_source is not None else raw
    if b'timingSafeEqual' not in parse_source:
        return []

    rows = _query_ast(parse_source, language, ast_grep_cmd, deadline)
    proof = TimingSafeEqualProof(target, parse_source, rows, deadline)
    found = proof.findings()
    if target.read_bytes() != raw:
        raise ValueError('timingSafeEqual source changed during verification')
    _check_deadline(deadline)

    promoted = []
    for call, verification in found:
        entry = materialize(call)
        entry['file'] = str(target)
        entry['ruleId'] = document['id']
        entry['severity'] = 'error'
        entry['message'] = document.get('founderImpact', 'Unguarded crypto.timingSafeEqual length mismatch')
        entry['verification'] = verification
        promoted.append(entry)
    return promoted


def diagnostic_rule(document: dict, verification: dict) -> dict:
    result = dict(document)
    result['founderImpact'] = (
        'A malformed or attacker-supplied signature of a different byte length '
        'throws RangeError (ERR_CRYPTO_TIMING_SAFE_EQUAL_LENGTH), turning '
        'authentication or webhook verification into a 500 error or process crash.'
    )
    if verification.get('stringLengthGuardOnly'):
        result['causalWhy'] = (
            'crypto.timingSafeEqual() throws RangeError unless both buffers have '
            'the exact same byte length. Comparing JS string .length only checks '
            'UTF-16 code units, so non-ASCII characters (or malformed hex/base64) '
            'produce different encoded byte lengths and crash timingSafeEqual.'
        )
    else:
        result['causalWhy'] = (
            'crypto.timingSafeEqual() throws RangeError (ERR_CRYPTO_TIMING_SAFE_EQUAL_LENGTH) '
            'whenever the two input buffers differ in byte length. Encoded inputs '
            'from Buffer.from(...) or TextEncoder.encode(...) can differ in byte '
            'length without an explicit byte-length guard or enclosing try/catch.'
        )
    result['prescribedFix'] = {
        'guidance': (
            'Check byte-length equality on the encoded buffers '
            '(e.g., `if (aBuf.byteLength !== bBuf.byteLength) return false;` or '\
            '`aBuf.length === bBuf.length && crypto.timingSafeEqual(aBuf, bBuf)`) '
            'before calling crypto.timingSafeEqual, or handle RangeError cleanly. '
            'Do not rely on JS string `.length` for UTF-8, hex, or base64 inputs. '
            'Preserve fail-closed return values and error contracts. '
            'No automatic replacement is supplied.'
        )
    }
    return result
