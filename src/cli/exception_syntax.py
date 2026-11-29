"""Single-file syntax adapters. TypeScript is parsed by the installed ast-grep CLI."""
from __future__ import annotations

import ast
import json
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from .resource_budget import run_native


@dataclass(eq=False)
class Node:
    kind: str
    text: str
    start: int
    end: int
    children: list['Node'] = field(default_factory=list)
    parent: 'Node | None' = None
    data: dict = field(default_factory=dict)

    def child(self, kind):
        return next((n for n in self.children if n.kind == kind), None)

    def walk(self, stop_functions=False):
        pending=list(reversed(self.children))
        while pending:
            node=pending.pop()
            yield node
            if not (stop_functions and node.kind in FUNCTIONS):
                pending.extend(reversed(node.children))


FUNCTIONS = {'function_declaration', 'function_expression', 'arrow_function', 'method_definition'}
KINDS = [
    'program', 'export_statement', 'class_declaration', 'class_heritage', 'extends_clause',
    'class_body', 'public_field_definition', *sorted(FUNCTIONS),
    'statement_block', 'lexical_declaration', 'variable_declaration', 'variable_declarator',
    'expression_statement', 'try_statement', 'catch_clause', 'finally_clause',
    'throw_statement', 'return_statement', 'break_statement', 'continue_statement',
    'for_statement', 'for_in_statement', 'while_statement', 'do_statement', 'switch_statement',
    'if_statement', 'call_expression', 'await_expression', 'import_statement', 'import_clause',
    'named_imports', 'namespace_import', 'import_specifier', 'identifier', 'type_identifier', 'property_identifier',
    'arguments', 'member_expression', 'assignment_expression', 'update_expression',
    'string', 'number', 'true', 'false', 'null', 'new_expression', 'formal_parameters',
    'required_parameter', 'parenthesized_expression',
    'ERROR',
]


def typescript_tree(source: str, command: list[str], candidate_rule: dict, timeout: float, *, _probe=False, _deadline=None):
    if _deadline is None:_deadline=time.perf_counter()+timeout
    if candidate_rule is not None and not _probe:
        # Most finally/release files contain no supported pool checkout. Do not
        # materialize thousands of overlapping syntax nodes for those files.
        root, candidates = typescript_tree(source, command, candidate_rule, timeout, _probe=True,_deadline=_deadline)
        if not candidates:
            return root, candidates
    queries = [dict(id='syntax-' + kind, language='typescript', severity='hint', rule={'kind': kind})
               for kind in (['ERROR'] if _probe else KINDS)]
    if candidate_rule is not None:
        queries.append(dict(id='leak-1-connection-pool-candidate-typescript', language='typescript',
                            severity='hint', rule=candidate_rule))
    async_patterns = [
        {'pattern': 'async function $NAME($$$P) { $$$BODY }'},
        {'pattern': 'async function $NAME($$$P): $TYPE { $$$BODY }'},
        {'pattern': 'async ($$$P) => $BODY'},
        {'pattern': 'async ($$$P): $TYPE => $BODY'},
        {'pattern': {'selector': 'method_definition', 'context': 'class E { async $NAME($$$P) { $$$BODY } }'}},
        {'pattern': {'selector': 'method_definition', 'context': 'class E { async $NAME($$$P): $TYPE { $$$BODY } }'}},
    ]
    if not _probe:
        queries.append(dict(id='async-function', language='typescript', severity='hint', rule={'any': async_patterns}))
    rule_file = tempfile.NamedTemporaryFile(mode='w', suffix='.yml', delete=False, encoding='utf-8')
    rule_path = Path(rule_file.name)
    output = tempfile.TemporaryFile()
    try:
        with rule_file:
            yaml.safe_dump_all(queries, rule_file)
        # Close the file before ast-grep opens it on Windows. --rule accepts
        # multiple YAML documents with stdin, unlike a project config.
        process = run_native(command + ['scan', '--rule', str(rule_path),
                                            '--stdin', '--json=stream', '--threads', '1'],
                                 input=source.encode('utf8'), stdout=output,
                                 stderr=subprocess.PIPE, timeout=max(.001,_deadline-time.perf_counter()))
    except BaseException:
        output.close()
        raise
    finally:
        rule_path.unlink(missing_ok=True)
    if process.returncode not in (0, 1):
        output.close()
        raise RuntimeError('Class B syntax query failed: ' + process.stderr.decode('utf8', 'replace').strip())
    nodes, candidates, async_ranges = [], [], set()
    with output:
        if output.tell()>2_000_000:
            raise ValueError('Class B syntax output byte budget exceeded; analysis incomplete')
        output.seek(0)
        for line in output:
            match = json.loads(line)
            if match['ruleId'] == 'async-function':
                offset = match['range']['byteOffset']
                async_ranges.add((offset['start'], offset['end']))
                continue
            if match['ruleId'].startswith('leak-1-connection-pool-candidate-'):
                candidates.append(match)
                continue
            kind = match['ruleId'][len('syntax-'):]
            if kind == 'ERROR':
                raise ValueError('Class B cannot analyze TypeScript containing syntax errors')
            offset = match['range']['byteOffset']
            nodes.append(Node(kind, match['text'], offset['start'], offset['end']))
    for node in nodes:
        node.data['async'] = (node.start, node.end) in async_ranges
    # Equal spans occur for program/function and expression wrappers. Preserve that
    # explicit outer-before-inner order instead of treating text as a parser.
    order = {kind: i for i, kind in enumerate(KINDS)}
    nodes.sort(key=lambda n: (n.start, -n.end, order[n.kind]))
    stack = []
    for node in nodes:
        while stack and not (stack[-1].start <= node.start and node.end <= stack[-1].end):
            stack.pop()
        if stack:
            node.parent = stack[-1]
            node.parent.children.append(node)
        stack.append(node)
    root = next((n for n in nodes if n.kind == 'program'), Node('program', source, 0, len(source.encode('utf8'))))
    return root, candidates


def python_tree(source: str):
    parsed = ast.parse(source)
    raw = source.encode('utf8')
    lines = raw.splitlines(keepends=True)
    offsets = [0]
    for line in lines:
        offsets.append(offsets[-1] + len(line))

    def convert(value):
        if isinstance(value, ast.Module):
            start, end = 0, len(raw)
        else:
            start = offsets[getattr(value, 'lineno', 1) - 1] + getattr(value, 'col_offset', 0)
            end = offsets[getattr(value, 'end_lineno', 1) - 1] + getattr(value, 'end_col_offset', 0)
        kind = {ast.Module: 'program', ast.FunctionDef: 'function_declaration',
                ast.AsyncFunctionDef: 'function_declaration', ast.ClassDef: 'class_declaration',
                ast.Try: 'try_statement', ast.Raise: 'throw_statement', ast.Return: 'return_statement',
                ast.Expr: 'expression_statement', ast.Call: 'call_expression', ast.Await: 'await_expression',
                ast.If: 'if_statement', ast.Assign: 'assignment_expression', ast.AnnAssign: 'assignment_expression',
                ast.Name: 'identifier', ast.Attribute: 'member_expression'}.get(type(value), type(value).__name__)
        node = Node(kind, raw[start:end].decode('utf8'), start, end, data={'ast': value})
        for child in ast.iter_child_nodes(value):
            if hasattr(child, 'lineno'):
                item = convert(child)
                item.parent = node
                node.children.append(item)
        return node
    return convert(parsed)


def enclosing(node, kinds):
    current = node.parent
    while current:
        if current.kind in kinds:
            return current
        current = current.parent
    return None


def dependency_path(path, *, resolved=None):
    """Reject both explicit dependency paths and aliases into them."""
    if any(part.casefold() == 'node_modules' for part in path.parts):
        return True
    return any(part.casefold() == 'node_modules' for part in (resolved or path.resolve()).parts)


def expression_name(node):
    if node is None:
        return None
    value = node.data.get('ast')
    if isinstance(value, ast.Name):
        return value.id
    if isinstance(value, ast.Attribute):
        parent = next((n for n in node.children if n.data.get('ast') is value.value), None)
        base = expression_name(parent)
        return base + '.' + value.attr if base else None
    if node.kind in ('identifier', 'property_identifier'):
        return node.text
    if node.kind == 'member_expression':
        if node.child('call_expression'):
            return None  # A fluent call is not a statically named receiver.
        if not node.child('member_expression') and node.text.startswith(('this.', 'this?.')):
            prop = next((n for n in reversed(node.children) if n.kind == 'property_identifier'), None)
            if prop:
                return 'this.' + prop.text
        parts = [expression_name(n) for n in node.children if n.kind in
                 ('identifier', 'property_identifier', 'member_expression')]
        return '.'.join(parts) if parts and all(parts) else None
    return None


def callee(node):
    value = node.data.get('ast')
    if isinstance(value, ast.Call):
        return expression_name(next((n for n in node.children if n.data.get('ast') is value.func), None))
    if node.kind == 'call_expression':
        return expression_name(next((n for n in node.children if n.kind != 'arguments'), None))
    return None
