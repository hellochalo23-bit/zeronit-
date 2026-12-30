"""Constructor evidence for LOGIC-4's conditional live mapping view candidates.

This module reads Python syntax and one reviewed compatibility provider. It never
imports scanned code. Existing direct-loop findings do not enter this proof.
"""
import ast
from hashlib import sha256
from pathlib import Path
import time
import warnings

from .filesystem_boundary import checked_target
from .ownership_limits import MAX_SOURCE

RULE = 'logic-4-python'
# Requests PR2737 parent and repair use this identical Python 2/3 provider.
# Its Python 3 branch imports collections.OrderedDict without rebinding it.
REQUESTS_COMPAT = '86aec2287a3290db3ccb328f00988e9074093e8369f40f3d32e7d37619429e26'


def _name(node, name):
    return isinstance(node, ast.Name) and node.id == name


def _keys_shape(loop):
    """Recheck the exact native keys candidate against Python's parsed tree."""
    if not (isinstance(loop.target, ast.Name) and isinstance(loop.iter, ast.Call)
            and isinstance(loop.iter.func, ast.Attribute)
            and isinstance(loop.iter.func.value, ast.Name)):
        return False
    key, collection = loop.target.id, loop.iter.func.value.id
    expected = ast.parse(
        f'for {key} in {collection}.keys():\n'
        f'    if {collection}[{key}] is None:\n'
        f'        del {collection}[{key}]\n').body[0]
    return ast.dump(loop) == ast.dump(expected)


def _scope_nodes(scope):
    """Walk a scope without attributing sibling function/class bindings to it."""
    pending = list(scope.body)
    while pending:
        node = pending.pop()
        yield node
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            pending.extend(ast.iter_child_nodes(node))


def _bindings(scope, name):
    result = []
    for node in _scope_nodes(scope):
        if isinstance(node, ast.Name) and node.id == name and isinstance(node.ctx, (ast.Store, ast.Del)):
            result.append(node)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == name:
            result.append(node)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            result.extend(node for alias in node.names if (alias.asname or alias.name.split('.')[0]) == name)
        elif isinstance(node, ast.ExceptHandler) and node.name == name:
            result.append(node)
    return result


class MappingProof:
    def __init__(self, path, source, deadline):
        self.path, self.source, self.deadline = path, source, deadline
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', SyntaxWarning)
            self.tree = ast.parse(source)
        self.parents = {child: node for node in ast.walk(self.tree) for child in ast.iter_child_nodes(node)}
        self.providers = {}

    def constructor(self, expression, function):
        if not isinstance(expression, ast.Name):
            raise ValueError('unsupported mapping constructor expression')
        name = expression.id
        enclosing = self.parents.get(function)
        while enclosing is not None:
            if isinstance(enclosing, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                arguments = getattr(enclosing, 'args', None)
                parameters = {a.arg for a in ast.walk(arguments) if isinstance(a, ast.arg)} if arguments else set()
                if name in parameters or _bindings(enclosing, name):
                    raise ValueError('mapping constructor has an enclosing lexical binding')
            enclosing = self.parents.get(enclosing)
        if any(isinstance(n, ast.ImportFrom) and any(a.name == '*' for a in n.names)
               or isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ('exec', 'eval')
               for n in _scope_nodes(self.tree)):
            raise ValueError('dynamic module constructor environment')
        local = _bindings(function, name) if function is not self.tree else []
        parameters = {a.arg for a in (*function.args.posonlyargs, *function.args.args, *function.args.kwonlyargs)} if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)) else set()
        if name in parameters or local:
            raise ValueError('mapping constructor is locally shadowed')
        bindings = _bindings(self.tree, name)
        if name == 'dict' and not bindings:
            return 'builtins.dict'
        if len(bindings) == 1 and isinstance(bindings[0], ast.ClassDef):
            # A locally defined custom provider is outside this built-in rule.
            return None
        if len(bindings) != 1 or not isinstance(bindings[0], ast.ImportFrom):
            raise ValueError('mapping constructor binding is unverified')
        imported = bindings[0]
        alias = next(a for a in imported.names if (a.asname or a.name) == name)
        if alias.name != 'OrderedDict':
            raise ValueError('mapping constructor provider is unsupported')
        if imported.level == 0 and imported.module == 'collections' and imported in self.tree.body:
            return 'collections.OrderedDict'
        if imported.level == 1 and imported.module == 'compat' and imported in self.tree.body:
            provider = checked_target(self.path.parent / 'compat.py')
            if provider.parent != self.path.parent or provider.is_symlink():
                raise ValueError('mapping compatibility provider escapes its directory')
            if provider.stat().st_size > MAX_SOURCE:
                raise ValueError('mapping compatibility provider exceeds verification bound')
            raw = provider.read_bytes()
            if sha256(raw).hexdigest() != REQUESTS_COMPAT:
                raise ValueError('mapping compatibility provider content is unverified')
            self.providers[provider] = raw
            return 'collections.OrderedDict (reviewed Python 3 compatibility export)'
        raise ValueError('mapping constructor import is unverified')

    def prove(self, loop):
        owners = [n for n in ast.walk(self.tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and loop in n.body]
        owner = owners[0] if len(owners) == 1 else self.tree if loop in self.tree.body else None
        if owner is None:
            raise ValueError('mapping loop is not a direct scope statement')
        collection = loop.iter.func.value.id
        stores = _bindings(owner, collection)
        assignments = [n for n in owner.body if isinstance(n, ast.Assign) and len(n.targets) == 1 and _name(n.targets[0], collection) and n.lineno < loop.lineno]
        if len(stores) != 1 or len(assignments) != 1:
            raise ValueError('mapping collection has ambiguous or rebound identity')
        value = assignments[0].value
        # Calls between construction and iteration can mutate contents, as in
        # Requests.update(), but rebinding/escaping the constructor is not safe.
        if any(isinstance(n, (ast.Global, ast.Nonlocal)) or isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ('eval', 'exec', 'globals', 'locals', 'setattr') for n in _scope_nodes(owner)):
            raise ValueError('dynamic mapping binding environment')
        updates = []
        for node in _scope_nodes(owner):
            if not isinstance(node, ast.Name) or node.id != collection or not isinstance(node.ctx, ast.Load) or node.lineno >= loop.lineno:
                continue
            parent = self.parents[node]
            call = self.parents.get(parent)
            if not isinstance(parent, ast.Attribute) or parent.attr != 'update' or not isinstance(call, ast.Call) or call.func is not parent:
                raise ValueError('mapping collection escapes before iteration')
            updates.append(call)
        if isinstance(value, ast.Dict):
            if updates:
                raise ValueError('literal mapping is updated before iteration')
            if all(key is not None and isinstance(item, ast.Constant) and item.value is not None for key, item in zip(value.keys, value.values)):
                return None
            return 'builtins.dict literal'
        if not isinstance(value, ast.Call) or not isinstance(value.func, ast.Name):
            raise ValueError('mapping collection constructor is unverified')
        constructor = value.func
        if isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = [*owner.args.posonlyargs, *owner.args.args]
            defaults = dict(zip((a.arg for a in args[-len(owner.args.defaults):]), owner.args.defaults)) if owner.args.defaults else {}
            if constructor.id in defaults:
                if _bindings(owner, constructor.id):
                    raise ValueError('default mapping constructor is rebound')
                if any(isinstance(n, ast.Name) and n.id == constructor.id and n is not value.func for n in _scope_nodes(owner)):
                    raise ValueError('default mapping constructor escapes or controls execution')
                constructor = defaults[constructor.id]
        if isinstance(constructor, ast.Name):
            for scope in (self.tree, owner):
                if any(isinstance(n, ast.Attribute) and isinstance(n.ctx, (ast.Store, ast.Del)) and _name(n.value, constructor.id) for n in _scope_nodes(scope)):
                    raise ValueError('mapping constructor is visibly modified')
        provider = self.constructor(constructor, owner)
        if provider and not updates and not value.args and all(k.arg is not None and isinstance(k.value, ast.Constant) and k.value.value is not None for k in value.keywords):
            return None
        return provider

    def verify(self):
        if self.path.read_bytes() != self.source:
            raise ValueError('mapping source changed during verification')
        if any(path.read_bytes() != raw for path, raw in self.providers.items()):
            raise ValueError('mapping provider changed during verification')
        if time.monotonic() >= self.deadline:
            raise TimeoutError('mapping verification deadline exceeded')


def filter_candidates(matches, timeout):
    """Filter added view candidates; retain independent findings on error."""
    deadline = time.monotonic() + timeout
    proofs, result, errors = {}, [], []
    for match in matches:
        metadata = match.get('metaVariables', {}).get('single', {})
        keys_view = 'KEY_VIEW' in metadata
        if match.get('ruleId') != RULE or not ('VALUE' in metadata or keys_view):
            result.append(match)
            continue
        try:
            if time.monotonic() >= deadline:
                raise TimeoutError('mapping verification deadline exceeded')
            path = checked_target(Path(match['file']))
            if path not in proofs:
                source = path.read_bytes()
                if len(source) > MAX_SOURCE:
                    raise ValueError('mapping source exceeds verification bound')
                proofs[path] = MappingProof(path, source, deadline)
            proof = proofs[path]
            offsets = match['range']['byteOffset']
            if proof.source[offsets['start']:offsets['end']].decode('utf8') != match['text']:
                raise ValueError('mapping candidate changed after native matching')
            line = match['range']['start']['line'] + 1
            loops = [n for n in ast.walk(proof.tree) if isinstance(n, ast.For) and n.lineno == line]
            if len(loops) != 1:
                raise ValueError('mapping candidate syntax does not identify one loop')
            if keys_view and not _keys_shape(loops[0]):
                raise ValueError('mapping keys candidate shape is unverified')
            provider = proof.prove(loops[0])
            proof.verify()
            if provider is not None:
                match['verification'] = {'stage': 'python-live-mapping-view', 'provider': provider,
                                         'mechanism': ('conditional-keys-view-deletion' if keys_view
                                                       else 'conditional-items-view-deletion')}
                result.append(match)
        except (OSError, ValueError, SyntaxError, TimeoutError) as error:
            errors.append(f"{match['file']}:{match['range']['start']['line'] + 1}: {error}")
    return result, errors


def diagnostic_rule(document, verification):
    result = dict(document)
    view = 'keys' if verification.get('mechanism') == 'conditional-keys-view-deletion' else 'items'
    result['prescribedFix'] = {'guidance': (
        'Collect the keys to remove before deleting, or iterate over an explicit '
        f'snapshot of the mapping {view}. Preserve the mapping type, ordering, '
        'case-insensitive behavior and None-removal contract. No automatic replacement is supplied.')}
    return result
