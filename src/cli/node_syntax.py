"""Shared bounded Node import, binding and string-path syntax proof."""
import ast

from .ownership_syntax import OwnershipSyntax, span, field, contains


class NodeSyntax(OwnershipSyntax):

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
