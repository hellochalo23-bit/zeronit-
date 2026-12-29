"""One bounded recursive Node directory producer, inside a verified ZIP operation."""
import ast

from .ownership_syntax import span, field
from .provider_identity import ProviderUnverified

# Native structural matching preserves repeated identifiers and the relative-name
# expression. Gaps admit comments; exact body counts reject extra executable
# statements. Lexical bindings and genuine imports are separately proved below.
DIRECTORY_PATTERN = """const $WALK = async ($DIR: string, $RELATIVE: string) => {
  $$$PRELUDE
  const $ENTRIES = await $FS.promises.readdir($DIR, { withFileTypes: true });
  $$$BEFORE_LOOP
  for (const $ENTRY of $ENTRIES) {
    $$$LOOP_PREFIX
    const $ABSOLUTE = $PATH.join($DIR, $ENTRY.name);
    $$$AFTER_ABSOLUTE
    const $METADATA = $RELATIVE ? `${$RELATIVE}/${$ENTRY.name}` : $ENTRY.name;
    $$$BEFORE_BRANCH
    if ($ENTRY.isDirectory())
      await $WALK($ABSOLUTE, $METADATA);
    else if ($ENTRY.isFile())
      $ZIP.addFile($ABSOLUTE, $METADATA);
    $$$LOOP_SUFFIX
  }
  $$$EPILOGUE
};"""

DIRECTORY_RULES = (
    ('archive-walk', {'pattern': DIRECTORY_PATTERN}),
    ('walk-loop', {'all': [{'kind': 'for_in_statement'},
                          {'pattern': 'for (const $ENTRY of $ENTRIES) { $$$STATEMENTS }'},
                          {'inside': {'pattern': DIRECTORY_PATTERN, 'stopBy': 'end'}},
                          {'has': {'field': 'body', 'pattern': '$BODY'}}]}),
)


def _unverified():
    raise ProviderUnverified('provider directory lifetime unverified: walker binding, body or Node API is not proved')


def directory_operation(proof, observation, context):
    block, statements, inputs, transfer = context
    matches = [row for row in proof.within('archive-walk', block)
               if len(statements) == 7 and span(row) == span(statements[3])]
    if not matches:
        return None
    if len(matches) != 1 or len(inputs) != 1:
        _unverified()
    row = matches[0]
    keys = ('WALK', 'DIR', 'RELATIVE', 'ENTRIES', 'ENTRY', 'ABSOLUTE', 'METADATA', 'ZIP', 'FS', 'PATH')
    names = {key: proof.identifier(field(row, key)) for key in keys}
    if (not all(names.values()) or len(set(names.values()) | {transfer}) != len(keys) + 1
            or names['ZIP'] != observation['name']):
        _unverified()
    functions = proof.enclosing('fn', row)
    owner = min(functions, key=lambda f: span(f)[1] - span(f)[0])
    if (not proof.module_level(owner)
            or proof.code(span(owner)[0], span(field(owner, 'name'))[0]).split() != [b'async', b'function']):
        _unverified()
    for modules, export, key in [(('node:fs', 'fs'), 'createWriteStream', 'FS'),
                                 (('node:path', 'path'), 'join', 'PATH')]:
        _, namespaces = proof.imports(modules, export)
        if names[key] not in namespaces or not proof.callable_uses(set(), {names[key]}):
            _unverified()
    declarations = proof.within('decl', row)
    if len(declarations) != 4:
        _unverified()
    for key in ('WALK', 'ENTRIES', 'ABSOLUTE', 'METADATA'):
        declarations_named = [d for d in declarations if proof.identifier(field(d, 'name')) == names[key]]
        if len(declarations_named) != 1:
            _unverified()
        if not any(proof.code(span(c)[0], span(declarations_named[0])[0]).strip() == b'const'
                   for c in proof.enclosing('const', declarations_named[0])):
            _unverified()
        bindings = [(role, position) for role, position in proof.bindings(names[key])
                    if span(block)[0] <= position[0] and position[1] <= span(block)[1]]
        if bindings != [('decl', span(declarations_named[0]))]:
            _unverified()
    for key in ('DIR', 'RELATIVE'):
        parameters = [p for p in proof.within('param', row)
                      if proof.identifier(field(p, 'pattern')) == names[key]]
        if len(parameters) != 1:
            _unverified()
        bindings = [(role, position) for role, position in proof.bindings(names[key])
                    if span(block)[0] <= position[0] and position[1] <= span(block)[1]]
        if bindings != [('param', span(parameters[0]))]:
            _unverified()
    if any(span(block)[0] <= position[0] and position[1] <= span(block)[1]
           for _, position in proof.bindings(names['ENTRY'])):
        _unverified()
    walker = next(d for d in declarations if proof.identifier(field(d, 'name')) == names['WALK'])
    callback = proof.at('lambda', field(walker, 'value'))
    loops = proof.within('walk-loop', row)
    if (callback is None or len(loops) != 1
            or len(proof.statements(field(callback, 'body')) or []) != 2
            or len(proof.statements(field(loops[0], 'body')) or []) != 3):
        _unverified()
    directory_parameter = next(p for p in proof.within('param', row)
                               if proof.identifier(field(p, 'pattern')) == names['DIR'])
    if b''.join(proof.code(span(callback)[0], span(field(directory_parameter, 'pattern'))[0]).split()) != b'async(':
        _unverified()
    invoke = proof.call_statement(statements[4])
    if invoke is None or proof.identifier(field(invoke, 'function')) != names['WALK']:
        _unverified()
    if proof.code(span(statements[4])[0], span(invoke)[0]).strip() != b'await':
        _unverified()
    args = proof.args(invoke)
    if args is None or len(args) != 2 or not proof.string_path(args[0]):
        _unverified()
    try:
        initial_relative = ast.literal_eval(args[1]['text'])
    except (ValueError, SyntaxError):
        _unverified()
    if initial_relative != '':
        _unverified()
    return inputs[0], {'operation': 'recursive-directory-await',
                       'additionalFailurePaths': ['walk-failure-with-open-output', 'unobserved-transfer-during-walk'],
                       'walkerLine': row['range']['start']['line'] + 1}
