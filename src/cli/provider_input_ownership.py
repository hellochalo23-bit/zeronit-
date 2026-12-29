"""Finite archive operations whose verified provider hides uncancelled file inputs."""
import ast
from pathlib import Path
import time

from .ownership_syntax import span, field
from .ownership_limits import MAX_SOURCE
from .ownership_transport import materialize
from .provider_identity import establish, ProviderUnverified
from .provider_ownership import query_provider


def _unverified():
    raise ProviderUnverified('provider input lifetime unverified: operation is not a supported flat or recursive directory ownership shape')


def operation_context(proof, observation):
    """Prove shared setup and transfer ownership around the complete producer."""
    block = proof.index('block').first[observation['scope_span']]
    constructor = proof.index('new').first[observation['constructor_span']]
    pipeline = proof.index('call').first[observation['pipeline_span']]
    inputs = [proof.index('call').first[p] for p in observation['input_spans']]
    functions = proof.enclosing('fn', constructor)
    if not functions or span(field(min(functions, key=lambda r: span(r)[1] - span(r)[0]), 'body')) != span(block):
        _unverified()
    statements = proof.statements(block)
    if statements is None or len(statements) < 6:
        _unverified()
    declarations = proof.within('decl', statements[0])
    if (len(declarations) != 1 or not proof.at('const', statements[0])
            or span(field(declarations[0], 'value')) != span(constructor)):
        _unverified()
    declarations = proof.within('decl', statements[1])
    if (len(declarations) != 1 or not proof.at('const', statements[1])
            or span(field(declarations[0], 'value')) != span(pipeline)):
        _unverified()
    transfer = proof.identifier(field(declarations[0], 'name'))
    if not transfer or transfer == observation['name']:
        _unverified()
    bindings = [binding for binding in proof.bindings(transfer)
                if span(block)[0] <= binding[1][0] and binding[1][1] <= span(block)[1]]
    if bindings != [('decl', span(declarations[0]))]:
        _unverified()
    handler = proof.call_statement(statements[2])
    if handler is None or proof.source_error_bridge(handler, observation['name']) is None:
        _unverified()
    end = proof.call_statement(statements[-2])
    if end is None or proof.member(end) != (observation['name'], 'end') or proof.args(end) != []:
        _unverified()
    tail = statements[-1]
    identifiers = proof.within('id', tail)
    if len(identifiers) != 1 or identifiers[0]['text'] != transfer:
        _unverified()
    identifier = identifiers[0]
    if (proof.code(span(tail)[0], span(identifier)[0]).strip() != b'await'
            or proof.code(span(identifier)[1], span(tail)[1]).strip() not in (b'', b';')):
        _unverified()
    uses = [r for r in proof.within('id', block) if r['text'] == transfer]
    if {span(r) for r in uses} != {span(field(declarations[0], 'name')), span(identifier)}:
        _unverified()
    return block, statements, inputs, transfer


def finite_operation(proof, context):
    block, statements, inputs, transfer = context
    if len(statements) != len(inputs) + 5:
        _unverified()
    for statement, operation in zip(statements[3:-2], inputs):
        call = proof.call_statement(statement)
        if call is None or span(call) != span(operation):
            _unverified()
        try:
            entry = ast.literal_eval(proof.args(call)[1]['text'])
        except (ValueError, SyntaxError):
            _unverified()
        if not isinstance(entry, str):
            _unverified()
    return inputs[0], {'operation': 'finite-flat-await'}


def diagnostic_rule(document, verification):
    result = dict(document)
    result['founderImpact'] = 'Repeated failed archive writes can retain open file handles in a continuing worker.'
    result['causalWhy'] = (
        f"Verified yazl {verification['version']} addFile at line {verification['inputLines'][0]} "
        'creates a private file reader outside the output pipeline. If a destination write fails while '
        'a sufficiently large input is active, pipeline destroys its participating streams but does not '
        'cancel that hidden reader. A regular provider error handler does not supply this cancellation.'
    )
    result['prescribedFix'] = {'guidance': (
        'Use a provider-aware operation with caller-owned lazy file inputs.\n'
        'Handle provider/input errors, destroy every owned input on failed transfer, and await descriptor closure.\n'
        'Preserve entry names, file metadata, archive content and error propagation.\n'
        'This diagnostic supplies no automatic replacement or universal cleanup certificate.'
    )}
    result['guardrails'] = dict(document.get('guardrails', {}), scope='MANUAL_PROVIDER_INPUT_OWNERSHIP',
        verificationDirective='Inject a bounded mid-write failure with an active file, verify input/destination descriptors close before cleanup, and validate successful ZIP payload/metadata.')
    if verification.get('operation') == 'recursive-directory-await':
        result['causalWhy'] += (
            ' This directory operation also awaits traversal before observing the transfer promise: '
            'a traversal failure can leave the output open, and a transfer rejected during traversal '
            'can be unhandled under strict Node rejection behavior.'
        )
        result['prescribedFix']['guidance'] += (
            '\nObserve traversal and transfer failures together from setup; stop entry generation on failure '
            'and recheck cancellation after every asynchronous filesystem operation and before opening lazy inputs.'
        )
        result['guardrails']['verificationDirective'] += (
            ' Also fail readdir and delay a later directory read while a write fails; verify no unhandled '
            'rejection or late input opens, and preserve nested entry paths.'
        )
    return result


def analyze_file(path, command, document, timeout, *, syntax_source=None):
    path = Path(path)
    raw = path.read_bytes()
    tokens = (b'yazl', b'ZipFile', b'addFile', b'pipeline', b'createWriteStream', b'destroy')
    if path.suffix != '.ts' or len(raw) > MAX_SOURCE or not all(t in raw for t in tokens):
        return []
    deadline = time.monotonic() + min(timeout, 15)
    source = syntax_source if syntax_source is not None else raw
    from .provider_directory_ownership import DIRECTORY_RULES, directory_operation
    proof = query_provider(source, command, deadline,
                           extra_rules=DIRECTORY_RULES if b'readdir' in raw else ())
    observations = proof.results() if proof.rows else []
    handled = [row for row in observations if row['status'] == 'handled']
    findings = []
    if handled:
        operations = []
        for row in handled:
            context = operation_context(proof, row)
            operation = directory_operation(proof, row, context)
            operations.append((row, operation or finite_operation(proof, context)))
        try:
            evidence, identity = establish(path, deadline)
        except ProviderUnverified as error:
            raise ProviderUnverified('provider input identity unverified: ' + str(error)) from error
        for observation, (call, operation) in operations:
            findings.append(dict(materialize(call), file=str(path), ruleId=document['id'], severity='error',
                message='Verified provider-hidden file input has no cancellation owner when the output write fails.',
                verification={'stage':'provider-stream-input-ownership', 'mechanism':'hidden-input-after-failed-write',
                              **identity, 'constructorLine':observation['constructor_line'],
                              'pipelineLine':observation['pipeline_line'], 'inputLines':observation['input_lines'],
                              **operation}))
        evidence.verify()
    if path.read_bytes() != raw:
        raise ValueError('Source changed during provider input ownership analysis')
    if time.monotonic() >= deadline:
        raise TimeoutError('Provider input ownership deadline exceeded')
    return findings
