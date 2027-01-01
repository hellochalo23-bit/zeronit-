# Safe PyYAML Loader Precision Proof (`learned-unsafe-deserialization-python`)

`rules/learned/learned-2-unsafe-deserialization.yaml` flags `yaml.load(...)` and `yaml.load_all(...)` calls that do not directly pass `SafeLoader`/`CSafeLoader`. Custom `SafeLoader` subclasses such as duplicate-key-checking mapping loaders (for example `_NoDuplicateKeyLoader(yaml.SafeLoader)` in `tests/test_learned_rules.py`) therefore produced false-positive findings under `--scope all`.

`src/cli/yaml_loader_safety.py` adds a bounded, fail-closed Python AST proof stage (`filter_candidates`, wired into `src/cli/scanner.py`) that drops `learned-unsafe-deserialization-python` false positives **only** when the `Loader` argument is proven safe, without hardcoding any class, method, or file name and without weakening unsafe-loader detection.

## Supported Safe Subset

A `yaml.load` / `yaml.load_all` candidate is dropped only when all of the following hold:

1. Genuine, unshadowed, unmodified `import yaml` (and no wildcard imports, `eval`/`exec`/`globals`/`locals`/`__import__`, `sys.modules`, `importlib.import_module`, `setattr`/`delattr`, `__dict__` access, or provider `add_constructor`/`add_multi_constructor`/resolver mutations).
2. Unambiguous `Loader` argument (`Loader=L` or 2nd positional argument `L`, no `*args`/`**kwargs`).
3. `L` resolves to either:
   - An unmodified PyYAML safe base (`yaml.SafeLoader`, `yaml.CSafeLoader`, `yaml.BaseLoader`, `yaml.CBaseLoader`, or single-binding alias thereof), or
   - A same-file undecorated single-inheritance subclass (bounded depth 4) whose body contains only `pass`/docstring, which does not escape to unknown helpers or receive attribute/resolver mutations, and whose only `add_constructor` registrations target the genuine YAML mapping tag (`yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG`, `BaseResolver.DEFAULT_MAPPING_TAG`, or `'tag:yaml.org,2002:map'`) with a same-file undecorated callback that performs only allowlisted pure validation / safe loader node reads and delegates every `return` to `SafeBase.construct_mapping(...)`.

## Retained Candidates & Explicit Incomplete Boundaries

- All `pickle.load`/`pickle.loads` findings and all unsafe, lookalike, foreign, reassigned, mutated, decorated, escaped, custom-tag, `add_multi_constructor`, or arbitrary-callback `yaml.load*` calls remain reported.
- Operational failures (oversized source `> MAX_SOURCE`, source changed during verification, deadline expiry) retain the candidate and report explicit `incomplete` status (`exit 2`).
- Inter-file loader subclasses and custom non-mapping constructors are outside this bounded proof and remain reported as candidates.

Provider mutations are checked against shared module/base identities, including import, from-import and assignment aliases, container/conditional aliases, and references in enclosing scopes. Possible aliases are combined rather than discarded on rebinding; opaque escapes cannot certify an unmodified provider. Definition headers are evaluated in the enclosing scope, separately from their later body bindings. Alias traversal is bounded at depth16 and reports incomplete on bound/deadline exhaustion.

Allowlisted callback builtin names require positive evidence of an unshadowed, unmodified builtin. Missing and ambiguous lexical resolution are distinct from builtin identity. Parameters, captures, imports, multiple bindings, executable default expressions and visible builtin-provider mutations invalidate that proof. Container add/append calls additionally require a unique local zero-argument genuine set/list construction. External callback dependencies, dynamic type construction, unpacked calls and executable callback defaults remain outside the pure-validation subset.
