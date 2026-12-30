# Conditional deletion through a live keys view

The production Python LOGIC-4 rule adds this bounded variant:

```python
mapping = {"drop": None, "keep": 1}
for key in mapping.keys():
    if mapping[key] is None:
        del mapping[key]
```

The local runtime witness raises `RuntimeError: dictionary changed size during
iteration`. Iterating over `list(mapping.keys())` completes and retains the
non-None entries. This is a verified variant of the Requests-backed mapping
mutation mechanism, not another discovered upstream application failure.

Native matches are candidates. The scanner requires the exact same collection
and key bindings across iteration, lookup and deletion; Python AST parity of the
whole loop; and the existing mapping constructor/provider proof. The loop must
be a direct module/function statement with one conditional deletion and no else.
The added finding retains `logic-4-python` and stage
`python-live-mapping-view`, with mechanism `conditional-keys-view-deletion`.

Snapshots and established no-None literal contents stay quiet. Unknown/rebound
providers fail explicitly as incomplete while retaining independent findings.
Custom class constructors remain outside built-in provider admission. Silence on
other predicates, complex bodies, aliases or custom behavior is not a safety
certificate. Existing items-view and direct-loop behavior stays in its own path.

Guidance is manual: collect removal keys first or use an explicit snapshot,
preserving mapping type, ordering and None-removal behavior. There is no automatic
rewrite. Catalog IDs, dependencies and scanner resource settings are unchanged.

Development is split across independent worktrees. Mira owns detector/catalog and
integration tests; Neon owns `tests/test_mapping_keys_neon.py` and its fixtures.
The completed-change gates must include both modules before publication. The
offline assignment and runtime observations are recorded in the vault's
`spec-zeronit-mapping-keys-view` and external `parallel-mapping-keys` evidence.
