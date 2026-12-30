# Python live mapping deletion (LOGIC-4)

Requests [PR2737](https://github.com/psf/requests/pull/2737) repairs a request-preparation failure: merge_setting deletes None entries during live items iteration. The repair collects keys first. This extends logic-4-python; the catalog remains 79 rules.

The native rule identifies only a direct, single `if value is None` deletion body with identical mapping/key captures. The production scanner requires stable same-scope assignment to a dictionary literal, ordinary dict, imported collections.OrderedDict (aliases supported), or a positional constructor parameter with that default. A function remains unsafe through its default even when some callers pass safe overrides.

The exact reviewed Requests compatibility export is admitted by full content fingerprint, independent of repository name/path. Missing/changed providers, source/provider changes during verification, unknown imports, rebinding, dynamic environments and receiver escape before iteration are incomplete. Independent findings survive. Locally defined custom constructors are outside the built-in rule; their items methods are not presumed live. Snapshots/copies, value replacement, different receivers and early-break bodies stay quiet. Immediately empty or statically non-None mappings stay quiet; literal mappings updated before iteration are incomplete. Enclosing lexical constructor bindings are rejected. Exact native candidate bytes must match the Python proof snapshot.

Assumptions: ordinary unmodified Python 3 built-ins and standard-library import resolution. This is bounded constructor attribution, not general type, interprocedural, monkey-patch or reachability analysis. Existing direct-loop coverage is unchanged. Native-only matching emits candidates; use the normal scanner for verified results. Manual guidance preserves mapping type, ordering and case-insensitive behavior.

## Evidence and repeatable application replay

Exact [parent](https://github.com/psf/requests/tree/c7c26fb8eb60a181795c9a39c41519bc0263b8a1) and [repair](https://github.com/psf/requests/tree/4947cd01ae4ebcfb1ce97345d1e9232c331331da) ran unchanged under an isolated official Python 3.8.10 embedded runtime. No compatibility shims, source edits, network requests or service doubles. Public Session.prepare_request fails 3/3 header-removal and 3/3 params-removal on parent; repair passes all 6. Normal/empty/replacement controls pass 9/9 per revision. Baseline CLI missed original (complete clean 0); candidate reports original 1 at 66 / repair complete clean 0.

OrderedDict removed keys must precede another entry in this witness: initial final-key removal did not raise. The rule identifies a failure-capable loop, not failure on every input.

Obtain exact official archives and Python 3.8.10 separately, then run:

```powershell
python scripts/verify_requests_mapping_application.py --python PATH_TO_PYTHON_3_8_10 --parent PARENT_SOURCE_ROOT --repair REPAIR_SOURCE_ROOT --out paired-runtime.json
```

The script verifies all package .py fingerprints before/after public API replay, asserts 30 controls, and checks both full-source CLI results. It downloads/installs nothing and does not change application source. Ordinary CI uses extracted-source fixtures and adversarial controls; it does not download historical applications/runtimes.

Provenance: Requests function/provider fixtures and repair are directly adapted; cited primary-source investigation is synthesized research; constructor verifier, regression controls and replay orchestration are new code.

[Application evidence summary](evidence/mapping-view-application.json) records the exact package/runtime fingerprints and bounded results.
