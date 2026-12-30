# Contract interruption evidence

This is a pinned regression corpus for [Scrapy issue 6505](https://github.com/scrapy/scrapy/issues/6505), repaired by [PR 6542](https://github.com/scrapy/scrapy/pull/6542). It does not add a production detector.

The parent `ab5cb7c7d9e268b501009d991d97ca19b6f7fe96` returns from `finally` in its contract pre/post wrappers. An interruption from the hook is lost. Repair `bfcee452b0f90dc3c642604bb77cd37f22ac0af1` moves output processing and return after the try statement, preserving uncaught interruptions.

`tests/fixtures/contract_interruptions/` contains contiguous source prefixes through the upstream `Contract` class, with terminal blank lines normalized to one LF. `PROVENANCE.json` records commits, original source blob IDs, URLs, line ranges and excerpt hashes. The upstream BSD license is retained in `LICENSE.scrapy`.

The replay compiles only the two original hook-registration method ASTs. It supplies local request objects, standard-library `TestResult` objects, and an output adapter restricted to ordinary lists. It does not import Scrapy/Twisted or exercise framework initialization, crawling, networking, async output coercion or the complete application test suite. The callbacks and hook failures are controlled local inputs modeled on the upstream regression; they are not newly discovered failing application executions.

The implementation-side test covers 20 combinations: parent/repair, pre/post hook, and success/AssertionError/RuntimeError/KeyboardInterrupt/SystemExit. It checks the same interruption object's propagation in the repair, original swallowing, output, result recording and callback order. Independent Neon tests belong in a separate module and must not modify these frozen sources.

At merged ZeroNit `6eac70e41a35bcab31398209fcfb118991607e49`, normal CLI scans of both excerpts return complete clean results with no findings. The parent is therefore a replay-confirmed baseline miss; the repair is a quiet control. This does not increase the count of failures caught by ZeroNit.

Admission remains open: generic return-in-finally matching can flag intentional overrides. The existing Python LOGIC-5 rule concerns boolean exception disjunctions; an error-handling theme alone does not justify assigning this different mechanism to that ID. Require a bounded proof and clean controls before adding detection. SQLAlchemy remains parked.

Focused execution:

```powershell
python -m unittest discover -s tests -p test_contract_interruptions_impl.py -v
```

Neon's independent six-method module verifies the same frozen methods using its own loader and collaborators, adds reporter-handler exception propagation, and checks three clean source controls. Its original file is integrated unchanged. Mira's additional deliberate finally fallback returns the documented fallback after an optional lookup fails and must stay quiet. This is a concrete counterexample to admitting a generic finally-return detector.

Admission decision: preserve this evidence corpus and park generic detection. No new rule is admitted and the additional caught-failure count remains zero. No source detector, dependency or resource setting changes are included. Both hosted workflows execute both replay modules. Exact fixture bytes are exempt from Git newline conversion.

Full suite, compiler fixtures and hosted validation run at the finished evidence-change boundary after independent integration.
