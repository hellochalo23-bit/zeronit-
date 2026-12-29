# Review report contract

`review` and `report` include an additive `review_summary` in JSON. Markdown
shows the same completion state and scope; SARIF stores it under
`runs[0].properties.review_summary` and sets invocation success accordingly.
Consumers compute the summary from the underlying records, rather than trust a
cached summary in an imported JSON file.

## Modes and evidence

| Mode | Findings | Completion scope |
| --- | --- | --- |
| `scan` | Deterministic AST leads and optional diff secret checks | Selected static scan; no model review |
| `candidate` | Normal schema `CONFIRMED_BUG` records at the candidate's coordinates | Candidate snippets and supplied context |
| `deep` | Deep schema's explicit source findings | Supplied source context |

Normal reviews do not have a `findings` array. Their confirmed candidate is
projected into a finding for Markdown, SARIF and inline comments. Negative and
policy-only verdicts do not restore the original AST lead as a defect.
Model-confirmed findings are source assessments, not independent execution of an
outage. Completion and a Clean headline are limited to the reported scope and
do not certify a bug-free project.

## Summary fields

- `status`: `complete` or `incomplete`; `reasons` explains incomplete work.
- `mode`, `scope`, `evidence_basis`: identify the analysis that actually ran.
- `raw_ast_leads`, `semantic_reviews`, `confirmed_findings`, `skipped_files`:
  counts from the result records.
- `rejected_candidates`, `policy_candidates`, `unreviewed_candidates`: candidate
  review counts. They are `null` outside candidate mode. A deep review's empty
  finding list does not prove every AST lead was individually adjudicated.
- `reviewed_commit`: resolved head revision for commit-range inputs; otherwise
  `null`. This records provenance, not a check that a remote PR still has that head.

Candidate completion matches reviews to scanner leads by file, rule and source
range. Duplicate reviews cannot stand in for another unreviewed lead. Missing
deep verdicts, contradictory verdict flags, missing candidate coverage, scanner
errors and skipped files are incomplete. Valid findings can remain visible
alongside an incomplete status. A clean deep review retains its Stage-2 rejection
ledger.

Commit-range findings use repository-relative paths. Candidate snippets are read
from the immutable head snapshot before the temporary directory is removed;
changes in the working copy do not replace the reviewed source.

## CLI outcomes

Successful `review` generation retains exit `0`, including reports with findings.
Incomplete review payloads return `2` in every format. Provider failures return
`2` with an operational error and no Clean report. The deterministic `report`
command continues refusing incomplete scans before writing a success artifact.

New producers explicitly set `review_mode`; legacy scan bundles with an empty
`semantic_reviews` array remain scan-only unless semantic intent is otherwise
recorded. Legacy deep bundles use `deep_review: true`.
