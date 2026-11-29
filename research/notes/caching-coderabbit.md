---
title: Caching - CodeRabbit
id: caching-coderabbit
tags:
- coderabbit-public-system-1cb272
created: '2026-11-11T12:46:53.812434Z'
source: https://docs.coderabbit.ai/reference/caching
source_domain: docs.coderabbit.ai
fetched_at: '2026-11-11T12:46:48.694912Z'
fetch_provider: builtin
status: draft
type: note
deprecated: false
summary: 'Fetch the complete documentation index at:'
---

Caching - CodeRabbit
Documentation Index
Fetch the complete documentation index at:
/llms.txt
Use this file to discover all available pages before exploring further.
Skip to main content
A reusable sandbox cache is a saved, prepared copy of a repository and its installed dependencies. CodeRabbit creates these caches during reviews, Change Stack chat, and Finishing Touch runs so later runs can start faster.
​
Security and privacy
Cached data is encrypted (except for OSS projects)
Cached data is never used for training
Cached data is used exclusively for speeding up reviews
Cached data expires after a maximum of seven days
​
Disable caching
To opt out of caching, set
`reviews.disable_cache`
to
`true`
in
`.coderabbit.yaml`
, or enable
`Review - Disable Cache`
in the dashboard at either the organization or repository level. The setting defaults to
`false`
.
Review details display
`Cache: Disabled due to Reviews > Disable Cache setting`
when this setting is active. This indicator is distinct from the data-retention opt-out message described below.
No migration is required. Caching remains enabled by default.
On self-hosted CodeRabbit, you can also disable all data retention organization-wide by setting
`knowledge_base.opt_out`
to
`true`
. See
Opt out of data retention
.
Was this page helpful?
Yes
No