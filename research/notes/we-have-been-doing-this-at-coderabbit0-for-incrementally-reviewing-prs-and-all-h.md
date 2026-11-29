---
title: We have been doing this at CodeRabbit[0] for incrementally reviewing PRs and
  all... | Hacker News
id: we-have-been-doing-this-at-coderabbit0-for-incrementally-reviewing-prs-and-all-h
tags:
- coderabbit-public-system-1cb272
created: '2026-11-11T12:45:59.704654Z'
source: https://news.ycombinator.com/item?id=37367909
source_domain: news.ycombinator.com
fetched_at: '2026-11-11T12:45:35.983374Z'
fetch_provider: builtin
status: draft
type: note
deprecated: false
summary: We have been doing this at CodeRabbit[0] for incrementally reviewing PRs
  and all... | Hacker News
---

We have been doing this at CodeRabbit[0] for incrementally reviewing PRs and all... | Hacker News
Hacker News
new
|
past
|
comments
|
ask
|
show
|
jobs
|
submit
login
gillh
on Sept 3, 2023
|
parent
|
context
|
favorite
|  on:
Recursively summarizing enables long-term dialogue...
We have been doing this at CodeRabbit[0] for incrementally reviewing PRs and allowing conversations in the context of code changes, giving the impression that the bot has much more context than it has. It's one of the few tricks we use to scale the AI to code review even large PRs (100+ files).
For each commit, we summarize diff for each file. Then, we create a summary of summaries, which is incrementally updated as further commits are made on a pull request. This summary of summaries is saved, hidden inside a comment on a pull request, and is used while reviewing each file and answering the user's queries.
Some of our code is in the open source. Here is the link to the relevant prompt for recursive summarization -
https://github.com/coderabbitai/ai-pr-reviewer/blob/main/src...
[0]: coderabbit.ai
ec109685
on Sept 3, 2023
[–]
Do you run into issues with parsing the prompt result? And if so, have you tried using “function” calling versus parsing the more free text output?
gillh
on Sept 3, 2023
|
parent
[–]
We haven’t used functions as our text parsing has been pretty high fidelity so far. It’s because we provide an example of the format that we expect. We didn’t feel like fighting too hard with LLMs to get structured output. You will also notice that our input format is not structured as well. Instead of unidiff format we provide the AI side-by-side diff with line number annotations so the it can comment accurately - this is similar to how humans want to look at diffs.
Our OSS code is far behind our proprietary version. We have a lot more going on over there and we don’t use functions in that version as well.
ec109685
on Sept 5, 2023
|
root
|
parent
[–]
We’ve found things like double quotes, emoji’s and other edge cases are a struggle when trying to get data back.
Guidelines
|
FAQ
|
Lists
|
API
|
Security
|
Legal
|
Apply to YC
|
Contact
Search: