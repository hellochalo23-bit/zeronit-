# How CodeRabbit built and operated its reviewer

**Public-source briefing · 11 November 2026**

The preserved 2023 GitHub Action, April 2025 Google Cloud case study, and current architecture guide trace how CodeRabbit’s reviewer evolved. Harjot Gill’s technical interview explains how the team selected context and tested review quality. The current server source, exact Codegraph implementation, and full internal operating playbook remain unverified.

## Early source and launch

- **July 2023 — a working GitHub review loop.** A contemporary Show HN post describes inline suggestions, reviews on new commits, skipping trivial changes, and replying to the bot in GitHub. In September, Gill described summarizing file diffs and saving a rolling summary inside a hidden PR comment. He said the open-source code already lagged the proprietary product. [July launch post][1] · [September technical explanation][2]
- **Source you can read today.** The original repository URL returned 404 during verification. A public fork preserves the MIT-licensed November 26, 2023 revision. Start with `src/review.ts`. It loads the previous PR summary and reviewed commit IDs, then compares the previously reviewed revision with the new head. `src/commenter.ts` shows how the Action persists the state. [Pinned source tree][3] · [Review loop][4] · [Comment state][5]
- **Early design rationale.** The 2023 engineering article diagrams the early Action and explains why it used a lighter model for summarization and triage and a stronger one for review. [2023 design article][6]

## Review architecture and infrastructure

**Documented review flow, reconstructed from dated disclosures**

```text
Git event → review job → repository workspace
  → changed code, affected symbols, repository and task context, tool results
  → candidate findings → verification and filtering → review comments
```

1. **Hosting and execution.** Google Cloud and Gill describe a lightweight Cloud Run service receiving Git webhooks and performing billing checks, Google Cloud Tasks queueing reviews, and a separate Cloud Run execution service preparing the repository and running analysis. In April 2025, the execution service used an in-memory volume and supported up to eight concurrent review requests per instance, with further isolation for processes within each instance. [Google Cloud deployment and diagrams][7]
2. **Repository context.** In the June 2025 interview, Gill describes building a proprietary, language-server-like graph from syntax relationships on demand, then using a separate model pass to rank relevance. CodeRabbit's engineering articles describe adding related symbols, linked issues, prior PRs, project guidance, and relevant analyzer results before review. Later articles include connected systems as additional context. The official architecture guide names the review and verification roles and shows the pieces together. [Gill interview and transcript][8] · [Context engineering][9] · [Current architecture guide][10]
3. **Review and verification.** CodeRabbit describes task-specific model routing and post-generation checks against source and repository guidance. Its IDE write-up says PR review batches suggestions after multi-step verification. IDE review narrows scope and sends completed comments as they become available. [Context engine and harness][11] · [How the IDE reviewer was built][12]
4. **Storage and deployment.** Current docs describe prepared repository and dependency caches enabled by default and expiring within seven days. The self-hosted integration runs in customer infrastructure and uses a configured inference provider. A LanceDB case study reports use for context retrieval. [Caching][13] · [Self-hosted architecture][14] · [LanceDB case study][15]

## Engineering management and evaluation

- **Launch and feedback.** Gill says the product began as an internal tool and describes early bootstrapping in the June 2025 interview. In the February 2026 Evil Martians interview he attributes early adoption in Japan to developers discovering and writing about it, then describes using their feedback to improve the product. [Technical founder interview][8] · [Founder interview on adoption][16]
- **Cost and queues.** The early cost article describes using cheaper triage, preserving summaries to avoid redundant work, and setting tier-specific limits. The 2024 FluxNinja announcement says Aperture already managed concurrency, priority, and caching. The company says it prioritized interactive chat and paid users under load and queued other work. [2023 cost engineering][17] · [2024 FluxNinja announcement][18]
- **Release quality.** Gill discusses evaluating the full review and evaluating individual stages with upstream context held fixed. CodeRabbit's September 2026 model evaluation reports a concrete reason to track both gains and losses per case. One configuration caught 11 known issues its production baseline missed and missed nine that baseline found in the same 80-pattern open-source set. Their published precision is judged against benchmark targets. [Founder interview, around 39:32–42:03][8] · [Opus 5.5 rollout evaluation][19]
- **How the team itself works.** Gill describes cross-functional groups spanning product, design, engineering, and developer relations. A November 2026 OpenAI customer interview describes release bottlenecks in tests, packaging and dependencies, and changing where human approvals applied while automating low-risk releases. The headline productivity gain is Gill's estimate. Neither interview gives the complete internal roadmap or release policy. [August founder interview, questions 9–12][20] · [November release-process account][21]

## Independent evidence and open questions

- **Two useful papers.** Sun et al. document the earlier GitHub Action in their study of AI review tools. Lin et al. examine 31,073 CodeRabbit comments with explicit developer replies from 239 selected public repositories. They report 36.4% accepted, 7.3% discussed, and 56.3% rejected in that sample. The authors excluded comments without replies and used model-assisted labeling for most of the sample. These results measure reception in the selected data. An overall production defect recall or false-positive rate requires other evidence. [Sun et al., GitHub Actions study][22] · [Lin et al., CodeRabbit feedback preprint][23]
- **What public sources leave open.** The exact graph schema, context ranking and routing thresholds, verification prompts and rules, complete event and retry topology, and per-review operating costs remain unverified. The October vault monograph infers some of those internals. Google Cloud documents ast-grep as a tool the review agent can invoke. Codegraph’s parser choices remain undisclosed in the sources inspected. [Founder interview][8] · [Google Cloud deployment][7]

## Implications for ZeroNit

Keep the proposed on-demand TypeScript milestone. The process worth transferring is **pinned changes → affected code → evidence → a review a developer can act on**. Use compiler-resolved symbols to select affected code, record why each conclusion was reached, and track individual regressions when the engine changes. Test context selection, defect detection, and reporting independently, then score the actual review as a whole.

As a product test, measure how often real repositories already contain the contracts or tests that ZeroNit needs. A result that depends on manually supplying an expectation for every change tells us where the reviewer remains hard to adopt. [ZeroNit draft build plan](<E:/Obsidian memory/Antigravity memory/Antigravity memory/02_Specifications/spec-zeronit-model-free-semantic-review.md>)

**Provenance.** The question and ZeroNit's model-free constraint came from Shinra. The chronology and architecture are synthesized from the cited sources. The assembled pipeline and ZeroNit recommendations are an interpretation of those disclosures. No current production code or private operational material was available for inspection.

[1]: https://news.ycombinator.com/item?id=36699815
[2]: https://news.ycombinator.com/item?id=37367909
[3]: https://github.com/HomeIncorporated/coderabbit-ai-pr-reviewer/tree/d5ec3970b3acc4b9d673e6cd601bf4d3cf043b55
[4]: https://github.com/HomeIncorporated/coderabbit-ai-pr-reviewer/blob/d5ec3970b3acc4b9d673e6cd601bf4d3cf043b55/src/review.ts#L69-L115
[5]: https://github.com/HomeIncorporated/coderabbit-ai-pr-reviewer/blob/d5ec3970b3acc4b9d673e6cd601bf4d3cf043b55/src/commenter.ts#L32-L46
[6]: https://www.coderabbit.ai/blog/coderabbit-deep-dive
[7]: https://cloud.google.com/blog/products/ai-machine-learning/how-coderabbit-built-its-ai-code-review-agent-with-google-cloud-run
[8]: https://softwareengineeringdaily.com/podcasts/coderabbit-and-rag-for-codereview-with-harjot-gill/
[9]: https://www.coderabbit.ai/blog/context-engineering-ai-code-reviews
[10]: https://docs.coderabbit.ai/overview/architecture
[11]: https://www.coderabbit.ai/blog/explainable-reviews-coderabbit-review-context-engine
[12]: https://www.coderabbit.ai/blog/how-we-built-our-ai-code-review-tool-for-ides
[13]: https://docs.coderabbit.ai/reference/caching
[14]: https://docs.coderabbit.ai/self-hosted/overview
[15]: https://www.lancedb.com/blog/case-study-coderabbit
[16]: https://evilmartians.com/events/podcast-harjot-gill-coderabbit
[17]: https://www.coderabbit.ai/blog/how-we-built-cost-effective-generative-ai-application
[18]: https://www.coderabbit.ai/blog/fluxninja-joins-coderabbit
[19]: https://www.coderabbit.ai/blog/opus-5-5-model-review
[20]: https://ceoinsider.io/interview/harjot-gill
[21]: https://openai.com/index/coderabbit-codex-daybreak/
[22]: https://arxiv.org/html/2508.18771#S2
[23]: https://arxiv.org/html/2607.03316v1
