---
title: architecture.md
id: architecturemd
tags:
- coderabbit-public-system-1cb272
created: '2026-11-11T12:46:00.026495Z'
source: https://docs.coderabbit.ai/overview/architecture.md
source_domain: docs.coderabbit.ai
fetched_at: '2026-11-11T12:45:57.804643Z'
fetch_provider: builtin
status: draft
type: note
deprecated: false
summary: '> Fetch the complete documentation index at: https://docs.coderabbit.ai/llms.txt'
---

> ## Documentation Index
> Fetch the complete documentation index at: https://docs.coderabbit.ai/llms.txt
> Use this file to discover all available pages before exploring further.

# The System Behind Every Review Comment

> CodeRabbit Architecture | How CodeRabbit works internally

While other tools just scan your changed code, CodeRabbit **orchestrates an entire system** for every single review. This isn't a simple "review this changeset" prompt to an LLM. It's a **production-grade AI infrastructure** designed for one purpose: understanding your code at the deepest level possible.

![CodeRabbit Architecture](https://mintcdn.com/coderabbit/JDF48eE9RUTOwhLY/images/assets/images/architecture.png?fit=max\&auto=format\&n=JDF48eE9RUTOwhLY\&q=85\&s=b962fbb736c591ed9f7ba3adfe2cdcb9)

CodeRabbit Architecture

Behind each comment lies:

* **Sandboxed cloud execution** with your full repository cloned for isolated analysis
* **Multi-dimensional code analysis** combining 50+ static analyzers, linters and SAST tools
* **Agentic exploration** that autonomously investigates your codebase for context
* **Specialized AI agents** working in parallel: Review, Verification, Chat, Pre-Merge Checks, and Finishing Touches (Post-review agentic actions (Fix comments, writing docstrings or unit tests, and more) you trigger from a PR comment or a checkbox in the Walkthrough.)
* **Living memory** that learns from your feedback, PRs, issues, and coding guidelines
* **Enterprise integrations** connecting your entire development workflow

**That's why CodeRabbit doesn't just review code, it understands it.**

This documentation is built and hosted on [Mintlify](https://mintlify.com), a developer documentation platform.