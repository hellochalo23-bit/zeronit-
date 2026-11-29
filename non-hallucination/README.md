# ZeroNit Non-Hallucination Dual-Model Contracts

This directory separates **Bug Discovery** and **Adversarial Verification** into isolated, non-overlapping model contracts so neither model can rubber-stamp weak guesses:

1. **`hydrogen/bug_finder_contract.md`** — Default Stage-1 contract for **Gemini 4 Hydrogen (High)** (`agy --model gemini-4-hydrogen-high --effort high`). Focuses on diff-first bug discovery, exported security sinks, AST lead verification, distinct root-cause separation, and self-contained machine-checkable candidate descriptions.
2. **`gpt/bug_finder_contract.md`** — Legacy/optional Stage-1 contract for **GPT-6.1-Terra (High)** (`codex exec`).
3. **`gemini/verifier_contract.md`** — Stage-2 contract for **Gemini 3.8 Flash (High)** (`agy --model gemini-3.8-flash-high --effort high`). Blinded to Stage-1 prose (`semantic_causal_why`, `founder_view`, `causal_why`) and `ast_findings`. Receives raw code/diff, numbered `line_window`, and bare candidate coordinates, auditing each candidate step-by-step against 5 strict rejection triggers.

Connected to:
- `E:\Website\Plans\Code Rabbit\codex_bridge.py` (`--deep-review` and `--verify-gemini`)
- `E:\Website\Plans\Code Rabbit\zeronit.py` (`review` and `--verify-gemini`)
