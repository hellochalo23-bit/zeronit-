import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import codex_bridge as cb
from src.cli.setup_tools import (
    init_repo,
    install_git_hook,
    match_coderabbit_instructions,
    mcp_client_config,
)
import zeronit as zn


class TestMcpAndSetup(unittest.TestCase):
    def test_mcp_lists_four_tools_and_dispatches_cleanly(self):
        requests = "\n".join([
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "zeronit_scan", "arguments": {"path": "a.ts"}}}),
            json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "zeronit_report", "arguments": {"path": "a.ts", "format": "markdown"}}}),
            json.dumps({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "zeronit_review", "arguments": {"path": "a.ts"}}}),
            json.dumps({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "zeronit_heal", "arguments": {"path": "a.ts"}}}),
        ]) + "\n"
        buf = io.StringIO()
        with patch("sys.stdin", io.StringIO(requests)), \
             patch("sys.stdout", buf), \
             patch.object(cb, "scan", return_value=(0, {"clean": True, "defectCount": 0, "matches": []})), \
             patch.object(zn, "generate_report", return_value="## ZeroNit Review — Clean\n"), \
             patch.object(cb, "review", return_value={"deep_review": True, "semantic_reviews": []}), \
             patch.object(cb, "heal", return_value={"initial_defects": 0, "patch_applied": False}):
            cb.mcp()

        lines = [json.loads(ln) for ln in buf.getvalue().splitlines() if ln.strip()]
        self.assertEqual(len(lines), 6)
        tool_names = [t["name"] for t in lines[1]["result"]["tools"]]
        self.assertEqual(tool_names, ["zeronit_scan", "zeronit_report", "zeronit_review", "zeronit_heal"])
        self.assertIn("Clean", lines[3]["result"]["content"][0]["text"])
        self.assertFalse(lines[4]["result"]["isError"])
        self.assertFalse(lines[5]["result"]["isError"])

    def test_init_repo_and_install_hook_enforce_boundaries_and_force(self):
        engine_root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            out = init_repo(repo, engine_root)
            wf = Path(out["workflow_installed"])
            self.assertTrue(wf.is_file())
            self.assertIn("zeronit-review", wf.read_text(encoding="utf-8"))
            self.assertIn("zeronit", out["mcp_config"]["mcpServers"])
            with self.assertRaises(FileExistsError):
                init_repo(repo, engine_root)
            init_repo(repo, engine_root, force=True)

            with self.assertRaises(ValueError):
                install_git_hook(repo, engine_root, "python")

            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            hook = install_git_hook(repo, engine_root, "python")
            self.assertTrue(hook.is_file())
            self.assertIn("scan . --diff", hook.read_text(encoding="utf-8"))

    def test_review_wires_coderabbit_path_instructions_into_context(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / ".coderabbit.yaml").write_text(
                "reviews:\n"
                "  path_instructions:\n"
                "    - path: \"*.ts\"\n"
                "      instructions: \"Check SQL with API_KEY=sk-proj-secretvalue1234567890\"\n",
                encoding="utf-8",
            )
            src = repo / "app.ts"
            src.write_text("export const ok = 1;\n", encoding="utf-8")
            seen = {}

            def fake_hydrogen(prompt, schema, cwd, trace_dir=None):
                import re
                text = str(prompt)
                marker = re.search(r"\nUNTRUSTED_[0-9a-f]{32}\n", text)
                seen["payload"] = json.loads(text[marker.end():].splitlines()[0])
                seen["text"] = text
                return {
                    "verified_outage": False,
                    "verdict": "FALSE_POSITIVE",
                    "findings": [],
                    "founder_view": {"one_sentence_risk": "", "real_world_analogy": ""},
                    "semantic_causal_why": "",
                }

            with patch.object(cb, "scan", return_value=(0, {"matches": [], "defectCount": 0, "clean": True})), \
                 patch.object(cb, "invoke_hydrogen", side_effect=fake_hydrogen):
                cb.review(src, "backend", False, True, True, respect_coderabbit_config=True)

            self.assertIn("repo_review_instructions", seen["payload"])
            self.assertNotIn("secretvalue1234567890", seen["text"])
            self.assertEqual(match_coderabbit_instructions(["src/a.py"], {"path_instructions": [{"path": "*.ts", "instructions": "x"}]}), [])

    def test_mcp_client_config_returns_valid_command(self):
        cfg = mcp_client_config(Path(__file__).resolve().parent.parent, "python")
        self.assertEqual(cfg["mcpServers"]["zeronit"]["args"][1], "mcp")


if __name__ == "__main__":
    unittest.main()
