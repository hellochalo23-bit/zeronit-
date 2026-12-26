"""
ZeroNit Featherweight Rule Validator & Compiler Test Runner
===========================================================
- Low-RAM design: Only executes on explicit command (~200ms), 0 background memory footprint.
- Checks YAML syntax and requires a matcher.rule definition.
- Runs live ast-grep scan against 'before' (must catch) and 'after' (must ignore).
"""

import os
import sys
import json
import re
import subprocess
import tempfile
import yaml
from pathlib import Path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

DEFAULT_RULES_DIR = os.path.join(ROOT, "rules", "volume-1-typescript")

# Reconfigure stdout for UTF-8 in Windows
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

def wrap_in_scope_if_needed(code, language="typescript"):
    trimmed = code.strip()
    if language not in ("python", "typescript", "javascript", "tsx"):
        return code
    if language == "python":
        # If code already contains imports, functions, classes, or decorators, leave as is
        if any(trimmed.startswith(kw) for kw in ("import ", "from ", "def ", "async def ", "class ", "@")):
            return code
        if re.match(r"(?i)^\w*cache\w*\s*(?::[^=\n]+)?=\s*(?:\{|\[|dict\(|set\(|TTLCache\(|LRUCache\()", trimmed):
            return code
        # Otherwise wrap bare statements in an async function scope
        indented = "\n".join("    " + line if line.strip() else line for line in code.splitlines())
        return f"async def _test_scope():\n{indented}"
    else:
        # Imports, exports, and client/server directives need their original module scope.
        if re.search(r'''^[ \t]*(?:import\s|export\s|["']use (?:client|server)["'])''', trimmed, re.MULTILINE):
            return code
        if re.match(r"^(?:const|let|var)\s+[\w$]+\s*(?::[^=\n]+)?=\s*new\s+(?:Map|Set|LRUCache)\b", trimmed):
            return code
        if trimmed.startswith(("function", "async function", "app.", "const ", "let ", "var ")) and not any(kw in trimmed for kw in ["function", "=>"]):
            return f"async function testScope(req, res) {{\n{code}\n}}"
        elif not trimmed.startswith(("function", "async function", "app.")):
            return f"async function testScope(req, res) {{\n{code}\n}}"
        return code

def expected_matches(process, expected_exit, rule_id):
    if process.returncode != expected_exit:
        return False
    try:
        matches = json.loads(process.stdout)
    except ValueError:
        return False
    if not isinstance(matches, list):
        return False
    if expected_exit == 0:
        return not matches
    return any(isinstance(match, dict) and match.get("ruleId") == rule_id for match in matches)


def run_fixture(command):
    try:
        return subprocess.run(command, capture_output=True, encoding="utf8", timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"[VERIFY FAIL] Compiler invocation failed: {exc}", file=sys.stderr)
        return subprocess.CompletedProcess(command, 2, "", str(exc))


def test_rule_file(rule_path, verbose=False):
    rule_name = os.path.basename(rule_path)
    try:
        with open(rule_path, "r", encoding="utf-8") as f:
            docs = list(yaml.safe_load_all(f))
    except Exception as e:
        print(f"[SYNTAX ERROR] {rule_name}: {e}")
        return False

    all_passed = True
    for doc in docs:
        if not isinstance(doc, dict) or not doc:
            return False
        rule_id = doc.get("id", "unknown-rule")
        
        # 1. Check basic structure
        if "matcher" not in doc or "rule" not in doc["matcher"]:
            print(f"[SCHEMA FAIL] {rule_id}: Missing matcher.rule")
            all_passed = False
            continue
            
        # 2. Extract before/after code blocks
        fix = doc.get("prescribedFix", {})
        before_code = fix.get("before", "").strip()
        after_code = fix.get("after", "").strip()
        
        if not before_code or not after_code:
            print(f"[VERIFY FAIL] {rule_id}: Both prescribedFix samples are required")
            all_passed = False
            continue

        # 3. Create temporary files for ast-grep scan
        lang = doc.get("language", "typescript").lower()
        ext = {"python": ".py", "javascript": ".js", "ruby": ".rb", "tsx": ".tsx"}.get(lang, ".ts")
        with tempfile.TemporaryDirectory() as tmpdir:
            sg_rule = {
                "id": rule_id,
                "language": lang,
                "rule": doc["matcher"]["rule"],
                "message": doc.get("founderImpact", "Defect detected"),
                "severity": "error"
            }
            for key in ('constraints', 'utils', 'transform', 'fix'):
                if key in doc or key in doc['matcher']:
                    sg_rule[key] = doc.get(key, doc['matcher'].get(key))
            rule_tmp = os.path.join(tmpdir, "rule.yml")
            sample_tmp = os.path.join(tmpdir, f"sample{ext}")
            
            with open(rule_tmp, "w", encoding="utf-8") as f:
                yaml.dump(sg_rule, f)
                
            # Test A: Defective sample (MUST CATCH)
            comment_prefix = "# " if lang in ("python", "ruby") else "// "
            with open(sample_tmp, "w", encoding="utf-8") as f:
                f.write(f"{comment_prefix}Broken:\n" + wrap_in_scope_if_needed(before_code, language=lang))
                
            from src.cli.scanner import ZeroNitScanner

            cmd = ZeroNitScanner._resolve_ast_grep_command() + [
                "scan", "--rule", rule_tmp, sample_tmp, "--json=compact", "--threads", "1",
            ]
            res_bad = run_fixture(cmd)
            
            if not expected_matches(res_bad, expected_exit=1, rule_id=rule_id):
                print(f"[VERIFY FAIL] {rule_id}: before sample did not yield an exit-1 match")
                if verbose:
                    print(res_bad.stdout.strip(), res_bad.stderr.strip())
                all_passed = False
                continue

            if after_code:
                with open(sample_tmp, "w", encoding="utf-8") as f:
                    f.write(f"{comment_prefix}Fixed:\n" + wrap_in_scope_if_needed(after_code, language=lang))
                res_good = run_fixture(cmd)
                if not expected_matches(res_good, expected_exit=0, rule_id=rule_id):
                    print(f"[VERIFY FAIL] {rule_id}: after sample did not yield a clean exit")
                    if verbose:
                        print(res_good.stdout.strip(), res_good.stderr.strip())
                    all_passed = False
                    continue

        print(f"[PASS] {rule_id}: Live ast-grep verified (Caught defect, 0 false alarms)")

    return all_passed

def main(target=None, verbose=False):
    if target is None:
        if len(sys.argv) > 1 and not sys.argv[1].startswith("-") and sys.argv[1] != "verify":
            target = sys.argv[1]
        # No explicit target means the exact production allowlist, not prototypes.
    if not verbose:
        verbose = "-v" in sys.argv or "--verbose" in sys.argv
    
    if target is None:
        from src.cli.compiler import CERTIFIED_RULE_DIRS, LEARNED_RULE_DIR, load_catalog
        try:
            load_catalog()
        except ValueError as exc:
            print(f"[CATALOG ERROR] {exc}", file=sys.stderr)
            sys.exit(2)
        files = [str(path) for directory in sorted(CERTIFIED_RULE_DIRS | {LEARNED_RULE_DIR})
                 if (Path(ROOT) / 'rules' / directory).is_dir()
                 for path in sorted((Path(ROOT) / 'rules' / directory).iterdir())
                 if path.is_file() and path.suffix in ('.yaml', '.yml')]
    elif os.path.isfile(target):
        files = [target]
    elif os.path.isdir(target):
        files = [os.path.join(target, f) for f in os.listdir(target) if f.endswith((".yaml", ".yml")) and f != "volume-1-batch-1.yaml"]
    else:
        print(f"Target not found: {target}")
        sys.exit(1)
        
    print(f"\n[SCAN] Running ZeroNit Featherweight Rule Verification ({len(files)} files)...")
    results = [test_rule_file(f, verbose=verbose) for f in files]
    
    if files and all(results):
        print(f"\n[SUCCESS] ALL {len(files)} RULE FILES COMPILER VERIFIED.\n")
        sys.exit(0)
    else:
        print(f"\n[WARNING] SOME RULES FAILED COMPILER VERIFICATION.\n")
        sys.exit(1)

if __name__ == "__main__":
    main()
