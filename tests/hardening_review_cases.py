"""Repeat the independent precision review against the current ZeroNit checkout."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile


ENGINE = Path(__file__).resolve().parents[1]
FRAME_RULE = "frame-3-ssr-window-guard-tsx"
STATE_IMPORT = 'import React, {useState, useEffect, useCallback} from "react";\n'
SAFE_IMPORTER = 'import dynamic from "next/dynamic"; const C = dynamic(() => import("./Client"), {ssr:false});'
TARGET_SOURCE = 'import React from "react"; export function Client(){return window.location.href;}'


def record(group, name, expected, observed, source, **details):
    return dict(group=group, name=name, expected=expected, observed=observed,
                passes=observed == expected, source=source, **details)


def run(args):
    sys.path.insert(0, str(args.engine.resolve()))
    from src.cli import compiler
    from src.cli.frame_imports import ImportProof, filter_client_only
    from src.cli.scanner import ZeroNitScanner

    command = ZeroNitScanner._resolve_ast_grep_command()
    git = ["git"]
    outcomes = []
    state_cases = {
        "deferred_setter_control": (
            False,
            STATE_IMPORT + "export function Component(){const [flag,setFlag]=useState(false); "
            "useEffect(()=>setFlag(true),[]); return flag && document.body;}",
        ),
        "render_setter_control": (
            True,
            STATE_IMPORT + "export function Component(){const [flag,setFlag]=useState(false); "
            "if(!flag)setFlag(true); return flag && document.body;}",
        ),
        "destructured_shadow_flag": (
            True,
            STATE_IMPORT + "export function Component(){const [flag,setFlag]=useState(false); "
            "{ const {flag}={flag:true}; return flag && document.body; }}",
        ),
        "invoked_memoized_callback": (
            True,
            STATE_IMPORT + "export function Component(){const [flag,setFlag]=useState(false); "
            "useCallback(()=>{if(!flag)setFlag(true)},[])(); return flag && document.body;}",
        ),
        "shadowed_hook_from_outer_scope": (
            False,  # This nested non-exported render has no finding in the original rule.
            STATE_IMPORT + "function Outer(useState){return function Component(){"
            "const [flag,setFlag]=useState(false); return flag && document.body;}} "
            "export const X=Outer(()=>[true,()=>{}]);",
        ),
        "different_module_effect_hook": (
            True,
            'import {useState} from "react"; import {useEffect} from "./local"; '
            "export function Component(){const [flag,setFlag]=useState(false); "
            "useEffect(()=>{if(!flag)setFlag(true)},[]); return flag && document.body;}",
        ),
        "different_module_memo_hook": (
            True,
            'import {useState} from "react"; import {useCallback} from "./local"; '
            "export function Component(){const [flag,setFlag]=useState(false); "
            "const update=useCallback(()=>{if(!flag)setFlag(true)},[]); return flag && document.body;}",
        ),
        "destructured_effect_hook_parameter": (
            True,
            STATE_IMPORT + "export function Component(){const [flag,setFlag]=useState(false); "
            "function invoke({useEffect}){useEffect(()=>{if(!flag)setFlag(true)},[])} "
            "invoke({useEffect:f=>f()}); return flag && document.body;}",
        ),
        "destructured_catch_flag": (
            True,
            STATE_IMPORT + "export function Component(){const [flag,setFlag]=useState(false); "
            "try{throw {flag:true}} catch({flag}){return flag && document.body;}}",
        ),
    }
    with tempfile.TemporaryDirectory(prefix="zeronit-review-state-") as directory:
        root = Path(directory)
        rules = args.engine / "rules" / "domain-2-frameworks"
        _, compiled, _ = compiler.compile_rules(
            target_compiled_dir=root / "compiled", target_sgconfig=root / "sgconfig.yml",
            rules_dirs=[rules], force=True,
        )
        target = root / "Component.tsx"
        for name, (expected, source) in state_cases.items():
            target.write_text(source, encoding="utf-8")
            scan = subprocess.run(
                [*command, "scan", "--rule", str(compiled / (FRAME_RULE + ".yml")),
                 "--json=compact", str(target)],
                capture_output=True, text=True, encoding="utf-8",
            )
            if scan.returncode not in (0, 1):
                raise RuntimeError(scan.stderr)
            findings = json.loads(scan.stdout)
            outcomes.append(record("frame3_state", name, expected, bool(findings), source))

    import_cases = {
        "safe_importer_control": (True, "other.tsx", "", {}),
        "static_importer_control": (False, "other.tsx", 'import { Client } from "./Client";', {}),
        "destructured_dynamic_parameter": (
            False, "other.tsx",
            'import dynamic from "next/dynamic"; function render({dynamic}){'
            'return dynamic(()=>import("./Client"),{ssr:false});} render({dynamic:f=>f()});', {},
        ),
        "unparenthesized_dynamic_parameter": (
            False, "other.tsx",
            'import dynamic from "next/dynamic"; const render=dynamic=>'
            'dynamic(()=>import("./Client"),{ssr:false}); render(f=>f());', {},
        ),
        "computed_join_extensionless": (
            False, "other.tsx",
            'import path from "node:path"; const modulePath=path.join(__dirname,"Client"); require(modulePath);', {},
        ),
        "computed_join_dot_tail": (
            False, "other.tsx",
            'import path from "node:path"; const modulePath=path.join(__dirname,"Client.tsx","."); require(modulePath);', {},
        ),
        "computed_binary_argument": (
            False, "other.tsx", 'import("./Cli"+"ent");', {},
        ),
        "computed_import_with_options": (
            False, "other.tsx", 'const name="./Cli"+"ent"; import(name,{with:{type:"javascript"}});', {},
        ),
        "literal_import_with_options": (
            False, "other.tsx", 'import("./Client",{with:{type:"javascript"}});', {},
        ),
        "typescript_import_equals": (
            False, "other.ts", 'import Client = require("./Client");', {},
        ),
        "node_module_require": (
            False, "other.cjs", 'module.require("./Client");', {},
        ),
        "optional_require": (
            False, "other.cjs", 'require?.("./Client");', {},
        ),
        "configured_dynamic_module_alias": (
            False, "other.tsx", "",
            {"tsconfig.json": '{"compilerOptions":{"paths":{"next/dynamic":["./mock.ts"]}}}',
             "mock.ts": "export default function loadImmediately(loader){return loader();}"},
        ),
        "computed_join_overridden": (
            False, "other.ts",
            'import path from "node:path"; path.join=()=>__dirname+"/Client.tsx"; '
            'const name=path.join(__dirname,"other.tsx"); require(name);', {},
        ),
        "computed_join_catch_shadow": (
            False, "other.ts",
            'import path from "node:path"; try{throw {join:()=>__dirname+"/Client.tsx"}} '
            'catch(path){const name=path.join(__dirname,"other.tsx");require(name);}', {},
        ),
        "tsconfig_ordered_fallback": (
            False, "other.tsx", 'import {Client} from "@m";',
            {"tsconfig.json": '{"compilerOptions":{"paths":{"@m":["./Client.tsx","./Backup.tsx"]}}}',
             "Backup.tsx": "export function Client(){return null;}"},
        ),
        "workspace_package_main": (
            False, "other.tsx", 'import {Client} from "example";',
            {"package.json": '{"name":"example","main":"Client.tsx"}'},
        ),
        "tracked_hidden_importer": (
            False, ".SSR.tsx", 'import {Client} from "./Client";', {},
        ),
        "tracked_mts_importer": (
            False, "other.mts", 'import {Client} from "./Client";', {},
        ),
    }
    for name, (expected, importer, source, extra) in import_cases.items():
        with tempfile.TemporaryDirectory(prefix="zeronit-review-import-") as directory:
            root = Path(directory).resolve()
            subprocess.run([*git, "init", "-q", str(root)], check=True, capture_output=True)
            target = root / "Client.tsx"
            target.write_text(TARGET_SOURCE, encoding="utf-8")
            (root / "safe.tsx").write_text(SAFE_IMPORTER, encoding="utf-8")
            (root / importer).write_text(source, encoding="utf-8")
            for filename, content in extra.items():
                (root / filename).write_text(content, encoding="utf-8")
            subprocess.run([*git, "-C", str(root), "add", "--", "."], check=True, capture_output=True)
            try:
                proof = ImportProof(root, command, 20)
                observed = proof.client_only(target)
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
                observed = False
            outcomes.append(record("frame3_import_client_only", name, expected, observed, source,
                                   importer=importer, safe_importer=SAFE_IMPORTER, extra=extra))

    for config in ("tsconfig.json", "package.json"):
        with tempfile.TemporaryDirectory(prefix="zeronit-review-config-") as directory:
            root = Path(directory).resolve()
            subprocess.run([*git, "init", "-q", str(root)], check=True, capture_output=True)
            target = root / "Client.tsx"
            target.write_text(TARGET_SOURCE, encoding="utf-8")
            (root / "safe.tsx").write_text(SAFE_IMPORTER, encoding="utf-8")
            (root / config).write_text("[]", encoding="utf-8")
            match = {"ruleId": FRAME_RULE, "file": str(target)}
            try:
                observed = filter_client_only([match], command, 20) == [match]
                error = ""
            except AttributeError as exc:
                observed = False
                error = str(exc)
            outcomes.append(record("frame3_malformed_config_finding_kept", config, True, observed,
                                   "[]", error=error))

    rule_source = "id: one\nlanguage: typescript\nmatcher:\n  rule:\n    pattern: danger()\n"
    cases = {"null_document": None, "changed_language": {"id": "one", "language": "python"}}
    for name, changed in cases.items():
        with tempfile.TemporaryDirectory(prefix="zeronit-review-cache-") as directory:
            root = Path(directory)
            rules = root / "rules"
            rules.mkdir()
            (rules / "one.yaml").write_text(rule_source, encoding="utf-8")
            kwargs = dict(target_compiled_dir=root / "compiled", target_sgconfig=root / "sgconfig.yml",
                          rules_dirs=[rules], metadata_only=True)
            original, *_ = compiler.compile_rules(**kwargs)
            cache = root / "compiled" / ".catalog-cache.json"
            envelope = json.loads(cache.read_text(encoding="utf-8"))
            envelope["payload"]["catalog"]["one"] = changed
            envelope["sha256"] = hashlib.sha256(json.dumps(envelope["payload"], sort_keys=True).encode()).hexdigest()
            cache.write_text(json.dumps(envelope), encoding="utf-8")
            found, *_ = compiler.compile_rules(**kwargs)
            outcomes.append(record("catalog_tamper_rejected", name, True, found == original,
                                   rule_source, tampered_value=changed, returned=found))

    for name, path in {"flat_yaml": "extra.yaml", "nested_yml": "nested/extra.yml"}.items():
        with tempfile.TemporaryDirectory(prefix="zeronit-review-output-") as directory:
            root = Path(directory)
            rules = root / "rules"
            rules.mkdir()
            (rules / "one.yaml").write_text(rule_source, encoding="utf-8")
            kwargs = dict(target_compiled_dir=root / "compiled", target_sgconfig=root / "sgconfig.yml",
                          rules_dirs=[rules], metadata_only=True)
            _, compiled, config = compiler.compile_rules(**kwargs)
            extra = compiled / path
            extra.parent.mkdir(parents=True, exist_ok=True)
            extra.write_bytes((compiled / "one.yml").read_bytes())
            compiler.compile_rules(**kwargs)
            target = root / "example.ts"
            target.write_text("danger();", encoding="utf-8")
            scan = subprocess.run(
                [*command, "scan", "-c", str(config), "--json=compact", "--filter", "^one$", str(target)],
                capture_output=True, text=True, encoding="utf-8",
            )
            outcomes.append(record("catalog_extra_output_repaired", name, 1, scan.returncode,
                                   path, stderr=scan.stderr, extra_still_exists=extra.exists()))

    with tempfile.TemporaryDirectory(prefix="zeronit-review-nested-") as directory:
        root = Path(directory)
        rules = root / "rules"
        rules.mkdir()
        (rules / "one.yaml").write_text(rule_source, encoding="utf-8")
        kwargs = dict(target_compiled_dir=root / "compiled", target_sgconfig=root / "sgconfig.yml",
                      rules_dirs=[rules], metadata_only=True)
        expected, compiled, _ = compiler.compile_rules(**kwargs)
        (compiled / ".catalog-cache.json").write_text("[" * 100_000 + "]" * 100_000, encoding="utf-8")
        try:
            actual, *_ = compiler.compile_rules(**kwargs)
            status = actual == expected
            error = ""
        except RecursionError as exc:
            status = False
            error = str(exc)
        outcomes.append(record("catalog_corruption_repaired", "excessive_json_nesting", True, status,
                               "100,000 nested JSON arrays", error=error))

    with tempfile.TemporaryDirectory(prefix="zeronit-review-dir-order-") as directory:
        root = Path(directory)
        first, second = root / "first", root / "second"
        first.mkdir()
        second.mkdir()
        (first / "one.yaml").write_text(rule_source, encoding="utf-8")
        (second / "one.yaml").write_text(rule_source.replace("danger()", "safety()"), encoding="utf-8")
        kwargs = dict(target_compiled_dir=root / "compiled", target_sgconfig=root / "sgconfig.yml",
                      metadata_only=True)
        try:
            compiler.compile_rules(rules_dirs=[first, second], **kwargs)
            authoritative = compiler.load_catalog(rules_dirs=[second, first])
            cached, *_ = compiler.compile_rules(rules_dirs=[second, first], **kwargs)
            status = cached == authoritative
        except ValueError:
            status = True  # Rejecting the duplicate ID consistently is also safe.
        outcomes.append(record("catalog_cache_key", "caller_directory_order", True, status,
                               "Load duplicate rules in caller-supplied order, then reverse it."))

    return outcomes


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", type=Path, default=ENGINE)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    results = json.dumps(run(args), indent=2) + "\n"
    if args.output:
        args.output.write_text(results, encoding="utf-8")
    else:
        print(results, end="")
