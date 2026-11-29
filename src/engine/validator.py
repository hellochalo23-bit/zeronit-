"""
ZeroNit Rule & Catalog Validator Engine
Verifies YAML rules and Master Error Book catalogs against JSON schemas,
Tree-sitter AST node classification matrices, metavariable binding invariants,
and R4 Transactional Circuit Breaker test assertion structures.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence

import jsonschema
import yaml

# -----------------------------------------------------------------------------
# Canonical Tree-sitter Node Kinds Matrix Across TypeScript, Python, and Swift
# Based on ZeroNit Survey 2 Authoritative Specification
# -----------------------------------------------------------------------------

CANONICAL_TREE_SITTER_KINDS: dict[str, set[str]] = {
    "typescript": {
        # 1. Calls & Invocations
        "call_expression", "new_expression",
        # 2. Assignments & Declarations
        "variable_declaration", "variable_declarator", "assignment_expression",
        "lexical_declaration",
        # 3. Function Definitions
        "function_declaration", "function_expression", "arrow_function", "method_definition",
        # 4. Imports & Exports
        "import_statement", "export_statement", "import_specifier",
        # 5. Error Handling
        "try_statement", "catch_clause", "finally_clause",
        # 6. Async & Concurrency
        "await_expression",
        # 7. Binary & Logical Expressions
        "binary_expression", "logical_expression", "unary_expression",
        # 8. Classes & Types
        "class_declaration", "interface_declaration", "type_alias_declaration",
        # Common structural nodes
        "statement_block", "if_statement", "for_statement", "for_in_statement",
        "for_of_statement", "while_statement", "return_statement", "member_expression",
        "property_identifier", "identifier", "parenthesized_expression",
        "subscript_expression", "object", "array", "expression_statement",
    },
    "javascript": {
        "call_expression", "new_expression", "variable_declaration",
        "variable_declarator", "assignment_expression", "lexical_declaration",
        "function_declaration", "function_expression", "arrow_function", "method_definition",
        "import_statement", "export_statement", "import_specifier", "try_statement",
        "catch_clause", "finally_clause", "await_expression", "binary_expression",
        "logical_expression", "unary_expression", "class_declaration", "statement_block",
        "if_statement", "for_statement", "for_in_statement", "for_of_statement",
        "while_statement", "return_statement", "member_expression", "property_identifier",
        "identifier", "expression_statement",
    },
    "python": {
        # 1. Calls & Invocations (⚠️ Python uses 'call', NOT 'call_expression')
        "call", "argument_list",
        # 2. Assignments & Declarations
        "assignment", "augmented_assignment", "named_expression",
        # 3. Function Definitions (⚠️ 'function_definition', NOT 'function_declaration')
        "function_definition", "lambda", "parameters",
        # 4. Imports & Exports
        "import_statement", "import_from_statement", "aliased_import",
        # 5. Error Handling
        "try_statement", "except_clause", "except_group_clause", "finally_clause",
        # 6. Async & Concurrency (⚠️ 'await', NOT 'await_expression')
        "await", "async_for_statement", "async_with_statement",
        # 7. Binary & Logical (⚠️ Python splits into 3 operator kinds)
        "binary_operator", "boolean_operator", "comparison_operator", "unary_operator",
        # 8. Classes & Types
        "class_definition",
        # Common structural nodes
        "block", "if_statement", "for_statement", "while_statement", "return_statement",
        "attribute", "identifier", "subscript", "dictionary", "list", "tuple",
        "with_statement", "with_clause", "with_item", "expression_statement",
    },
    "swift": {
        # 1. Calls & Invocations
        "call_expression",
        # 2. Assignments & Declarations
        "variable_declaration", "pattern_binding", "assignment", "property_declaration",
        # 3. Function Definitions
        "function_declaration", "closure_expression", "init_declaration",
        # 4. Imports & Exports
        "import_declaration",
        # 5. Error Handling (⚠️ Swift uses 'do_statement' with 'catch_block', NOT 'try_statement')
        "do_statement", "catch_block", "try_expression",
        # 6. Async & Concurrency
        "await_expression", "actor_declaration",
        # 7. Binary & Logical
        "binary_expression", "ternary_expression", "prefix_expression",
        # 8. Classes & Types
        "class_declaration", "struct_declaration", "protocol_declaration",
        "extension_declaration", "enum_declaration",
        # Common structural nodes
        "code_block", "if_statement", "guard_statement", "for_statement",
        "while_statement", "return_statement", "navigation_expression",
        "simple_identifier", "tuple_expression",
    },
}

# Aliases
CANONICAL_TREE_SITTER_KINDS["tsx"] = CANONICAL_TREE_SITTER_KINDS["typescript"]
CANONICAL_TREE_SITTER_KINDS["jsx"] = CANONICAL_TREE_SITTER_KINDS["javascript"]

# Common dialect traps to warn authors proactively
DIALECT_TRAPS: dict[str, dict[str, str]] = {
    "python": {
        "call_expression": "In Python Tree-sitter, function calls use node kind 'call', not 'call_expression'.",
        "function_declaration": "In Python Tree-sitter, functions use 'function_definition', not 'function_declaration'.",
        "await_expression": "In Python Tree-sitter, await expressions use node kind 'await', not 'await_expression'.",
        "binary_expression": "In Python Tree-sitter, expressions are split into 'binary_operator', 'comparison_operator', and 'boolean_operator'.",
        "arrow_function": "In Python Tree-sitter, anonymous functions use node kind 'lambda', not 'arrow_function'.",
    },
    "swift": {
        "try_statement": "In Swift Tree-sitter, error handling uses 'do_statement' with 'catch_block', not 'try_statement'.",
        "function_definition": "In Swift Tree-sitter, functions use node kind 'function_declaration'.",
        "lambda": "In Swift Tree-sitter, closures use node kind 'closure_expression'.",
    },
    "typescript": {
        "call": "In TypeScript Tree-sitter, calls use node kind 'call_expression', not bare 'call'.",
        "function_definition": "In TypeScript Tree-sitter, functions use 'function_declaration' or 'method_definition'.",
        "class_definition": "In TypeScript Tree-sitter, classes use 'class_declaration'.",
    },
}

# Regex to capture ast-grep metavariables ($VAR or $$$VAR)
METAVAR_REGEX = re.compile(r'\${1,3}([A-Z_][A-Z0-9_]*)')


@dataclass
class ValidationReport:
    """Detailed validation outcome for a rule or catalog."""
    target: str
    is_valid: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    rule_id: str | None = None

    def add_error(self, message: str) -> None:
        self.errors.append(message)
        self.is_valid = False

    def add_warning(self, message: str) -> None:
        self.warnings.append(message)


class ZeroNitValidator:
    """Standalone validator for ZeroNit rules and catalogs."""

    def __init__(
        self,
        rule_schema_path: str | Path | None = None,
        catalog_schema_path: str | Path | None = None,
    ) -> None:
        root = Path(__file__).resolve().parent.parent.parent
        schemas_dir = root / "schemas"

        self.rule_schema_path = (
            Path(rule_schema_path)
            if rule_schema_path is not None
            else schemas_dir / "rule.schema.json"
        )
        self.catalog_schema_path = (
            Path(catalog_schema_path)
            if catalog_schema_path is not None
            else schemas_dir / "master-error-book.schema.json"
        )

        self._rule_schema: dict[str, Any] | None = None
        self._catalog_schema: dict[str, Any] | None = None

    @property
    def rule_schema(self) -> dict[str, Any]:
        """Lazy load rule JSON schema."""
        if self._rule_schema is None:
            if not self.rule_schema_path.exists():
                raise FileNotFoundError(f"Rule schema not found at: {self.rule_schema_path}")
            self._rule_schema = json.loads(self.rule_schema_path.read_text(encoding="utf-8"))
        return self._rule_schema

    @property
    def catalog_schema(self) -> dict[str, Any]:
        """Lazy load master catalog JSON schema."""
        if self._catalog_schema is None:
            if not self.catalog_schema_path.exists():
                raise FileNotFoundError(f"Catalog schema not found at: {self.catalog_schema_path}")
            self._catalog_schema = json.loads(self.catalog_schema_path.read_text(encoding="utf-8"))
        return self._catalog_schema

    # -------------------------------------------------------------------------
    # Metavariable Extraction Utilities
    # -------------------------------------------------------------------------

    @staticmethod
    def extract_pattern_metavars(node: Any) -> set[str]:
        """Recursively extract all declared metavariables from ast-grep rule patterns."""
        metavars: set[str] = set()

        def _traverse(sub: Any) -> None:
            if isinstance(sub, dict):
                for k, v in sub.items():
                    if k in ("pattern", "inside", "has", "precedes", "follows", "not_inside", "not_has") and isinstance(v, str):
                        for match in METAVAR_REGEX.findall(v):
                            metavars.add(match)
                    elif isinstance(v, (dict, list)):
                        _traverse(v)
            elif isinstance(sub, list):
                for item in sub:
                    _traverse(item)
            elif isinstance(sub, str):
                for match in METAVAR_REGEX.findall(sub):
                    metavars.add(match)

        _traverse(node)
        return metavars

    @staticmethod
    def extract_fix_metavars(fix_content: str) -> set[str]:
        """Extract all metavariable tokens referenced inside a fix template string."""
        return set(METAVAR_REGEX.findall(fix_content))

    # -------------------------------------------------------------------------
    # Rule Validation
    # -------------------------------------------------------------------------

    def validate_rule_dict(self, data: dict[str, Any], source_label: str = "<dict>") -> ValidationReport:
        """Validate a single parsed rule dictionary across all 4 tiers."""
        report = ValidationReport(target=source_label, is_valid=True)
        rule_id = data.get("id") or data.get("rule_id")
        report.rule_id = rule_id

        # ---------------------------------------------------------------------
        # Tier 1: JSON Schema Conformance
        # ---------------------------------------------------------------------
        try:
            validator = jsonschema.Draft7Validator(self.rule_schema)
            schema_errors = list(validator.iter_errors(data))
            for se in schema_errors:
                path = ".".join(str(p) for p in se.path) if se.path else "root"
                report.add_error(f"Schema Violation at '{path}': {se.message}")
        except Exception as e:
            report.add_error(f"Schema Validation Failure: {e}")

        # ---------------------------------------------------------------------
        # Tier 2: Tree-sitter Node Kind & Dialect Trap Validation
        # ---------------------------------------------------------------------
        language = data.get("language")
        kinds_to_check: list[str] = []

        # Check singular kind
        if "tree_sitter_node_kind" in data and isinstance(data["tree_sitter_node_kind"], str):
            kinds_to_check.append(data["tree_sitter_node_kind"])

        # Check in rule object
        rule_obj = data.get("rule")
        if isinstance(rule_obj, dict) and "kind" in rule_obj and isinstance(rule_obj["kind"], str):
            kinds_to_check.append(rule_obj["kind"])

        # Check in astPattern
        ast_pattern = data.get("astPattern") or data.get("ast_pattern") or {}
        if isinstance(ast_pattern, dict):
            plural_kinds = ast_pattern.get("rootNodeKinds") or ast_pattern.get("root_node_kinds") or []
            if isinstance(plural_kinds, list):
                for pk in plural_kinds:
                    if isinstance(pk, str):
                        kinds_to_check.append(pk)

        if language and language in CANONICAL_TREE_SITTER_KINDS:
            known_kinds = CANONICAL_TREE_SITTER_KINDS[language]
            traps = DIALECT_TRAPS.get(language, {})

            for k in kinds_to_check:
                if k in traps:
                    report.add_error(f"Tree-sitter Dialect Trap on '{k}': {traps[k]}")
                elif k not in known_kinds and not k.startswith("unknown"):
                    report.add_warning(
                        f"Non-canonical Tree-sitter kind '{k}' for {language}. "
                        f"Ensure this exists in the tree-sitter-{language} grammar."
                    )

        # ---------------------------------------------------------------------
        # Tier 3: Metavariable Binding Integrity
        # ---------------------------------------------------------------------
        fix_template: str | None = None
        if "fix" in data and isinstance(data["fix"], str):
            fix_template = data["fix"]
        elif "drop_in_fix" in data and isinstance(data["drop_in_fix"], dict):
            fix_template = data["drop_in_fix"].get("after") or data["drop_in_fix"].get("fix_template")
        elif "prescribedFix" in data and isinstance(data["prescribedFix"], dict):
            fix_template = data["prescribedFix"].get("after") or data["prescribedFix"].get("fixTemplate")

        if fix_template:
            # Gather bound metavariables from rule / astPattern
            matcher = data.get('matcher')
            catalog_rule = matcher.get('rule') if isinstance(matcher, dict) else None
            pattern_scope = (data.get("rule") or catalog_rule
                             or data.get("ast_grep_pattern") or ast_pattern)
            bound_vars = self.extract_pattern_metavars(pattern_scope)

            # Include variables defined in transform
            transform_obj = data.get("transform")
            if isinstance(transform_obj, dict):
                bound_vars.update(transform_obj.keys())

            fix_vars = self.extract_fix_metavars(fix_template)

            # Ignore non-capturing wildcard metavariables (e.g. $_, $_VAL)
            unbound_vars = {v for v in (fix_vars - bound_vars) if not v.startswith("_")}

            if unbound_vars:
                report.add_error(
                    f"Metavariable Binding Error: fix references unbound variable(s): {sorted(list(unbound_vars))}. "
                    f"Bound variables in pattern: {sorted(list(bound_vars))}"
                )

        # ---------------------------------------------------------------------
        # Tier 4: Circuit Breaker Test Assertion Structure
        # ---------------------------------------------------------------------
        circuit_breaker = data.get("circuit_breaker") or data.get("circuitBreaker")
        test_assertions = data.get("test_assertions") or data.get("testAssertions") or []
        single_ta = data.get("test_assertion")

        # The production verifier executes these paired examples for catalog rules.
        # This is structural validation only; it does not assert they passed a scan.
        samples = data.get('prescribedFix', {})
        paired_examples = (isinstance(data.get('matcher'), dict)
                           and bool(data['matcher'].get('rule'))
                           and isinstance(samples, dict)
                           and all(isinstance(samples.get(key), str) and samples[key].strip()
                                   for key in ('before', 'after')))
        has_assertions = bool(circuit_breaker or test_assertions or single_ta or paired_examples)
        if not has_assertions:
            report.add_warning("Rule provides no test_assertions or circuit_breaker validation harness.")

        if circuit_breaker and isinstance(circuit_breaker, dict):
            defective = circuit_breaker.get("defectiveSnippet") or circuit_breaker.get("defective_snippet")
            postfix = circuit_breaker.get("postFixSnippet") or circuit_breaker.get("post_fix_snippet")
            va = circuit_breaker.get("verificationAssertions") or circuit_breaker.get("verification_assertions")

            if not defective:
                report.add_error("Circuit breaker missing 'defectiveSnippet'.")
            if not postfix:
                report.add_error("Circuit breaker missing 'postFixSnippet'.")
            if not va or not isinstance(va, dict):
                report.add_error("Circuit breaker missing 'verificationAssertions' object.")
            elif "zeroMatchInvariant" not in va and "zero_match_invariant" not in va:
                report.add_warning("Circuit breaker verificationAssertions should specify 'zeroMatchInvariant: true'.")

        return report

    def validate_rule_file(self, file_path: str | Path) -> ValidationReport:
        """Load and validate a single rule YAML file."""
        path = Path(file_path)
        if not path.exists():
            report = ValidationReport(target=str(path), is_valid=False)
            report.add_error(f"Rule file does not exist: {path}")
            return report

        try:
            content = path.read_text(encoding="utf-8")
            documents = list(yaml.safe_load_all(content))
        except Exception as e:
            report = ValidationReport(target=str(path), is_valid=False)
            report.add_error(f"YAML Parse Error: {e}")
            return report

        if len(documents) == 1 and isinstance(documents[0], dict):
            return self.validate_rule_dict(documents[0], source_label=str(path))

        report = ValidationReport(target=str(path), is_valid=True)
        if not documents:
            report.add_error("Expected at least one YAML rule document.")
        for index, data in enumerate(documents, start=1):
            label = f"Document {index}"
            if not isinstance(data, dict):
                report.add_error(f"{label}: Expected root YAML mapping/dict, got: {type(data).__name__}")
                continue
            child = self.validate_rule_dict(data, source_label=str(path))
            if child.rule_id:
                label += f" ({child.rule_id})"
            for error in child.errors:
                report.add_error(f"{label}: {error}")
            for warning in child.warnings:
                report.add_warning(f"{label}: {warning}")
        return report

    # -------------------------------------------------------------------------
    # Catalog Validation
    # -------------------------------------------------------------------------

    def validate_catalog_dict(self, data: dict[str, Any], source_label: str = "<catalog>") -> ValidationReport:
        """Validate a compiled Master Catalog against Draft 2020-12 schema."""
        report = ValidationReport(target=source_label, is_valid=True)

        try:
            validator = jsonschema.Draft202012Validator(self.catalog_schema)
            errors = list(validator.iter_errors(data))
            for err in errors:
                path = ".".join(str(p) for p in err.path) if err.path else "root"
                report.add_error(f"Catalog Schema Violation at '{path}': {err.message}")
        except Exception as e:
            report.add_error(f"Catalog Validation Failure: {e}")

        # Validate invertedIndex structure
        inverted_index = data.get("invertedIndex")
        if isinstance(inverted_index, dict):
            for lang, node_map in inverted_index.items():
                if not isinstance(node_map, dict):
                    report.add_error(f"invertedIndex[{lang}] must be a mapping of AST node kinds to entries.")
                else:
                    for node_kind, entries in node_map.items():
                        if not isinstance(entries, list):
                            report.add_error(f"invertedIndex[{lang}][{node_kind}] must be a list of InvertedIndexEntry objects.")

        return report

    def validate_catalog_file(self, file_path: str | Path) -> ValidationReport:
        """Load and validate a compiled master catalog JSON file."""
        path = Path(file_path)
        if not path.exists():
            report = ValidationReport(target=str(path), is_valid=False)
            report.add_error(f"Catalog file does not exist: {path}")
            return report

        try:
            content = path.read_text(encoding="utf-8")
            data = json.loads(content)
        except Exception as e:
            report = ValidationReport(target=str(path), is_valid=False)
            report.add_error(f"JSON Parse Error: {e}")
            return report

        if not isinstance(data, dict):
            report = ValidationReport(target=str(path), is_valid=False)
            report.add_error(f"Expected root JSON object, got: {type(data).__name__}")
            return report

        return self.validate_catalog_dict(data, source_label=str(path))

    # -------------------------------------------------------------------------
    # Directory Scan Utility
    # -------------------------------------------------------------------------

    def validate_directory(self, dir_path: str | Path, recursive: bool = True) -> list[ValidationReport]:
        """Scan a directory and validate all .yml and .yaml rule files."""
        path = Path(dir_path)
        if not path.exists():
            return [ValidationReport(target=str(path), is_valid=False, errors=[f"Directory not found: {path}"])]

        pattern = "**/*.y*ml" if recursive else "*.y*ml"
        rule_files = list(path.glob(pattern))
        reports: list[ValidationReport] = []

        for rf in sorted(rule_files):
            reports.append(self.validate_rule_file(rf))

        return reports


# Convenience alias
RuleValidator = ZeroNitValidator


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for standalone rule and catalog validation."""
    parser = argparse.ArgumentParser(
        description="ZeroNit Master Error Book Rule & Catalog Validator Engine"
    )
    parser.add_argument(
        "target",
        help="Path to rule file, directory of rules, or catalog JSON file",
    )
    parser.add_argument(
        "--catalog",
        action="store_true",
        help="Validate target as a compiled Master Error Book catalog JSON file",
    )
    parser.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="Display warnings alongside errors",
    )

    args = parser.parse_args(argv)
    validator = ZeroNitValidator()
    target_path = Path(args.target)

    if not target_path.exists():
        print(f"Error: Target '{target_path}' does not exist.", file=sys.stderr)
        return 1

    reports: list[ValidationReport] = []

    if args.catalog or target_path.suffix == ".json":
        reports.append(validator.validate_catalog_file(target_path))
    elif target_path.is_dir():
        reports = validator.validate_directory(target_path)
    else:
        reports.append(validator.validate_rule_file(target_path))

    failed = 0
    passed = 0

    print("=" * 70)
    print("🔍 ZERONIT MASTER ERROR BOOK VALIDATION RUNNER")
    print("=" * 70)

    for rep in reports:
        if rep.is_valid:
            passed += 1
            status_tag = "✅ PASS"
            print(f"{status_tag}: {rep.target} (ID: {rep.rule_id or 'N/A'})")
            if args.verbose and rep.warnings:
                for w in rep.warnings:
                    print(f"   ⚠️  Warning: {w}")
        else:
            failed += 1
            status_tag = "❌ FAIL"
            print(f"{status_tag}: {rep.target} (ID: {rep.rule_id or 'N/A'})")
            for err in rep.errors:
                print(f"   ❌ Error: {err}")
            if args.verbose and rep.warnings:
                for w in rep.warnings:
                    print(f"   ⚠️  Warning: {w}")

    print("=" * 70)
    total = len(reports)
    print(f"SUMMARY: {passed}/{total} passed, {failed}/{total} failed.")
    print("=" * 70)

    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
