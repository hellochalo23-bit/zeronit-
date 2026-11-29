/**
 * ZeroNit Master Error Book & Defect Catalog TypeScript Definitions
 * Compatible with zero-dependency static bundling in Node.js / Deno / Bun / WebAssembly
 * Architecture: ADR-004 3-Level Inverted Index & 7-Variable Defect Rule Formula
 */

/** Target programming languages supported by ZeroNit Master Error Book */
export type SupportedLanguage = 
  | 'typescript' 
  | 'javascript' 
  | 'python' 
  | 'swift' 
  | 'go' 
  | 'rust';

/**
 * ADR-004 Defect Execution Classes:
 * - CLASS_A_SYNTACTIC: 100% deterministic AST match via ast-grep ($0.00, 1-2 ms)
 * - CLASS_B_TAINT: Symbol table & call-graph reachability trace ($0.00, 5-15 ms)
 * - CLASS_C_SEMANTIC: 1-shot Micro-Verifier LLM evaluation of candidate rules ($0.0002, 400 ms)
 */
export type DefectClass = 
  | 'CLASS_A_SYNTACTIC'
  | 'CLASS_B_TAINT'
  | 'CLASS_C_SEMANTIC';

/** Standardized defect failure taxonomy categories */
export type DefectCategory = 
  | 'RACE_CONDITION'
  | 'MEMORY_LEAK'
  | 'SECURITY_VULN'
  | 'FATAL_CRASH'
  | 'DATA_LOSS'
  | 'RESOURCE_EXHAUSTION'
  | 'DEADLOCK'
  | 'LOGIC_ERROR'
  | 'API_MISUSE';

/** Linter severity levels */
export type DefectSeverity = 
  | 'CRITICAL' 
  | 'HIGH' 
  | 'MEDIUM' 
  | 'LOW';

/** Scope of AST/code replacement applied by prescribed fix */
export type ReplacementScope = 
  | 'SURGICAL_BLOCK_REPLACE' 
  | 'LINE_REPLACE' 
  | 'WRAP_BLOCK';

/** Fix remediation strategy */
export type FixStrategy = 
  | 'ast_transform' 
  | 'replacement';

/**
 * Variable 3: AST-Grep Relational Matcher Formula
 * Relational AST pattern definition for deterministic CPU matching
 */
export interface ASTPatternDefinition {
  /** Tree-sitter root AST node kinds triggering this rule (e.g. ['call_expression']) */
  rootNodeKinds: string[];
  /** Primary structural AST pattern string in ast-grep syntax */
  pattern: string;
  /** Ancestor traversal: node must be inside this matching pattern */
  inside?: string;
  /** Ancestor negative constraint: node must NOT be inside this matching pattern */
  notInside?: string;
  /** Descendant traversal: node must contain a descendant matching this pattern */
  has?: string;
  /** Descendant negative constraint: node must NOT contain this descendant */
  notHas?: string;
  /** Sequential sibling traversal: node must precede this sibling */
  precedes?: string;
  /** Sequential sibling traversal: node must follow this sibling */
  follows?: string;
  /** Boundary termination rule for relational traversals (default: 'end') */
  stopBy?: string;
}

/**
 * Variable 6: Prescribed Minimal Diff
 * Deterministic before/after template for drop-in remediation
 */
export interface PrescribedFix {
  /** Defective code snippet template */
  before: string;
  /** Verified repaired code snippet template */
  after: string;
  /** Granular surgical scope of replacement */
  scope: ReplacementScope;
  /** Fix transformation strategy */
  strategy?: FixStrategy;
  /** Raw ast-grep fix string template with metavariables (e.g. $VAR) */
  fixTemplate?: string;
}

/**
 * Variable 4 & 5 & 7: Surgical Diagnostic Packet Definition
 * 5-part turnkey promptbox injection payload feeding Claude Code / Codex
 */
export interface DiagnosticPacketDefinition {
  /** 👑 Variable 4: "Explain Like I'm a Founder" 1-sentence plain-English business risk */
  founderImpact: string;
  /** Variable 5: Forensic Causal Why explaining runtime failure physics */
  causalWhy: string;
  /** Variable 6: Minimal drop-in code fix */
  prescribedFix: PrescribedFix;
  /** Variable 7: Negative constraints forbidding surrounding code churn or rewrite */
  prohibitedModifications: string[];
  /** Variable 7: Executable test verification directive for developer terminal */
  verificationDirective: string;
  /** Optional 1-shot prompt for Class C semantic micro-verifier */
  semanticMicroPrompt?: string;
}

/** Individual unit test assertion validating rule correctness */
export interface RuleTestAssertion {
  /** Assertion type */
  type: 'POSITIVE_MATCH' | 'NEGATIVE_PASS' | 'CIRCUIT_BREAKER';
  /** Human-readable description of test case */
  description: string;
  /** Code snippet tested against the rule */
  codeSnippet: string;
  /** Expected match outcome: true for positive matches, false for negative passes */
  expectedMatch: boolean;
  /** Expected line number of defect match */
  expectedLine?: number;
}

/**
 * R4: 4-Part Transactional Circuit Breaker Assertion
 * Guarantees defective -> match -> fix -> 0 matches idempotence
 */
export interface CircuitBreakerTestAssertion {
  ruleId: string;
  /** 1. Defective snippet reproducing the runtime bug */
  defectiveSnippet: string;
  /** 2. Expected match properties */
  expectedMatch: {
    matchedNodeKind?: string;
    capturedMetavariables?: Record<string, string>;
  } | boolean;
  /** 3. Post-fix snippet after applying ast-grep autofix */
  postFixSnippet: string;
  /** 4. Verification checks */
  verificationAssertions: {
    /** Re-scanning postFixSnippet with original rule MUST yield 0 matches */
    zeroMatchInvariant: boolean;
    /** postFixSnippet must parse cleanly with 0 syntax errors */
    syntaxTreeValid: boolean;
    /** Optional test command to execute in sandbox */
    runtimeExecutionCommand?: string;
  };
}

/**
 * Complete 7-Variable Defect Rule Specification
 * Authoritative entity for all rules in ZeroNit Master Error Book
 */
export interface DefectRule {
  /** Unique kebab-case rule identifier (e.g. 'ts-concurrency-001') */
  id: string;
  /** Target programming language */
  language: SupportedLanguage;
  /** Defect execution class */
  defectClass: DefectClass;
  /** Defect category taxonomy */
  category: DefectCategory;
  /** Defect severity */
  severity: DefectSeverity;
  /** Short technical title */
  title: string;
  /** Rule author or organization */
  author?: string;
  /** Level 2: Fast filter Aho-Corasick literal substring tokens */
  markerTokens: string[];
  /** Level 3: Relational AST pattern formula */
  astPattern: ASTPatternDefinition;
  /** Surgical diagnostic packet payload */
  diagnosticPacket: DiagnosticPacketDefinition;
  /** Test assertions for rule validation */
  testAssertions: RuleTestAssertion[];
  /** R4 Transactional Circuit Breaker assertion */
  circuitBreaker?: CircuitBreakerTestAssertion;
  /** Tag keywords for search and filtering */
  tags: string[];
  /** Rule activation status */
  enabled?: boolean;
  /** Monotonic revision version */
  version?: number;
}

/**
 * Level 3 Inverted Index Leaf Entry
 * Stored in Level 2 AST node kind bucket
 */
export interface InvertedIndexEntry {
  /** Target rule ID */
  ruleId: string;
  /** Defect class for routing */
  defectClass: DefectClass;
  /** Fast filter token */
  markerToken: string;
  /** SHA256 of canonical AST pattern for fast deduplication */
  signatureHash: string;
  /** Priority ordering weight (higher runs first) */
  priority: number;
}

/**
 * ADR-004 3-Level Inverted Index Hierarchy:
 * - Level 1: Language Scope (`typescript`, `python`, `swift`)
 * - Level 2: Tree-sitter AST Root Node Kind (`call_expression`, `assignment`, etc.)
 * - Level 3: Array of candidate InvertedIndexEntry objects
 */
export type InvertedIndexHierarchy = Record<
  SupportedLanguage,
  Record<string, InvertedIndexEntry[]>
>;

/**
 * ZeroNit Master Error Book Catalog
 * Zero-dependency compiled artifact for CLI, WASM, or static embedding
 */
export interface MasterCatalog {
  /** Catalog schema version */
  version: string;
  /** Timestamp of compilation */
  generatedAt: string;
  /** SHA256 integrity hash of catalog content */
  catalogChecksum: string;
  /** Map of ruleId -> DefectRule */
  rules: Record<string, DefectRule>;
  /** ADR-004 3-Level Inverted Index */
  invertedIndex: InvertedIndexHierarchy;
}

/** Candidate rule match returned by inverted index query */
export interface CandidateMatchResult {
  ruleId: string;
  defectClass: DefectClass;
  matchedNodeKind: string;
  markerToken: string;
  priority: number;
}

/** Request payload for AST node matching */
export interface NodeQueryRequest {
  language: SupportedLanguage;
  astRootNodeKind: string;
  sourceText?: string;
  defectClass?: DefectClass;
}

/** Formatted promptbox payload ready for injection into Claude Code / Codex */
export interface SurgicalPromptBoxPayload {
  ruleId: string;
  filePath: string;
  lineRange: [number, number];
  founderImpact: string;
  causalWhy: string;
  minimalDiffBefore: string;
  minimalDiffAfter: string;
  prohibitedModifications: string[];
  verificationCommand: string;
}
