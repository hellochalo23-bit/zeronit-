"""
ZeroNit Rule Compiler & Catalog Indexer
=======================================
Compiles 7-variable Master Error Book YAML rules into optimized ast-grep rules
and maintains an in-memory lookup catalog.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, List, Tuple
import yaml


class CatalogLoader(getattr(yaml, "CSafeLoader", yaml.SafeLoader)):
    def construct_mapping(self, node, deep=False):
        mapping = super().construct_mapping(node, deep=deep)
        if len(mapping) != len(node.value):
            raise ValueError(f"Duplicate YAML key near line {node.start_mark.line + 1}")
        return mapping


SAFE_LOADER = CatalogLoader
SAFE_DUMPER = getattr(yaml, 'CSafeDumper', yaml.SafeDumper)


ROOT = Path(__file__).resolve().parent.parent.parent
RULES_DIR_VOL1 = ROOT / "rules" / "volume-1-typescript"
RULES_DIR_VOL2 = ROOT / "rules" / "volume-2-python"
COMPILED_DIR = ROOT / ".compiled_rules"
SG_CONFIG_PATH = ROOT / "sgconfig.yml"
PROTOTYPE_COMPILED_DIR = ROOT / ".compiled_rules_with_prototypes"
PROTOTYPE_SG_CONFIG_PATH = ROOT / "sgconfig.prototypes.yml"
CERTIFIED_RULE_DIRS = frozenset({
    "domain-1-concurrency", "domain-2-frameworks", "domain-3-leaks", "domain-4-logic-traps", "domain-5-security",
})
PROTOTYPE_RULE_DIRS = frozenset({"volume-1-typescript", "volume-2-python"})
LEARNED_RULE_DIR = 'learned'


def _source_files(rules_dirs, include_prototypes):
    if rules_dirs is None:
        names = CERTIFIED_RULE_DIRS | PROTOTYPE_RULE_DIRS if include_prototypes else CERTIFIED_RULE_DIRS
        rules_dirs = [ROOT / 'rules' / name for name in sorted(names | {LEARNED_RULE_DIR})]
    return [p for directory in rules_dirs for p in sorted([*directory.glob('*.yaml'), *directory.glob('*.yml')])
            if not (directory.name in PROTOTYPE_RULE_DIRS and p.name.startswith('volume-') and 'batch' in p.name)]


def _fingerprint(paths):
    result = []
    for path in paths:
        before = path.stat()
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        after = path.stat()
        if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
            raise OSError(f'Rule input changed while reading: {path}')
        result.append([str(path.absolute()), after.st_size, after.st_mtime_ns, digest])
    return result


def _native_files(compiled_dir):
    paths=sorted([*compiled_dir.rglob('*.yml'),*compiled_dir.rglob('*.yaml')],key=str)
    boundary=compiled_dir.resolve()
    parents={p.parent for p in paths if p.parent!=compiled_dir}
    if any(p.is_symlink() for p in paths) or any(not parent.resolve().is_relative_to(boundary) for parent in parents):
        raise OSError('Compiled rule output escapes its directory')
    return paths


def language_bundle(compiled_dir, language):
    name=hashlib.sha256(language.encode('utf8')).hexdigest()[:16]
    return compiled_dir / ('.language-'+name+'.rule')


def _cache_payload(catalog, sources, compiled_dir, sgconfig):
    return dict(version=1, compiler=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                sources=sources, outputs=_fingerprint(_native_files(compiled_dir) + sorted(compiled_dir.glob('.language-*.rule')) +
                    [sgconfig, compiled_dir / '.state_hash']), catalog=catalog)


def _read_scanner_cache(cache, sources, compiled_dir, sgconfig):
    try:
        envelope = json.loads(cache.read_text(encoding='utf8'))
        payload = envelope['payload']
        if hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest() != envelope['sha256']:
            return None
        expected = _cache_payload({}, sources, compiled_dir, sgconfig)
        if any(payload[key] != expected[key] for key in ('version', 'compiler', 'sources', 'outputs')):
            return None
        catalog = payload['catalog']
        if (not isinstance(catalog, dict) or not catalog or
                {compiled_dir / (rid+'.yml') for rid in catalog} != set(_native_files(compiled_dir)) or
                any(not isinstance(doc,dict) or doc.get('id')!=rid or
                    not isinstance(doc.get('matcher'),dict) or not doc['matcher'].get('rule')
                    for rid,doc in catalog.items())):
            return None
        if _compute_state_hash(catalog) != (compiled_dir/'.state_hash').read_text(encoding='utf8').strip():
            return None
        if set(compiled_dir.glob('.language-*.rule')) != {language_bundle(compiled_dir,str(doc.get('language','typescript')).lower()) for doc in catalog.values()}:
            return None
        return catalog
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return None


def _write_scanner_cache(cache, payload):
    envelope = dict(payload=payload, sha256=hashlib.sha256(
        json.dumps(payload, sort_keys=True).encode()).hexdigest())
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf8', dir=cache.parent, delete=False) as out:
            temporary = Path(out.name)
            json.dump(envelope, out)
        _replace_file(temporary, cache)
    finally:
        if temporary:
            temporary.unlink(missing_ok=True)


def load_catalog(rules_dirs: List[Path] | None = None, include_prototypes: bool = False,
                 *, include_learned: bool = True) -> Dict[str, Dict[str, Any]]:
    """
    Load all 7-variable defect rules into an in-memory catalog dictionary indexed by rule ID.
    """
    if rules_dirs is None:
        rules_root = ROOT / "rules"
        allowed = CERTIFIED_RULE_DIRS | PROTOTYPE_RULE_DIRS if include_prototypes else CERTIFIED_RULE_DIRS
        rules_dirs = [rules_root / name for name in sorted(allowed)]
        if include_learned:
            rules_dirs.append(rules_root / LEARNED_RULE_DIR)
        
    catalog: Dict[str, Dict[str, Any]] = {}
    
    required = {"id", "language", "matcher", "category", "severity", "founderImpact",
                "causalWhy", "prescribedFix", "guardrails"}
    for rdir in rules_dirs:
        learned = rdir.name == LEARNED_RULE_DIR
        production = learned or rdir.name in CERTIFIED_RULE_DIRS
        files = _source_files([rdir], include_prototypes)
        if production and not files:
            raise ValueError(f"Missing or empty production rule directory: {rdir}")
        for fpath in files:
            try:
                with fpath.open(encoding="utf8") as source:
                    docs = list(yaml.load_all(source, Loader=SAFE_LOADER))
                if not docs:
                    raise ValueError("Empty rule file")
                for doc in docs:
                    if not isinstance(doc, dict) or not isinstance(doc.get("id"), str):
                        raise ValueError("Expected a rule mapping with a string ID")
                    rule_id = doc["id"]
                    if production:
                        pattern = r"learned-[A-Za-z0-9_-]+" if learned else r"[A-Za-z0-9_-]+"
                        fix = doc.get("prescribedFix")
                        if (not required <= doc.keys() or not re.fullmatch(pattern, rule_id)
                                or any(not isinstance(doc[k], str) or not doc[k].strip()
                                       for k in ("language", "category", "severity", "founderImpact", "causalWhy"))
                                or doc["language"].lower() not in {"typescript", "tsx", "javascript", "python", "ruby"}
                                or not isinstance(doc["guardrails"], dict)
                                or not isinstance(doc["matcher"], dict)
                                or not isinstance(doc["matcher"].get("rule"), dict)
                                or not doc["matcher"]["rule"]
                                or not isinstance(fix, dict)
                                or any(not isinstance(fix.get(k), str) or not fix[k].strip()
                                       for k in ("before", "after"))):
                            raise ValueError(f"Invalid production rule: {rule_id}")
                    if rule_id in catalog:
                        raise ValueError(f"Duplicate catalog rule ID: {rule_id}")
                    catalog[rule_id] = doc
            except (OSError, ValueError, yaml.YAMLError) as exc:
                raise ValueError(f"Cannot load rules from {fpath}: {exc}") from exc

    return catalog


def _compute_state_hash(catalog: Dict[str, Dict[str, Any]]) -> str:
    """Compute deterministic hash of all emitted rule fields."""
    normalized = {}
    for rule_id, doc in catalog.items():
        normalized[rule_id] = {
            "id": doc.get("id"),
            "language": str(doc.get("language", "typescript")).lower(),
            "severity": doc.get("severity", "CRITICAL"),
            "category": doc.get("category", "UNKNOWN"),
            "founderImpact": doc.get("founderImpact", ""),
            "matcher": doc.get("matcher", {}).get("rule", {}),
            "nativeOptions": {key: doc.get(key, doc.get('matcher', {}).get(key))
                              for key in ('constraints', 'utils', 'transform', 'fix')},
        }
    state_str = json.dumps(normalized, sort_keys=True)
    return hashlib.sha256(state_str.encode("utf-8")).hexdigest()



@contextmanager
def _catalog_guard(directory, timeout=20.0):
    """Serialize on-demand publishers; OS releases the lock if a writer exits."""
    directory=Path(directory)
    directory.mkdir(parents=True,exist_ok=True)
    lock=directory/".compile.lock"
    with lock.open("a+b") as handle:
        if lock.stat().st_size==0:
            handle.write(b"0")
            handle.flush()
        deadline=time.monotonic()+timeout
        while True:
            handle.seek(0)
            try:
                if os.name=="nt":
                    import msvcrt
                    msvcrt.locking(handle.fileno(),msvcrt.LK_NBLCK,1)
                else:
                    import fcntl
                    fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB)
                break
            except (OSError,BlockingIOError):
                if time.monotonic()>=deadline:
                    raise TimeoutError("Catalog publication lock timed out")
                time.sleep(.02)
        try:
            yield
        finally:
            handle.seek(0)
            if os.name=="nt":
                import msvcrt
                msvcrt.locking(handle.fileno(),msvcrt.LK_UNLCK,1)
            else:
                import fcntl
                fcntl.flock(handle,fcntl.LOCK_UN)


def _replace_file(source, destination, *, timeout=2.0):
    # Windows native readers may omit FILE_SHARE_DELETE. Retain the old file
    # while waiting for their short-lived handle; never unlink it to retry.
    deadline=time.monotonic()+timeout
    while True:
        try:
            os.replace(source,destination)
            return
        except PermissionError as error:
            if (os.name!='nt' or getattr(error,'winerror',None) not in (5,32,33)
                    or time.monotonic()>=deadline):
                raise
            time.sleep(.01)


def _atomic_text(path, text):
    path=Path(path)
    temporary=None
    try:
        with tempfile.NamedTemporaryFile(mode="w",encoding="utf8",dir=path.parent,suffix=".tmp",delete=False) as out:
            temporary=Path(out.name)
            out.write(text)
        _replace_file(temporary,path)
    finally:
        if temporary:
            temporary.unlink(missing_ok=True)


def compile_rules(target_compiled_dir=None,target_sgconfig=None,rules_dirs=None,force=False,
                  include_prototypes=False,*,metadata_only=False):
    directory=target_compiled_dir or (PROTOTYPE_COMPILED_DIR if include_prototypes else COMPILED_DIR)
    config=target_sgconfig or (PROTOTYPE_SG_CONFIG_PATH if include_prototypes else SG_CONFIG_PATH)
    if metadata_only and not force:
        sources=_fingerprint(_source_files(rules_dirs,include_prototypes))
        cached=_read_scanner_cache(directory/".catalog-cache.json",sources,directory,config)
        if cached is not None:
            return cached,directory,config
    with _catalog_guard(directory):
        return _compile_rules(target_compiled_dir,target_sgconfig,rules_dirs,force,include_prototypes,
                              metadata_only=metadata_only)

def _compile_rules(
    target_compiled_dir: Path | None = None,
    target_sgconfig: Path | None = None,
    rules_dirs: List[Path] | None = None,
    force: bool = False,
    include_prototypes: bool = False,
    *, metadata_only: bool = False,
) -> Tuple[Dict[str, Dict[str, Any]], Path, Path]:
    """
    Compile catalog rules into native ast-grep rule YAML files and generate sgconfig.yml.
    Returns (catalog, compiled_dir, sgconfig_path).
    """
    compiled_dir = target_compiled_dir or (PROTOTYPE_COMPILED_DIR if include_prototypes else COMPILED_DIR)
    sgconfig_path = target_sgconfig or (PROTOTYPE_SG_CONFIG_PATH if include_prototypes else SG_CONFIG_PATH)
    
    compiled_dir.mkdir(parents=True, exist_ok=True)
    cache = compiled_dir / '.catalog-cache.json'
    sources = None
    if metadata_only:
        sources = _fingerprint(_source_files(rules_dirs, include_prototypes))
        if not force:
            cached = _read_scanner_cache(cache, sources, compiled_dir, sgconfig_path)
            if cached is not None:
                return cached, compiled_dir, sgconfig_path
        # A damaged native output or cache must be rebuilt, even if semantic hash agrees.
        force = True
    catalog = load_catalog(rules_dirs, include_prototypes=include_prototypes)
    
    if not catalog:
        # Avoid destroying existing compiled output if disk read failed
        if sgconfig_path.is_file() and not metadata_only:
            return catalog, compiled_dir, sgconfig_path

    state_hash = _compute_state_hash(catalog)
    hash_file = compiled_dir / ".state_hash"
    
    # Verify both hash match AND physical existence of all expected outputs
    outputs_exist = (
        sgconfig_path.is_file() and 
        set(_native_files(compiled_dir)) == {compiled_dir / (rid+'.yml') for rid in catalog} and
        all((compiled_dir / f"{rid}.yml").is_file() for rid in catalog.keys())
        and set(compiled_dir.glob('.language-*.rule')) == {language_bundle(compiled_dir,str(doc.get('language','typescript')).lower()) for doc in catalog.values()}
    )
    
    if not force and outputs_exist and hash_file.is_file():
        try:
            if hash_file.read_text(encoding="utf-8").strip() == state_hash:
                return catalog, compiled_dir, sgconfig_path
        except Exception:
            pass

    # Clean up obsolete compiled rule files that were removed from catalog
    active_filenames = {f"{rid}.yml" for rid in catalog.keys()}
    for existing_file in _native_files(compiled_dir):
        if existing_file.parent!=compiled_dir or existing_file.name not in active_filenames:
            try:
                existing_file.unlink()
            except Exception:
                pass

    # Write native ast-grep rule files
    bundles={}
    for rule_id, doc in catalog.items():
        matcher = doc.get("matcher", {})
        rule_spec = matcher.get("rule")
        if not rule_spec:
            continue
            
        lang = str(doc.get("language", "typescript")).lower()
        impact = doc.get("founderImpact", "Defect detected")
        severity = {'critical':'error','high':'error','error':'error','medium':'warning',
                    'warning':'warning','warn':'warning','low':'info','info':'info','hint':'info'}.get(
                        str(doc.get('severity','CRITICAL')).lower(), 'warning')
        
        sg_rule = {
            "id": rule_id,
            "language": lang,
            "rule": rule_spec,
            "message": impact,
            "severity": severity,
            "metadata": {
                "category": doc.get("category", "UNKNOWN"),
                "severity": doc.get("severity", "CRITICAL"),
            }
        }
        # Preserve the semantics that the learned-rule compiler gate tested.
        for key in ('constraints', 'utils', 'transform', 'fix'):
            if key in doc or key in matcher:
                sg_rule[key] = doc.get(key, matcher.get(key))
        
        rule_file = compiled_dir / f"{rule_id}.yml"
        _atomic_text(rule_file,yaml.dump(sg_rule,sort_keys=False,Dumper=SAFE_DUMPER))
        bundles.setdefault(lang,[]).append(sg_rule)

    active_bundles={language_bundle(compiled_dir,language) for language in bundles}
    for language,documents in bundles.items():
        _atomic_text(language_bundle(compiled_dir,language),
                     yaml.dump_all(documents,sort_keys=False,Dumper=SAFE_DUMPER))
    for old_bundle in compiled_dir.glob(".language-*.rule"):
        if old_bundle not in active_bundles:
            old_bundle.unlink()
            
    # Write sgconfig.yml
    try:
        rel_rule_dir = compiled_dir.relative_to(sgconfig_path.parent)
    except ValueError:
        rel_rule_dir = compiled_dir
        
    sg_config = {
        "ruleDirs": [str(rel_rule_dir).replace("\\", "/")]
    }
    _atomic_text(sgconfig_path,yaml.dump(sg_config,sort_keys=False,Dumper=SAFE_DUMPER))
    _atomic_text(hash_file,state_hash)
    if metadata_only:
        if sources != _fingerprint(_source_files(rules_dirs, include_prototypes)):
            raise OSError('Rule sources changed during compilation; retry the scan')
        try:
            _write_scanner_cache(cache, _cache_payload(catalog, sources, compiled_dir, sgconfig_path))
        except OSError:
            pass  # Cache persistence is optional; this invocation has freshly compiled rules.
    return catalog, compiled_dir, sgconfig_path
