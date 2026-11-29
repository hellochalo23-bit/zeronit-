"""Opt-in, read-only recall annotations. Loaded only when the caller requests it."""
import importlib.util
import os
from pathlib import Path


def recall_for_context(files,target_root,vault_path=None,*,max_bytes=4096):
    """Best-effort bounded recall from supplied text; never read live source.

    The explicit scan annotation API below keeps its stricter error contract.
    Review guidance is optional and absent/corrupt memory returns empty text.
    """
    try:
        directory=Path(os.environ.get('ZERONIT_MEMORY_ENGINE',r'E:\code rabbit\Error book\memory_engine'))
        storage=Path(vault_path) if vault_path else directory/'signatures.jsonl'
        module_path=directory/'system_a_episodic_vault.py'
        if not storage.is_file() or not module_path.is_file():return ''
        spec=importlib.util.spec_from_file_location('zeronit_review_recall',module_path)
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        vault=module.EpisodicVault(storage);boundary=Path(target_root).resolve()
        if boundary.is_file():boundary=boundary.parent
        found={};budget=262144
        for item in files[:64]:
            name,text=item.get('file'),item.get('text')
            if not isinstance(name,str) or not isinstance(text,str):continue
            size=len(text.encode('utf8'))
            if size>budget:continue
            budget-=size;path=Path(name)
            relative=path.relative_to(boundary).as_posix() if path.is_absolute() and path.is_relative_to(boundary) else path.name if path.is_absolute() else path.as_posix()
            for record in vault.find_guardrails(relative,text):found[record['id']]=record
        selected=[];output=''
        for record in found.values():
            candidate=vault.format_preflight_injection([*selected,record])
            if len(candidate.encode('utf8'))<=min(max_bytes,4096):
                selected.append(record);output=candidate
            if len(selected)==3:break
        return output
    except Exception:
        return ''


def recall_for_matches(matches, target_root, vault_path=None):
    directory = Path(os.environ.get('ZERONIT_MEMORY_ENGINE', r'E:\code rabbit\Error book\memory_engine'))
    module_path = directory / 'system_a_episodic_vault.py'
    spec = importlib.util.spec_from_file_location('zeronit_episodic_recall', module_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    storage = Path(vault_path) if vault_path else directory / 'signatures.jsonl'
    if not storage.is_file():
        raise ValueError('Requested episodic vault does not exist')
    vault = module.EpisodicVault(storage)
    boundary = Path(target_root).resolve()
    if boundary.is_file():
        boundary = boundary.parent
    found = {}
    for path in dict.fromkeys(Path(match.file).resolve() for match in matches):
        if path.stat().st_size > 1_000_000:
            raise ValueError('Episodic annotation source exceeds 1 MB')
        data = path.read_bytes()
        if len(data) > 1_000_000:
            raise ValueError('Episodic annotation source exceeds 1 MB')
        relative = path.relative_to(boundary).as_posix() if path.is_relative_to(boundary) else path.name
        for record in vault.find_guardrails(relative, data.decode('utf-8-sig')):
            found[record['id']] = record
    return vault.format_preflight_injection(list(found.values()))
