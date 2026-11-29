"""Bounded filesystem discovery; no source traversal through reparse entries."""
import os
from pathlib import Path
import stat
import time


class BoundaryError(OSError):
    """The requested filesystem coverage cannot be safely completed."""


def normal_path(value):
    text=os.fspath(value)
    if os.name=='nt':
        if text[:8].upper()=='\\\\?\\UNC\\':text='\\\\'+text[8:]
        elif text.startswith('\\\\?\\'):
            text=text[4:]
            if not os.path.isabs(text):raise BoundaryError('Unsupported extended device path')
        elif text.startswith('\\\\.\\'):raise BoundaryError('Device paths are not source targets')
    path=Path(os.path.abspath(text))
    # Native tools and ordinary Windows APIs disagree on these paths. Refuse
    # both spellings explicitly rather than report a partially enumerated tree.
    units=len(str(path).encode('utf-16-le',errors='surrogatepass'))//2 if os.name=='nt' else len(str(path))
    if os.name=='nt' and units>=260:
        raise BoundaryError(f'Windows long path refused ({units} UTF-16 units): {path}')
    return path


def _reparse(info):
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info,'st_file_attributes',0)&0x400)


def _resolved(path):
    try:return normal_path(path.resolve(strict=True))
    except (OSError,RuntimeError) as error:
        raise BoundaryError(f'Cannot resolve filesystem target {path}: {error}') from error


def checked_target(value):
    """Keep a lexical repository fence until aliases have been checked.

    Explicit aliases outside a repository retain their existing meaning: the
    caller selected that physical target. Aliases inside a repo cannot erase
    its boundary by resolving into a different tree first.
    """
    path=normal_path(value);repo=None
    for current in reversed((path,*path.parents)):
        info=current.lstat()
        if _reparse(info):
            destination=_resolved(current)
            if repo is None:return _resolved(path)
            if not destination.is_relative_to(repo):
                raise BoundaryError(f'Outside repository boundary: {current} -> {destination}')
        elif stat.S_ISDIR(info.st_mode) and (current/'.git').exists():repo=current
    return _resolved(path)


def check_entry(value, root, *, parent_checked=False):
    path=normal_path(value);info=path.lstat()
    # A top-down walk starts at a canonical root and checks every directory
    # before descent. Ordinary children then retain that canonical parent;
    # resolving all of its ancestors again is unnecessary and very expensive.
    destination=path if parent_checked and not _reparse(info) else _resolved(path)
    if not destination.is_relative_to(root):
        raise BoundaryError(f'Outside filesystem boundary: {path} -> {destination}')
    if _reparse(info):
        raise BoundaryError(f'Reparse traversal refused (cycle-safe): {path} -> {destination}')
    return info


def check_policies(root):
    for name in ('.zeronitignore','.zeronit.yaml','.zeronit.yml'):
        path=root/name
        try:path.lstat()
        except FileNotFoundError:continue
        check_entry(path,root)


def guarded_walk(root, *, excluded_dirs=(), skip_hidden=False, timeout=15):
    root=_resolved(normal_path(root))
    excluded={name.casefold() for name in excluded_dirs}
    deadline=time.monotonic()+timeout
    def failure(error):raise error
    for current,dirs,names in os.walk(root,onerror=failure,followlinks=False):
        directory=Path(current);keep=[];files=[]
        for name in dirs:
            if name.casefold() in excluded or (skip_hidden and name.startswith('.')):continue
            if time.monotonic()>deadline:raise BoundaryError('Filesystem boundary discovery timed out')
            check_entry(directory/name,root,parent_checked=True);keep.append(name)
        dirs[:]=keep
        for name in names:
            if time.monotonic()>deadline:raise BoundaryError('Filesystem boundary discovery timed out')
            if stat.S_ISREG(check_entry(directory/name,root,parent_checked=True).st_mode):files.append(name)
        yield directory,files


def check_git_tree(root):
    # Git's untracked enumeration can follow junctions itself. Validate before
    # invoking it, including ignored/dependency trees; only metadata is read.
    for _ in guarded_walk(root,excluded_dirs={'.git'}):pass
