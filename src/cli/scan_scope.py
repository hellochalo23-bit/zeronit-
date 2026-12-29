"""Resolve explicit targets and the optional backend and repository ignore filters."""
from pathlib import Path
from fnmatch import fnmatchcase
import logging
import os
import subprocess
import shutil
import tempfile

import yaml

from .exception_syntax import dependency_path
from .filesystem_boundary import (BoundaryError, normal_path, check_entry,
                                  check_policies, check_git_tree, guarded_walk)

DEFAULT_BACKEND_EXCLUDES = frozenset({
    "tests", "test", "e2e", "spec", "specs", "__tests__",
    "app", "frontend", "ui", "views", "pages", "dist", "build", "coverage",
})
TEST_SUFFIXES = (".test.ts", ".spec.ts", ".test.tsx", ".spec.tsx",
                 ".test.js", ".spec.js", ".test.jsx", ".spec.jsx", "_test.py")
WALK_EXCLUDES = {".git", ".venv", "venv", "__pycache__", ".compiled_rules", ".compiled_rules_with_prototypes", ".yarn"}


def is_path_in_scope(file_path: Path, root_path: Path, scope: str = "backend") -> bool:
    if scope == "all" or file_path == root_path:
        return True
    relative = file_path.relative_to(root_path)
    name = relative.name.casefold()
    return (not any(part.casefold() in DEFAULT_BACKEND_EXCLUDES for part in relative.parts[:-1])
            and not any(part.startswith(".") for part in relative.parts)
            and not name.endswith(TEST_SUFFIXES)
            and not (name.startswith("test_") and name.endswith(".py")))


def repository_root(path: Path) -> Path | None:
    directory = path if path.is_dir() else path.parent
    return next((p for p in (directory, *directory.parents) if (p / ".git").exists()), None)


LOGGER = logging.getLogger(__name__)


def git_command():
    """Bypass Git for Windows' forwarding process when its bundled binary exists."""
    executable = shutil.which('git')
    if os.name == 'nt' and executable:
        bundled = Path(executable).parent.parent / 'mingw64' / 'bin' / 'git.exe'
        if Path(executable).parent.name.casefold() == 'cmd' and bundled.is_file():
            return str(bundled)
    return executable or 'git'


def bounded_git_command():
    # Task 4 per-PID profiles attribute the diff peak to native Git, even with
    # zero status output. Avoid parallel index/preload allocations and the
    # forwarding process; retain every tracked/untracked status record.
    return [git_command(), '-c', 'index.threads=1', '-c', 'core.preloadIndex=false',
            '-c', 'core.fscache=false']


def read_git_output(args, root, *, timeout=15, env=None):
    """Keep Git's native peak separate from pipe threads and Python output buffers."""
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        try:
            result = subprocess.run([*bounded_git_command(), *args], cwd=root, env=env,
                                    stdout=output, stderr=errors, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            raise OSError(f"Git command timed out after {timeout}s") from exc
        if result.returncode:
            errors.seek(0)
            detail = errors.read(512).decode("utf8", "replace").strip()
            raise OSError(f"Git command failed ({result.returncode}): {detail}")
        output.seek(0)
        return output.read()


def _policy_matches_revision(root: Path, config: Path, revision: str) -> bool:
    # This optional gate lets a policy apply only to the reviewed source tree.
    # Avoid inheriting Git worktree overrides from hooks or parent processes.
    check_git_tree(root)
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env["GIT_OPTIONAL_LOCKS"] = "0"
    head = subprocess.run([*bounded_git_command(), "rev-parse", "--verify", "HEAD"], cwd=root, env=env,
                          capture_output=True, check=True, timeout=10).stdout.strip()
    if head != revision.encode("ascii"):
        return False
    status = read_git_output(["status", "--porcelain=v1", "-z", "--untracked-files=all",
                            "--ignore-submodules=none"], root, env=env, timeout=10)
    return status in (b"", b"?? " + os.fsencode(config.name) + b"\0")


def load_rule_ignores(root: Path, *, reviewed_revision=None) -> dict[str, list[str]]:
    """Read rule IDs or hyphen-delimited rule families and POSIX path globs."""
    check_policies(root)
    for name in (".zeronit.yaml", ".zeronit.yml"):
        config = root / name
        if not config.is_file():
            continue
        try:
            resolved = config.resolve(strict=True)
            if resolved.parent != root or dependency_path(resolved):
                raise ValueError("Policy must resolve to a file in the repository root")
            data = yaml.safe_load(resolved.read_text(encoding="utf-8-sig"))
            if data is None:
                return {}
            if not isinstance(data, dict):
                raise ValueError("Expected a YAML mapping")
            ignores = data.get("ignore_rules", {})
            if not isinstance(ignores, dict) or any(
                not isinstance(rule, str) or not rule.strip()
                or not isinstance(globs, list)
                or any(not isinstance(glob, str) or not glob.strip() for glob in globs)
                for rule, globs in ignores.items()
            ):
                raise ValueError("ignore_rules must map rule IDs to lists of nonempty path globs")
            revision = data.get("ignore_rules_revision")
            if ignores and revision is not None:
                if (not isinstance(revision, str) or len(revision) not in (40, 64)
                        or any(char not in "0123456789abcdef" for char in revision)):
                    raise ValueError("ignore_rules_revision must be a full lowercase Git commit ID")
                if reviewed_revision is not None and reviewed_revision != revision:
                    return {}
                if not _policy_matches_revision(root, config, revision):
                    LOGGER.warning("Rule policy inactive for %s because the reviewed checkout changed", config)
                    return {}
            return ignores
        except BoundaryError:
            raise
        except (OSError, ValueError, yaml.YAMLError, subprocess.SubprocessError) as error:
            LOGGER.warning("Could not load rule policy %s: %s", config, error)
            return {}
    return {}


def rule_ignored(rule, relative, policy):
    return any(
        (rule == key or rule.startswith(key + "-"))
        and any(fnmatchcase(relative, glob) for glob in globs)
        for key, globs in policy.items()
    )


def filter_rule_ignores(matches: list[dict], *, policy_snapshot=None) -> list[dict]:
    roots = {}
    policies = dict(policy_snapshot or {})
    visible = []
    for match in matches:
        rule = match.get("ruleId")
        file = match.get("file")
        if not rule or not file:
            visible.append(match)
            continue
        try:
            path = Path(file).resolve()
            if path.parent not in roots:
                roots[path.parent] = repository_root(path)
            root = roots[path.parent]
        except (OSError, ValueError, RuntimeError):
            visible.append(match)
            continue
        if root is not None:
            if root not in policies:
                policies[root] = load_rule_ignores(root)
            relative = path.relative_to(root).as_posix()
            if rule_ignored(rule, relative, policies[root]):
                continue
        visible.append(match)
    return visible


def read_inventory(repo):
    check_git_tree(repo)
    return read_git_output(["--literal-pathspecs", "ls-files", "--cached", "--others",
                          "--exclude-standard", "-z", "--", "."], repo)


def supported_files(target: Path, repo: Path | None, extensions, *, inventory=None):
    if target.is_file():
        check_entry(target,repo or target.parent)
        return [target]
    if repo is not None:
        output = inventory.get(repo) if inventory is not None else None
        if output is None:
            output = read_inventory(repo)
            if inventory is not None:
                inventory[repo] = output
        if not extensions:
            return []
        files = (repo / os.fsdecode(name) for name in output.split(b"\0") if name)
        selected=[]
        for p in files:
            p=normal_path(p)
            if not p.is_relative_to(target) or p.suffix.casefold() not in extensions:continue
            try:check_entry(p,repo)
            except FileNotFoundError:continue  # deleted index entries are not source files
            if p.is_file() and not any(part.startswith('.') for part in p.relative_to(target).parts):selected.append(p)
        return selected
    files = []
    for directory,names in guarded_walk(target,excluded_dirs=WALK_EXCLUDES|{'node_modules'},skip_hidden=True):
        files.extend(directory / name for name in names if not name.startswith(".")
                     and Path(name).suffix.casefold() in extensions)
    return files


def ignored_files(files: list[Path], root: Path, ignore: Path) -> set[Path]:
    if not files:
        return set()
    # Reuse Git's parser in a temporary repository to isolate this policy from
    # the target's .gitignore and the user's global ignore configuration.
    with tempfile.TemporaryDirectory(prefix="zeronit-ignore-") as tmp:
        work = Path(tmp)
        excludes = work / "empty-excludes"
        excludes.touch()
        git = [*bounded_git_command(), "-c", f"core.excludesFile={excludes}", "-c", "init.templateDir="]
        git_env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
        git_env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        subprocess.run([*git, "init", "-q"], cwd=work, env=git_env, capture_output=True, check=True, timeout=15)
        (work / ".gitignore").write_bytes(ignore.read_bytes())
        entries = [p.relative_to(root).as_posix() for p in files]
        payload = b"".join(os.fsencode(entry) + b"\0" for entry in entries)
        result = subprocess.run([*git, "check-ignore", "--no-index", "--stdin", "-z"],
                                cwd=work, env=git_env, input=payload, capture_output=True, timeout=15)
        if result.returncode not in (0, 1):
            raise OSError(result.stderr.decode("utf-8", "replace").strip())
    return {root / os.fsdecode(entry) for entry in result.stdout.split(b"\0") if entry}


def select_targets(paths: list[Path], scope: str, extensions, scope_root: Path | None, *, inventory=None):
    selected = []
    excluded = set()
    groups = {}
    diff_repo = repository_root(scope_root) if scope_root is not None else None
    for target in paths:
        repo = diff_repo if scope_root is not None else repository_root(target)
        boundary = scope_root or target
        relative = boundary.relative_to(repo).parts if repo is not None else (boundary.name,)
        explicit_excluded_area = any(part.casefold() in DEFAULT_BACKEND_EXCLUDES for part in relative)
        backend = scope == "backend" and not explicit_excluded_area
        policy_root = repo or (boundary if boundary.is_dir() else boundary.parent)
        check_policies(policy_root)
        ignore = policy_root / ".zeronitignore"
        if not backend and not ignore.is_file():
            # Enumerate explicit files so each compiler batch can load only its
            # language rules. This also gives both scan stages the same inventory.
            selected.extend(supported_files(target, repo, extensions, inventory=inventory))
            continue
        if scope_root is None and target.is_file() and not ignore.is_file():
            selected.extend(supported_files(target,repo,extensions,inventory=inventory))
            continue
        for file in supported_files(target, repo, extensions, inventory=inventory):
            resolved=file.resolve()
            if dependency_path(file,resolved=resolved) or not resolved.is_relative_to(target):
                continue
            if backend and not is_path_in_scope(file, boundary):
                excluded.add(file)
            elif ignore.is_file():
                groups.setdefault((policy_root, ignore), []).append(file)
            else:
                selected.append(file)
    for (root, ignore), files in groups.items():
        ignored = ignored_files(files, root, ignore)
        excluded.update(ignored)
        selected.extend(file for file in files if file not in ignored)
    return list(dict.fromkeys(selected)), len(excluded.difference(selected))

