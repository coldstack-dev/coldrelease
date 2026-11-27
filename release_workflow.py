"""Local, human-approved release workflow over the Coldrelease audit engine."""
from __future__ import annotations

import argparse
import ast
from bisect import bisect_left, bisect_right
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout, suppress
from datetime import datetime, timedelta, timezone
import errno
import fcntl
import hashlib
import io
import json
import locale
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
from time import monotonic, sleep
import urllib.parse

import release_check as rc
from release_templates import TEMPLATES

COMMANDS = ("preflight", "plan", "check", "export", "approve", "publish", "ship", "status", "confirm-public", "make-public", "prune", "review", "sanitize", "release", "survey")
SCANNER_SCOPES = {"gitleaks": "candidate Git history", "trufflehog": "candidate Git history",
                  "osv-scanner": "candidate dependency inventory", "bandit": "candidate Python source",
                  "opengrep": "candidate JavaScript and TypeScript source",
                  "shellcheck": "candidate shell source", "powershell": "candidate PowerShell source"}
SCANNERS = tuple(SCANNER_SCOPES)
SECRET_SCANNERS = ("gitleaks", "trufflehog")
APPSEC_SCANNERS = {"bandit": "Bandit", "opengrep": "Opengrep", "shellcheck": "ShellCheck", "powershell": "PowerShell"}
OPENGREP_SUFFIXES = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"}
SHELLCHECK_SUFFIXES = {".sh", ".bash"}
POWERSHELL_SUFFIXES = {".ps1", ".psm1"}
APPSEC_SUFFIXES = {"bandit": {".py"}, "opengrep": OPENGREP_SUFFIXES, "shellcheck": SHELLCHECK_SUFFIXES,
                   "powershell": POWERSHELL_SUFFIXES}
OTHER_SOURCE_SUFFIXES = OPENGREP_SUFFIXES | {
    ".c", ".cc", ".cpp", ".cs", ".dart", ".ex", ".exs", ".fs", ".go", ".h", ".hpp", ".java", ".kt",
    ".kts", ".lua", ".php", ".pl", ".r", ".rb", ".rs", ".scala", ".swift", ".vue",
}
PYTHON_LOCKS = ("uv.lock", "poetry.lock", "pdm.lock", "pylock.toml")
MANIFEST_LOCKS = {
    "pyproject.toml": PYTHON_LOCKS, "setup.py": PYTHON_LOCKS, "setup.cfg": PYTHON_LOCKS,
    "Pipfile": ("Pipfile.lock",), "environment.yml": ("conda-lock.yml",),
    "package.json": ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"),
    "Cargo.toml": ("Cargo.lock",), "go.mod": ("go.sum",), "composer.json": ("composer.lock",),
    "Gemfile": ("Gemfile.lock",), "pom.xml": (),
    "build.gradle": ("gradle.lockfile",), "build.gradle.kts": ("gradle.lockfile",),
    "Package.swift": ("Package.resolved",), "pubspec.yaml": ("pubspec.lock",), "mix.exs": ("mix.lock",),
    "DESCRIPTION": ("renv.lock",), "conanfile.txt": ("conan.lock",), "conanfile.py": ("conan.lock",),
}
DEPENDENCY_LOCKS = {name for locks in MANIFEST_LOCKS.values() for name in locks} | {"packages.lock.json"}
OSV_BLOCKING_SEVERITIES = {"HIGH", "CRITICAL"}
MINIMUM_VERSIONS = {"osv-scanner": (r"osv-scanner version: (\d+)\.(\d+)\.(\d+)", (2, 5, 1)),
                    "bandit": (r"bandit (\d+)\.(\d+)\.(\d+)", (1, 8, 0)),
                    "opengrep": (r"(\d+)\.(\d+)\.(\d+)", (1, 33, 1)),
                    "shellcheck": (r"version: (\d+)\.(\d+)\.(\d+)", (0, 8, 0))}
BANDIT_LEVELS = {"UNDEFINED", "LOW", "MEDIUM", "HIGH"}
SHELLCHECK_LEVELS = {"error", "warning", "info", "style"}
SHELLCHECK_BLOCKING_LEVELS = {"error", "warning"}
SHELLCHECK_DIRECTIVE = re.compile(r"^(#[ \t]*shellcheck)([ \t]+)(.*)$")
OPENGREP_RULES = b"""rules:
  - id: javascript-dynamic-eval
    languages: [javascript, typescript]
    severity: ERROR
    message: Avoid evaluating dynamic JavaScript expressions.
    patterns:
      - pattern: eval($VALUE)
      - pattern-not: eval("...")
"""
NOTICE = "PASS means the declared checks passed; it does not guarantee safety."
GUARD_REMOTE = re.compile(r"(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)")
RECORD_MAX_AGE_DAYS = 7
PREFLIGHT_CACHE_LIMIT = 64
EXPORT_ATTEMPT_LIMIT = 64
EXPORT_ATTEMPT_BYTES = 1024 ** 3
APPROVAL_KEYS = {"schema_version", "receipt_sha256", "source_head", "source_tree", "scanners", "target", "ref",
                 "expected_public_head", "release_head", "denylist", "recipe", "allowlist", "allowlist_diff", "changes_sha256",
                 "target_visibility", "first_release_repository_id", "release_tag"}
RECIPE_KEYS = ("quickstart", "checks", "verify_tools")
RUN_ID = r"[A-Za-z0-9][A-Za-z0-9._-]*"
REVIEW_DECISIONS = ("approve", "exclude", "fix")
TRANSFORM_KEYS = {"drop": {"op", "path"}, "replace": {"op", "path", "fingerprint", "placeholder"}, "env-example": {"op"},
                  "strip-metadata": {"op", "path"}, "add": {"op", "template"}}
ATTRIBUTION_FILE = re.compile(r"(?:^|/)(?:AUTHORS|CONTRIBUTORS|ATTRIBUTION|COPYRIGHT|CREDITS)[^/]*$", re.I)
RECIPE_FINDINGS = {"quickstart-not-declared", "test-command-not-declared"}
SOURCE_DISCOVERY = "source-discovery.json"
REVIEW_CHOICES = {"a": "approve", "e": "exclude", "f": "fix", "s": "skip", "": "skip"}
PYTHON_INSTALLS = [["python", "-m", "pip", "install"], ["python3", "-m", "pip", "install"], ["pip", "install"], ["pip3", "install"]]
NPM_INSTALLS = [["npm", "install"], ["npm", "ci"]]
NPM_SCRIPTS = {"test": ("tests", ["npm", "test"]), "lint": ("lint", ["npm", "run", "lint"]),
               "typecheck": ("types", ["npm", "run", "typecheck"]), "build": ("build", ["npm", "run", "build"])}


def read_json(path):
    return json.loads(path.read_bytes(), object_pairs_hook=rc.unique_json_object)


def write_json(path, value, *, replace=False):
    write_bytes(path, rc.canonical_json(value) + b"\n", replace=replace)


def write_bytes(path, data, *, replace=False):
    fd, temp = tempfile.mkstemp(prefix="." + path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if replace:
            os.replace(temp, path)
        else:
            os.link(temp, path)
    finally:
        with suppress(OSError):
            os.unlink(temp)


def require(condition, reason):
    if not condition:
        raise rc.AuditError(reason)


@contextmanager
def run_lock(run):
    lock = run / ".lock"
    fd = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            held = os.stat(lock, follow_symlinks=False).st_ino == os.fstat(fd).st_ino
        except (BlockingIOError, FileNotFoundError):
            held = False
        require(held, "run-locked")
        try:
            yield
        finally:
            lock.unlink()
    finally:
        os.close(fd)


def runs_root():
    base = os.environ.get("XDG_STATE_HOME", "")
    base = Path(base) if os.path.isabs(base) else Path.home() / ".local" / "state"
    return base.resolve() / "coldrelease" / "runs"


def state_key(name, identity):
    return (re.sub(r"[^A-Za-z0-9._-]", "-", name).lstrip(".-")[:64] or "source") + "-" + rc.sha256(identity)[:12]


def state_root(repo):
    if repo.name == "source" and repo.parent.parent.parent == runs_root() and (repo.parent / "source.json").is_file():
        return repo.parent.parent
    root = runs_root() / state_key(repo.name, os.fsencode(repo))
    require(not root.is_relative_to(repo), "run-state-inside-source")
    return root


def remote_url(text):
    if "://" in text:
        parsed = urllib.parse.urlsplit(text)
        require(not re.search(r"[\x00-\x20\x7f]", text) and parsed.scheme in {"https", "ssh", "file"}
                and (parsed.netloc or parsed.scheme == "file"), "source-url-invalid")
        require(parsed.password is None and (parsed.scheme != "https" or not ("@" in parsed.netloc or parsed.query or parsed.fragment)),
                "source-url-credentials")
        return text
    try:
        if Path(text).expanduser().exists():
            return None
    except OSError as error:
        if error.errno != errno.ENAMETOOLONG:
            raise
    if re.fullmatch(r"[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:[A-Za-z0-9._~-][A-Za-z0-9._~/-]*", text):
        return text
    if re.fullmatch(r"[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}(?:\.git)?", text):
        return "https://github.com/" + text.removesuffix(".git") + ".git"
    return None


def local_repository_key(repo, path):
    path = (repo / Path(path).expanduser()).resolve()
    for candidate in (path / ".git", path, Path(str(path) + ".git")):
        if candidate.exists():
            with suppress(rc.AuditError):
                git_dir = os.fsdecode(rc.git(repo, "rev-parse", "--resolve-git-dir", str(candidate))).removesuffix("\n")
                common = rc.git(repo, "--git-dir=" + git_dir, "rev-parse", "--path-format=absolute", "--git-common-dir")
                return Path(os.fsdecode(common).removesuffix("\n")).resolve()
    return path


def repository_key(repo, url):
    if "://" in url:
        parsed = urllib.parse.urlsplit(url)
        host, path = parsed.hostname or "", urllib.parse.unquote(parsed.path)
        if parsed.scheme == "file":
            return local_repository_key(repo, path)
    else:
        match = re.fullmatch(r"(?:[^/@:]+@)?([^/:]+):(.+)", url)
        if not match:
            return local_repository_key(repo, url)
        host, path = match.groups()
    host = host.lower().rstrip(".")
    if host == "ssh.github.com":
        host = "github.com"
    return host + "/" + path.strip("/").lower().removesuffix(".git")


def source_repository(url, run_id):
    require(bool(re.fullmatch(RUN_ID, run_id)), "run-invalid")
    name = re.split(r"[/:]", url.rstrip("/"))[-1].removesuffix(".git")
    return runs_root() / state_key(name, url.encode()) / run_id / "source"


def clone_source(url, checkout, timeout, credentials, revision):
    workspace = checkout.parent
    mirror = workspace / "mirror.git"
    require(not any(p.is_symlink() for p in (workspace, *workspace.parents)), "run-symlink")
    workspace.mkdir(parents=True, exist_ok=True, mode=0o700)
    with run_lock(workspace):
        if (workspace / "source.json").is_file():
            return
        for partial in (mirror, checkout):
            shutil.rmtree(partial, ignore_errors=True)
        try:
            rc.git(workspace, "clone", "--quiet", "--mirror", "--", url, mirror.name, timeout=timeout, credentials=credentials)
        except (rc.AuditError, subprocess.SubprocessError):
            raise rc.AuditError("source-clone-failed") from None
        binding = {}
        if revision is not None:
            try:
                head = rc.git(mirror, "--no-replace-objects", "rev-parse", "--verify", "--end-of-options",
                              revision + "^{commit}", timeout=timeout).decode().strip()
            except rc.AuditError:
                raise rc.AuditError("source-revision-invalid") from None
            binding = {"revision": revision, "source_head": head}
        try:
            options = ["--no-checkout"] if binding else []
            rc.git(workspace, "clone", "--quiet", *options, "--", mirror.name, checkout.name, timeout=timeout)
            if binding:
                rc.git(checkout, "checkout", "--quiet", "--detach", binding["source_head"], timeout=timeout)
        except (rc.AuditError, subprocess.SubprocessError):
            raise rc.AuditError("source-clone-failed") from None
        rows = rc.git(mirror, "for-each-ref", "--format=%(refname) %(objectname)").decode().splitlines()
        write_json(workspace / "source.json",
                   {"schema_version": 1, "url": url, "refs": dict(row.split(" ", 1) for row in rows), **binding})


def resolve_source(args):
    url = remote_url(args.repo)
    if url is None:
        require(args.source_revision is None, "source-revision-requires-remote")
        require(not args.use_git_credentials or args.command != "preflight", "git-credentials-selection")
        return Path(args.repo), None
    require(args.command == "preflight" or args.run, "run-required")
    args.run = args.run or datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    checkout = source_repository(url, args.run)
    if args.command in {"preflight", "release"}:
        clone_source(url, checkout, args.timeout, args.use_git_credentials, args.source_revision)
    require(not checkout.is_symlink(), "run-symlink")
    record = checkout.parent / "source.json"
    require(record.is_file(), "source-not-cloned")
    if args.source_revision is not None:
        require(read_json(record).get("revision") == args.source_revision, "source-revision-mismatch")
    return checkout, url


def legacy_root(repo):
    return repo / ".coldrelease" / "runs"


def run_directory(repo, run_id, *, read_only=False):
    require(bool(re.fullmatch(RUN_ID, run_id)), "run-invalid")
    run = state_root(repo) / run_id
    require(not any(p.is_symlink() for p in (run, *run.parents)), "run-symlink")
    legacy = legacy_root(repo) / run_id
    if not run.exists() and legacy.is_dir():
        require(not any(p.is_symlink() for p in (legacy, *legacy.parents)), "run-symlink")
        require(read_only, "run-state-inside-source")
        return legacy
    return run


def other_runs(repo, run):
    return [p for root in (state_root(repo), legacy_root(repo)) if root.is_dir() and not root.is_symlink()
            for p in root.iterdir() if p != run and p.is_dir() and not p.is_symlink()]


def forbidden(rel):
    path = Path(rel)
    return (any(p.casefold() in {".git", ".coldrelease", ".worktrees", "worktrees", ".agents", ".claude", ".codex", ".cursor",
                                "scratch", ".scratch", "evidence", "audit", "receipts"} for p in path.parts)
            or any(re.match(r"(?i)^(?:AGENTS|CLAUDE|STATE|VISION)(?:[._-]|$)", p)
                   and Path(p).suffix.casefold() in {"", ".md", ".txt", ".json", ".yaml", ".yml"} for p in path.parts)
            or bool(re.search(r"(?i)(?:^|/)(?:public-export|maintainer|private)(?:[./-]|$)", rel))
            or rc.match_path(rel, rc.DEFAULT_EXCLUDES))


def export_path_reviewed(repo, rel, manifest):
    if (any(part.casefold() in {".git", ".coldrelease"} for part in Path(rel).parts)
            or any(char in rel for char in "*?[]\\") or rc.match_path(rel, rc.DEFAULT_EXCLUDES)):
        return False
    reviews = [item for item in manifest["approvals"]
               if item.get("scope") == "tree" and item.get("kind") == "export-path-review"
               and item.get("path") == rel and isinstance(item.get("reason"), str)
               and item["reason"].strip()]
    if not reviews:
        return False
    digest = rc.sha256((repo / rel).read_bytes())
    return any(item.get("source_sha256") == digest for item in reviews)


def validate_paths(repo, paths, manifest):
    tracked = {os.fsdecode(p) for p in rc.git(repo, "ls-files", "-z").split(b"\0") if p}
    require(paths and len(set(paths)) == len(paths), "allowlist-invalid")
    for rel in paths:
        path = Path(rel)
        require(not path.is_absolute() and path.as_posix() == rel
                and rel in tracked and not rc.match_path(rel, manifest["exclude"])
                and not any(p in {".", ".."} for p in path.parts), "allowlist-path")
        source = repo / rel
        require(source.is_file() and not any(p.is_symlink() for p in (source, *source.parents)), "allowlist-file")
        require(not forbidden(rel) or export_path_reviewed(repo, rel, manifest)
                or rc.blank_env_example(rel, source.read_bytes()), "allowlist-path")
    return sorted(paths)


def excluded_paths(triage):
    return {item["path"] for item in triage if item.get("decision") == "exclude"}


def paths_for(repo, run, manifest):
    paths = (run / "public-export.txt").read_text().splitlines()
    excluded = excluded_paths(read_json(run / "triage.json")) if (run / "triage.json").exists() else set()
    return validate_paths(repo, [path for path in paths if path and path not in excluded], manifest)


def difference(paths, previous):
    return {"added": sorted(set(paths) - set(previous)), "removed": sorted(set(previous) - set(paths))}


def proposed_paths(repo, manifest):
    paths = sorted(os.fsdecode(p) for p in rc.git(repo, "ls-files", "-z").split(b"\0") if p)
    return [p for p in paths if not rc.match_path(p, manifest["exclude"])
            and (repo / p).is_file() and not any(parent.is_symlink() for parent in (repo / p, *(repo / p).parents))
            and (not forbidden(p) or export_path_reviewed(repo, p, manifest))]


def head_blobs(repo, head, paths):
    blobs = rc.git(repo, "cat-file", "--batch", input="".join(head + ":" + path + "\n" for path in paths).encode())
    found = {}
    for path in paths:
        header, blobs = blobs.split(b"\n", 1)
        require(not header.endswith(b" missing"), "source-dirty")
        size = int(header.split()[2])
        found[path], blobs = blobs[:size], blobs[size + 1:]
    return found


def committed_source(repo, export, paths):
    head = rc.git(repo, "rev-parse", "--verify", "HEAD^{commit}").decode().strip()
    tree = rc.git(repo, "rev-parse", "--verify", head + "^{tree}").decode().strip()
    wanted = set(paths)

    def listing(root, commit):
        entries = rc.git(root, "ls-tree", "-r", "-z", "--full-tree", commit).split(b"\0")
        return [e for e in entries if e and os.fsdecode(e.split(b"\t", 1)[1]) in wanted]

    staged = [p for p in rc.git(repo, "diff-index", "--cached", "--name-only", "-z", head).split(b"\0")
              if p and os.fsdecode(p) in wanted]
    require(not staged and listing(repo, head) == listing(export, "HEAD"), "source-dirty")
    for path, data in head_blobs(repo, head, paths).items():
        require(data == (export / path).read_bytes(), "source-dirty")
    return {"source_head": head, "source_tree": tree}


class ValueScanner(rc.Scanner):
    def __init__(self, *args):
        super().__init__(*args)
        self.values = {}

    def add(self, scope, category, kind, path, line=0, value=b"", *rest, **options):
        item = super().add(scope, category, kind, path, line, value, *rest, **options)
        if isinstance(value, str) and value:
            self.values.setdefault(item["fingerprint"], value)
        return item


def finding_values(terms, private_repos, path, raw):
    scanner = ValueScanner(terms, private_repos)
    scanner.file(raw, "tree", path)
    return scanner.values


def replace_finding(terms, private_repos, path, raw, item):
    fingerprint, placeholder = item["fingerprint"], item["placeholder"]
    require(isinstance(fingerprint, str) and re.fullmatch(r"[0-9a-f]{16}", fingerprint)
            and isinstance(placeholder, str) and 0 < len(placeholder) <= 200 and placeholder.isprintable(), "transforms-schema")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise rc.AuditError("transform-not-text") from None
    value = finding_values(terms, private_repos, path, raw).get(fingerprint)
    require(value is not None and value in text, "transform-not-found")
    updated = text.replace(value, placeholder).encode()
    require(fingerprint not in finding_values(terms, private_repos, path, updated), "transform-incomplete")
    return updated, text.count(value)


def named_in_checks(manifest, path):
    names = {item.get("file", "README.md") for item in manifest["quickstart"]}
    names |= {part for item in [*manifest["quickstart"], *manifest["checks"]] for arg in item["argv"]
              if isinstance(arg, str) for part in (arg, arg.partition("=")[2])}
    names = {os.path.normpath(name) for name in names if isinstance(name, str) and name}
    return any(path == name or path.startswith(name + "/") for name in names if name not in {".", ".."} and not name.startswith("../"))


def guarded(manifest, path):
    return bool(rc.protected(path) or ATTRIBUTION_FILE.search(path) or named_in_checks(manifest, path))


def env_keys(repo):
    keys = set()
    for path in repo.glob(".env*"):
        if (path.name == ".env" or path.name.startswith(".env.")) and path.is_file() and not path.is_symlink():
            keys |= set(re.findall(r"(?m)^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*=", path.read_text(errors="replace")))
    return sorted(keys)


def sanitize(repo, run, manifest, terms, private_repos, paths):
    require(not (run / "approval.json").exists(), "run-approved")
    spec = run / "transforms.json"
    require(spec.is_file() and not spec.is_symlink(), "transforms-missing")
    transforms = read_json(spec)
    require(isinstance(transforms, list) and transforms, "transforms-schema")
    head = rc.git(repo, "rev-parse", "--verify", "HEAD^{commit}").decode().strip()
    tree = rc.git(repo, "rev-parse", "--verify", head + "^{tree}").decode().strip()
    modes = {os.fsdecode(path): meta.split()[0].decode() for meta, path in
             (entry.split(b"\t", 1) for entry in rc.git(repo, "ls-tree", "-r", "-z", "--full-tree", head).split(b"\0") if entry)}
    require(all(modes.get(path) in {"100644", "100755"} for path in paths), "source-dirty")
    files = {path: (modes[path], data) for path, data in head_blobs(repo, head, paths).items()}
    terms = rc.export_terms(terms, repo)
    changes = []
    for item in transforms:
        require(isinstance(item, dict) and set(item) - {"approve_protected", "holder"} == TRANSFORM_KEYS.get(item.get("op"))
                and ("holder" not in item or item["op"] == "add") and item.get("approve_protected", True) is True, "transforms-schema")
        if item["op"] == "add":
            require(isinstance(item["template"], str) and item["template"] in TEMPLATES, "transforms-schema")
            path, text = TEMPLATES[item["template"]]
        else:
            path = item.get("path", ".env.example")
        require(isinstance(path, str), "transforms-schema")
        protected = guarded(manifest, path)
        require(not protected or item.get("approve_protected") is True, "transform-protected")
        change = {"op": item["op"], "path": path, **({"approved_protected": True} if protected else {})}
        if item["op"] == "env-example":
            keys = env_keys(repo)
            require(keys, "env-keys-missing")
            files[path] = ("100644", "".join(key + "=\n" for key in keys).encode())
            change.update(keys=keys)
        elif item["op"] == "add":
            holder = item.get("holder")
            require(("{holder}" in text) == ("holder" in item), "transforms-schema")
            if "holder" in item:
                require(isinstance(holder, str) and 0 < len(holder) <= 200 and holder.isprintable(), "transforms-schema")
                text = text.replace("{holder}", holder)
                require(rc.root_licence(text) == item["template"], "transform-holder")
            require(path not in files, "transform-path")
            files[path] = ("100644", text.encode())
            change.update({key: item[key] for key in ("template", "holder") if key in item})
        else:
            require(path in files, "transform-path")
            mode, raw = files.pop(path)
            change["before_sha256"] = rc.sha256(raw)
            if item["op"] == "drop":
                changes.append(change)
                continue
            if item["op"] == "strip-metadata":
                stripped = rc.strip_metadata(raw)
                require(stripped is not None, "transform-not-image")
                require(rc.metadata_text(stripped, [rc.ARCHIVE_MAX_BYTES, rc.ARCHIVE_MAX_MEMBERS]) == (b"", set()), "transform-incomplete")
                files[path] = (mode, stripped)
            else:
                updated, occurrences = replace_finding(terms, private_repos, path, raw, item)
                files[path] = (mode, updated)
                change.update(fingerprint=item["fingerprint"], placeholder=item["placeholder"], occurrences=occurrences)
        change["after_sha256"] = rc.sha256(files[path][1])
        changes.append(change)
    staging = Path(tempfile.mkdtemp(prefix=".candidate-", dir=run))
    try:
        for path, (mode, data) in files.items():
            target = staging / path
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            target.write_bytes(data)
            target.chmod(0o700 if mode == "100755" else 0o600)
        rc.index_paths(staging, sorted(files))
        record = {"schema_version": 1, "source_head": head, "source_tree": tree, "source_paths": paths,
                  "transforms_sha256": rc.sha256(rc.canonical_json(transforms)),
                  "candidate_tree": rc.git(staging, "rev-parse", "HEAD^{tree}").decode().strip(), "changes": changes}
        candidate = run / "candidate"
        require(not candidate.is_symlink(), "run-symlink")
        (run / "changes.json").unlink(missing_ok=True)
        if candidate.exists():
            shutil.rmtree(candidate)
        write_json(run / "changes.json", record)
        staging.rename(candidate)
    finally:
        if staging.exists():
            shutil.rmtree(staging)
    return record


def scan_target(repo, run, paths, manifest):
    record, candidate = run / "changes.json", run / "candidate"
    spec = run / "transforms.json"
    if not record.exists() and not candidate.exists() and not candidate.is_symlink():
        require(not spec.is_symlink() and (not spec.exists() or spec.is_file() and read_json(spec) == []),
                "candidate-stale")
        return repo, paths, None
    require(record.is_file() and not record.is_symlink() and candidate.is_dir() and not candidate.is_symlink(),
            "candidate-incomplete")
    changes = read_json(record)
    head = rc.git(repo, "rev-parse", "--verify", "HEAD^{commit}").decode().strip()
    require(spec.is_file() and not spec.is_symlink() and rc.sha256(rc.canonical_json(read_json(spec))) == changes["transforms_sha256"]
            and changes["source_head"] == head and changes["source_paths"] == paths, "candidate-stale")
    require(all(c.get("approved_protected") or not guarded(manifest, c["path"]) for c in changes["changes"]), "transform-protected")
    require(rc.git(candidate, "rev-parse", "HEAD^{tree}").decode().strip() == changes["candidate_tree"]
            and rc.git(candidate, "status", "--porcelain", "--untracked-files=all") == b"", "candidate-changed")
    return candidate, sorted(os.fsdecode(p) for p in rc.git(candidate, "ls-files", "-z").split(b"\0") if p), changes


def attempt_changes(attempt):
    path = attempt / "changes.json"
    return rc.sha256(path.read_bytes()) if path.is_file() else None


def preflight(repo, manifest, terms, private_repos, paths=None, *, use_cache=False, policy_digest=None):
    paths = proposed_paths(repo, manifest) if paths is None else paths
    with tempfile.TemporaryDirectory(prefix="preflight-") as tmp:
        snapshot = Path(tmp) / "source"
        rc.copy_tree(repo, snapshot, manifest, rc.Scanner(terms, private_repos), allowlist=paths, commit=False)
        validate_paths(snapshot, paths, manifest)
        cache = preflight_cache_directory(repo) if use_cache else None
        return preflight_snapshot(snapshot, manifest, terms, private_repos, cache=cache, policy_digest=policy_digest)


def discover_source(repo, run, args, manifest, terms):
    history = repo.parent / "mirror.git" if args.remote else repo
    derived_terms = args.redactor.derived_terms if history == repo else tuple(
        dict.fromkeys((*args.redactor.derived_terms, *rc.source_identity_terms(history))))
    scanner = rc.Scanner(terms, args.private_repo, manifest["approvals"], derived_terms=derived_terms)
    scanner.tree(repo)
    scanner.history(history)
    report = {
        "scope": {
            "tree": "Tracked and non-ignored untracked files, except untracked generated directories",
            "history": "Commits reachable from local refs and reflogs in the " + ("source mirror" if args.remote else "source checkout"),
            "export_exclusions_applied": False,
        },
        "stats": dict(scanner.stats),
        "findings": scanner.findings,
    }
    replace_file(run / SOURCE_DISCOVERY, lambda path: write_json(path, report))
    counts = {"exposure": {}, "coverage": {}}
    for finding in report["findings"]:
        if not finding["reviewed"]:
            category = finding["category"]
            kind = finding["kind"]
            if category == "coverage" or kind in rc.INCOMPLETE_KINDS:
                counts["coverage"][kind] = counts["coverage"].get(kind, 0) + 1
            else:
                counts["exposure"][category] = counts["exposure"].get(category, 0) + 1
    return {"report": SOURCE_DISCOVERY, "finding_count": len(report["findings"]), "unresolved": counts}


def preflight_cache_directory(source):
    try:
        cache = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")).expanduser().resolve()
        product = cache / "coldrelease"
        directory = product / "preflight-v1"
        if (product.is_symlink() or directory.is_symlink() or directory.is_relative_to(source)
                or any((parent / ".git").exists() for parent in (directory, *directory.parents))):
            return None
        return directory
    except (OSError, RuntimeError):
        return None


def preflight_cache_key(repo, manifest, terms, private_repos, policy_digest):
    files = []
    for root, dirs, names in os.walk(repo):
        dirs[:] = [name for name in dirs if name != ".git"]
        for name in names:
            path = Path(root) / name
            files.append((path.relative_to(repo).as_posix(), path.stat().st_mode & 0o777,
                          rc.sha256(path.read_bytes())))
    return rc.sha256(rc.canonical_json({
        "files": sorted(files), "policy_digest": policy_digest,
        "checker": [rc.sha256(Path(module).read_bytes()) for module in (rc.__file__, __file__)],
        "version": rc.VERSION, "runtime": [sys.version, sys.platform, locale.getpreferredencoding(False)],
        "policy": manifest, "terms": terms, "private_repos": private_repos,
    }))


def store_preflight_cache(entry, payload):
    cache = entry.parent
    cache.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(cache, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with os.scandir(fd) as files:
            entries = sorted(
                (file.stat(follow_symlinks=False).st_mtime_ns, file.name)
                for file in files
                if re.fullmatch(r"[a-f0-9]{64}\.json", file.name)
                and file.is_file(follow_symlinks=False)
                and file.name != entry.name
            )
        for _, name in entries[:max(0, len(entries) - PREFLIGHT_CACHE_LIMIT + 1)]:
            os.unlink(name, dir_fd=fd)
        temporary = ".entry.json.tmp"
        try:
            with suppress(FileNotFoundError):
                os.unlink(temporary, dir_fd=fd)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            with os.fdopen(os.open(temporary, flags, 0o600, dir_fd=fd), "wb") as handle:
                handle.write(payload)
            os.replace(temporary, entry.name, src_dir_fd=fd, dst_dir_fd=fd)
        finally:
            with suppress(FileNotFoundError):
                os.unlink(temporary, dir_fd=fd)
    finally:
        os.close(fd)


def preflight_static(repo, scanner, manifest, cache, policy_digest):
    # Binary Bun conversion depends on an external executable, so always rerun it.
    key = None
    if cache is not None and not any(repo.rglob("bun.lockb")):
        key = preflight_cache_key(repo, manifest, scanner.terms, scanner.private_repos, policy_digest)
    entry = cache / (key + ".json") if key is not None else None
    if entry is not None:
        try:
            saved = read_json(entry)
            data = saved["data"]
            if (saved["key"] == key and saved["sha256"] == rc.sha256(rc.canonical_json(data))
                    and isinstance(data["license"], dict) and isinstance(data["findings"], list)):
                scanner.findings = data["findings"]
                return data["license"]
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            pass
    licensing = rc.license_audit(repo, scanner, manifest)
    rc.quality_audit(repo, scanner, manifest)
    if entry is not None:
        with suppress(OSError):
            data = {"license": licensing, "findings": scanner.findings}
            store_preflight_cache(entry, rc.canonical_json({"key": key, "data": data, "sha256": rc.sha256(rc.canonical_json(data))}))
    return licensing


def preflight_snapshot(repo, manifest, terms, private_repos, *, cache=None, policy_digest=None):
    scanner = rc.Scanner(terms, private_repos, manifest["approvals"])
    licensing = preflight_static(repo, scanner, manifest, cache, policy_digest)
    project = rc.tomllib.loads((repo / "pyproject.toml").read_text()).get("project", {}) if (repo / "pyproject.toml").exists() else {}
    declared_tools = {"python", "python3", "pip", "pip3", *rc.verify_tools(manifest), *project.get("scripts", {})}
    for item in [*manifest["quickstart"], *manifest["checks"]]:
        argv = item.get("argv")
        require(isinstance(argv, list) and argv and all(isinstance(a, str) and "\0" not in a for a in argv), "command-schema")
        require(item.get("role", "quickstart") in rc.CHECK_ROLES, "command-role")
        executable = argv[0]
        local = repo / executable
        require(executable in declared_tools or shutil.which(executable) is not None
                or local.is_file() and local.resolve().is_relative_to(repo) and os.access(local, os.X_OK), "command-missing")
        if item in manifest["quickstart"]:
            doc = Path(item.get("file", "README.md"))
            require(not doc.is_absolute() and ".." not in doc.parts, "quickstart-document-path")
            lines = (repo / doc).read_text().splitlines()
            line = item.get("line", 0)
            require(type(line) is int and 1 <= line <= len(lines) and shlex.split(lines[line - 1]) == argv,
                    "quickstart-document-mismatch")
    unresolved = [f for f in scanner.findings if not f["reviewed"]]
    status = "FAIL" if any(f["kind"] not in rc.INCOMPLETE_KINDS for f in unresolved) else "INCOMPLETE" if unresolved else "PASS"
    return {"outcome": status, "findings": unresolved, "license": licensing,
            "dependency_verification": "deferred-to-export"}


def effective_manifest(repo, run, manifest, triage=None):
    obj = {**manifest, "approvals": list(manifest["approvals"])}
    triage = read_json(run / "triage.json") if triage is None else triage
    require(isinstance(triage, list), "triage-schema")
    for item in triage:
        require(isinstance(item, dict) and isinstance(item.get("path"), str), "triage-schema")
        path = repo / item["path"]
        require(path.resolve().is_relative_to(repo) and not path.is_symlink(), "triage-path")
        decision = item.get("decision", "approve")
        require(decision in REVIEW_DECISIONS, "triage-schema")
        if decision == "approve" and path.is_file() and item.get("file_sha256") == rc.sha256(path.read_bytes()):
            obj["approvals"].append({k: v for k, v in item.items() if k not in {"file_sha256", "decision"}})
    accepted = run / "release-check.json"
    if accepted.exists() or accepted.is_symlink():
        require(accepted.is_file() and not accepted.is_symlink(), "recipe-path")
        require(set(read_json(accepted)) <= set(RECIPE_KEYS), "recipe-schema")
        obj.update(recipe_of(rc.manifest_for(repo, accepted)))
    return obj


def recipe_of(manifest):
    return {key: manifest.get(key, []) for key in RECIPE_KEYS}


def parsed(path, parse):
    try:
        return parse(path) if path.is_file() else None
    except (OSError, ValueError, RecursionError):
        return None


def unittest_only(tests):
    files = [path for path in tests.rglob("test*.py") if path.is_file()] if tests.is_dir() else []
    def tests_in(node, kinds):
        return [item for item in node.body if isinstance(item, kinds) and item.name.startswith("test")]
    for path in files:
        try:
            tree = ast.parse(path.read_bytes())
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return False
        imported = any(isinstance(node, ast.ImportFrom) and node.module == "unittest" and node.level == 0
                       and any(alias.name == "TestCase" and alias.asname is None for alias in node.names)
                       for node in tree.body)
        def test_case(node):
            return any(ast.dump(base) == ast.dump(ast.parse("unittest.TestCase", mode="eval").body)
                       or imported and isinstance(base, ast.Name) and base.id == "TestCase" for base in node.bases)
        classes = [node for node in tree.body if isinstance(node, ast.ClassDef)]
        packaged = all((tests / folder / "__init__.py").is_file() for folder in path.relative_to(tests).parents[:-1])
        if (not packaged or tests_in(tree, (ast.FunctionDef, ast.AsyncFunctionDef))
                or any(isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "load_tests" for node in tree.body)
                or any(tests_in(node, ast.AsyncFunctionDef) for node in classes)
                or any(node.name.startswith("Test") and not test_case(node) for node in classes)
                or not any(test_case(node) and tests_in(node, ast.FunctionDef) for node in classes)):
            return False
    return bool(files)


def propose_recipe(repo):
    pyproject = parsed(repo / "pyproject.toml", lambda p: rc.tomllib.loads(p.read_text()))
    package = parsed(repo / "package.json", read_json)
    makefile = (repo / "Makefile").read_text(errors="replace") if (repo / "Makefile").is_file() else ""
    checks, tools, starters = [], [], []
    if pyproject is not None:
        starters += PYTHON_INSTALLS
        runner = (["unittest", "discover", "-s", "tests", "-q"]
                  if "pytest" not in pyproject.get("tool", {}) and unittest_only(repo / "tests") else ["pytest", "-q"])
        checks.append({"role": "tests", "argv": ["python", "-m", *runner]})
    if isinstance(package, dict):
        tools += ["node", "npm"]
        starters += NPM_INSTALLS
        scripts = package.get("scripts") if isinstance(package.get("scripts"), dict) else {}
        for name, (role, argv) in NPM_SCRIPTS.items():
            if isinstance(scripts.get(name), str) and "no test specified" not in scripts[name]:
                checks.append({"role": role, "argv": argv})
    if re.search(r"(?m)^test\s*:(?!=)", makefile):
        tools.append("make")
        checks.append({"role": "tests", "argv": ["make", "test"]})
    names = {*(pyproject or {}).get("project", {}).get("scripts", {})}
    quickstart, fenced = [], False
    lines = (repo / "README.md").read_text(errors="replace").splitlines() if (repo / "README.md").is_file() else []
    for number, line in enumerate(lines, 1):
        if line.lstrip().startswith("```"):
            fenced = not fenced
            continue
        try:
            argv = shlex.split(line) if fenced else []
        except ValueError:
            continue
        if argv and (any(argv[:len(start)] == start for start in starters) or argv[0] in names):
            quickstart.append({"file": "README.md", "line": number, "argv": argv})
    return {"quickstart": quickstart, "checks": checks, "verify_tools": tools}


def receipt_args(args, manifest):
    return argparse.Namespace(denylist=args.denylist, private_repo=args.private_repo,
                              verify=args.verify, timeout=args.timeout, manifest=manifest)


EVIDENCE_CAUSES = {"verification-not-configured": "recipe_missing", "verify-tool-missing": "tool_missing",
                   "verify-backend-unavailable": "runner_unavailable", "venv-creation-failed": "setup_failure"}


def source_name(repo, remote):
    cloned = repo.parent / "source.json"
    if remote is None and repo.is_relative_to(runs_root()) and cloned.is_file():
        remote = read_json(cloned).get("url")
    try:
        url = remote or rc.git(repo, "remote", "get-url", "origin").decode().strip()
    except rc.AuditError:
        return None
    match = rc.GITHUB_REPOSITORY.fullmatch(url) if isinstance(url, str) else None
    return match and match[1]


def write_evidence(attempt, report, manifest, name):
    if name is None:
        return
    items = [*manifest["quickstart"], *manifest["checks"]]
    verification = report["verification"]
    rows = verification["commands"]
    steps = []
    for row in rows:
        status = row.get("status", "fail" if row["exit_code"] else "pass")
        step = {"step": f"{row['role']} {row['step']}", "command": shlex.join(items[row["step"] - 1]["argv"]),
                "status": "skip" if status == "incomplete" else status,
                "duration_ms": row["duration_ms"], "inputs_hash": None}
        if status == "fail":
            step["failing_excerpt"] = row.get("reason", f"exit {row['exit_code']}")
        steps.append(step)
    failed = next((row for row, step in zip(rows, steps) if step["status"] == "fail"), None)
    incomplete = next((row for row, step in zip(rows, steps) if step["status"] == "skip"), None)
    kinds = sorted({f["kind"] for f in report["findings"] if f["scope"] == "verification"})
    detail = ", ".join(kinds) or "verification " + verification["status"]
    if failed and failed["exit_code"] == 124:
        failure = {"class": "harness", "cause": "timeout", "detail": detail}
    elif failed:
        failure = {"class": "product", "cause": "test_failure" if failed["role"] == "tests" else "behavior_mismatch",
                   "detail": failed.get("reason", detail)}
    elif incomplete:
        failure = {"class": "harness", "cause": "skipped_step", "detail": incomplete["reason"]}
    elif verification["status"] == "pass" and steps and not any(
            f["scope"] == "verification" and f["category"] == "quality" for f in report["findings"]):
        failure = None
    else:
        cause = next((EVIDENCE_CAUSES[k] for k in kinds if k in EVIDENCE_CAUSES), "unknown" if steps else "empty_run")
        failure = {"class": "harness", "cause": cause, "detail": detail}
    receipt = read_json(attempt / "receipt.json")
    record = {"schema_version": 1, "run_id": attempt.parent.parent.name + "/" + attempt.name,
              "repo": {"name": name, "commit": receipt["export_head"]},
              "model": {"provider": "unknown", "model": "unknown", "effort": "unknown"},
              "steps": steps, "outcome": "pass" if failure is None else "fail" if failure["class"] == "product" else "incomplete",
              **({"failure": failure} if failure else {}),
              "time": {"waiting_ms": None, "setup_ms": None, "running_ms": None},
              "cost": {"usd": None, "input_tokens": None, "output_tokens": None},
              **({"procedure": {"recipe": "coldrelease", "commands": [shlex.join(item["argv"]) for item in items]}} if items else {}),
              "artifacts": [{"path": "receipt.json", "sha256": rc.sha256((attempt / "receipt.json").read_bytes()),
                             "description": "Coldrelease receipt: the release-safety verdict for this export"}]}
    if "guest_id" in verification:
        record["environment"] = {"host": "unknown", "os": verification["environment"]["image"],
                                 "isolation": "vm", "guest_id": verification["guest_id"]}
        record["artifacts"][0]["description"] += ", including verification_environment.log_sha256"
    write_json(attempt / "verify-evidence.json", record)


def validate_export(attempt, args):
    result = rc.validate_receipt(attempt / "receipt.json", attempt / "export", receipt_args(args, attempt / "manifest.json"))
    require(result["outcome"] == "PASS", result["reasons"][0] if result["reasons"] else "receipt-not-pass")
    receipt = read_json(attempt / "receipt.json")
    require(all(isinstance(receipt.get(k), str) for k in ("source_head", "source_tree")), "receipt-invalid")
    require(rc.git(attempt / "export", "rev-list", "--count", receipt["export_head"]).strip() == b"1", "export-ancestry")
    actual_paths = tracked_export_paths(attempt / "export", receipt["export_head"])
    require(actual_paths == read_json(attempt / "allowlist.json"), "export-allowlist")
    return receipt


def scanner_binary(name, repo):
    binary = shutil.which(name)
    require(binary is not None, "scanner-missing")
    binary = str(Path(binary).resolve())
    require(not Path(binary).is_relative_to(repo), "scanner-inside-source")
    return binary


def scanner_requirements(paths):
    required = set(SECRET_SCANNERS)
    inventory = {Path(path) for path in paths}
    manifests = {}
    for path in sorted(inventory):
        suffix = path.suffix.lower()
        if suffix == ".py":
            required.add("bandit")
        if suffix in SHELLCHECK_SUFFIXES:
            required.add("shellcheck")
        if suffix in POWERSHELL_SUFFIXES:
            required.add("powershell")
        if opengrep_source(path):
            required.add("opengrep")
        locks = MANIFEST_LOCKS.get(path.name)
        if locks is None and re.fullmatch(r"requirements(?:[-_.][^/]+)?\.(?:in|txt)", path.name):
            locks = PYTHON_LOCKS
        if locks is None and suffix in {".csproj", ".fsproj", ".vbproj"}:
            locks = ("packages.lock.json",)
        if locks is not None or path.name in DEPENDENCY_LOCKS:
            required.add("osv-scanner")
        if locks is not None:
            manifests[path.as_posix()] = {path.with_name(lock).as_posix() for lock in locks if path.with_name(lock) in inventory}
    return sorted(required), manifests


def opengrep_source(path):
    return path.suffix.lower() in OTHER_SOURCE_SUFFIXES or path.name in {"Makefile", "Dockerfile"}


def tracked_export_paths(repo, head="HEAD"):
    return sorted(os.fsdecode(p) for p in rc.git(repo, "ls-tree", "-r", "--name-only", "-z", head).split(b"\0") if p)


def scanner_argv(name, binary, root, clone, head, targets=()):
    if name == "osv-scanner":
        offline = ["--offline", "--offline-vulnerabilities"] if rc.env_value("OSV_DB") else []
        return [binary, "scan", "source", "--recursive", "--no-ignore", "--allow-no-lockfiles", "--all-packages", *offline,
                "--config", str(root / "osv-scanner.toml"), "--format", "json", "--output-file", str(root / "results.json"), str(clone)]
    if name == "bandit":
        return [binary, "--recursive", "--ini", str(root / "bandit.ini"), "--ignore-nosec", "--quiet",
                "--format", "json", "--output", str(root / "results.json"), str(clone)]
    if name == "opengrep":
        return [binary, "scan", "--config", str(root / "opengrep.yml"), "--disable-version-check",
                "--disable-nosem", "--no-git-ignore", "--x-ignore-semgrepignore-files", "--max-target-bytes=0",
                "--no-rewrite-rule-ids", "--json", "--output", str(root / "results.json"), "--error", "."]
    if name == "shellcheck":
        return [binary, "--norc", "--format=json1", *(("--", *targets) if targets else ())]
    if name == "gitleaks":
        return [binary, "git", str(clone), "--config", str(root / "gitleaks.toml"), "--gitleaks-ignore-path", str(root),
                "--ignore-gitleaks-allow", "--redact", "--no-banner", "--exit-code", "1",
                "--report-format", "json", "--report-path", str(root / "results.json"), "--log-opts=" + head]
    return [binary, "git", clone.as_uri(), "--branch", head, "--json", "--no-update",
            "--no-verification", "--no-ignore-tag", "--fail", "--fail-on-scan-errors", "--no-color"]


def scanner_environment(name, root):
    env = rc.safe_environment(root / "home", Path("/usr/bin"))
    if name == "opengrep":
        Path(env["XDG_CONFIG_HOME"]).mkdir(mode=0o700)
    return env


def require_supported_flags(name, binary, timeout):
    with tempfile.TemporaryDirectory(prefix="scanner-") as tmp:
        root = Path(tmp)
        env = scanner_environment(name, root)
        subcommand = {"osv-scanner": ["scan", "source"], "bandit": [], "opengrep": ["scan"], "shellcheck": []}.get(name, ["git"])
        _, output = rc.command([binary, *subcommand, "--help"], root, env, timeout)
        argv = scanner_argv(name, binary, root, root / "export", "HEAD")
    text = output.decode(errors="replace")
    flags = sorted({arg.split("=")[0] for arg in argv if arg.startswith("--") and arg != "--"})
    missing = [flag for flag in flags if not re.search(r"(?<![\w-])--(?:\[no-\])?" + re.escape(flag[2:]) + r"(?![\w-])", text)]
    if missing:
        raise rc.AuditError("scanner-unsupported", name + " lacks " + " ".join(missing))


def scan_export(attempt, name, export_identity, timeout, repo, *, appsec=None, accepted_advisories=frozenset()):
    result = {"name": name, "export_head": export_identity["export_head"], "export_tree": export_identity["export_tree"],
              "outcome": "INCOMPLETE", "version": None}
    try:
        binary = None if name == "powershell" else scanner_binary(name, repo)
        with tempfile.TemporaryDirectory(prefix="scanner-") as tmp:
            root = Path(tmp).resolve()
            clone = root / "export"
            env = scanner_environment(name, root)
            if binary is None:
                result["version"] = POWERSHELL_SCANNER_VERSION
                result["binary_sha256"] = rc.sha256(Path(__file__).read_bytes())
            else:
                code, version = rc.command([binary, "version" if name == "gitleaks" else "--version"], root, env, timeout)
                require(code == 0 and version.strip(), "scanner-version")
                lines = version.decode(errors="replace").strip().splitlines()
                result["version"] = (next((line.strip() for line in lines if line.strip().startswith("version:")), lines[0])
                                     if name == "shellcheck" else lines[0])
                if name in MINIMUM_VERSIONS:
                    pattern, minimum = MINIMUM_VERSIONS[name]
                    found = re.fullmatch(pattern, result["version"])
                    require(found and tuple(map(int, found.groups())) >= minimum, "scanner-version")
                result["binary_sha256"] = rc.sha256(Path(binary).read_bytes())
            # Clone objects independently, then check out exactly the receipt commit.
            rc.git(root, "clone", "-q", "--no-local", "--no-checkout", str(attempt / "export"), str(clone))
            rc.git(clone, "checkout", "-q", "--detach", export_identity["export_head"])
            require(rc.git(clone, "rev-parse", "HEAD^{tree}").decode().strip() == export_identity["export_tree"], "scanner-tree")
            before = rc.inventory_digest(clone)
            if name == "gitleaks":
                (root / "gitleaks.toml").write_text('[extend]\nuseDefault = true\n')
            if name == "bandit":
                (root / "bandit.ini").write_text("[bandit]\n")
            if name == "opengrep":
                (root / "opengrep.yml").write_bytes(OPENGREP_RULES)
                result["rules_sha256"] = rc.sha256(OPENGREP_RULES)
            if name == "osv-scanner":
                (root / "osv-scanner.toml").write_text("")
                database = rc.env_value("OSV_DB")
                result["database"] = "offline" if database else "online"
                if database:
                    require(Path(database).is_dir(), "scanner-database-missing")
                    env["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] = str(Path(database).resolve())
            shell_files = ([p for p in tracked_export_paths(clone) if Path(p).suffix.lower() in APPSEC_SUFFIXES[name]]
                           if name in {"shellcheck", "powershell"} else ())
            if name == "powershell":
                code, output = 0, b""
            elif name == "shellcheck" and not shell_files:
                code, output = 0, b'{"comments":[]}'
            else:
                if name == "shellcheck":
                    mirror = root / "shellcheck"
                    for rel in shell_files:
                        target = mirror / rel
                        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                        target.write_bytes(neutralize_shellcheck_directives((clone / rel).read_bytes()))
                    cwd = mirror
                else:
                    cwd = clone if name == "opengrep" else root
                code, output = rc.command(scanner_argv(name, binary, root, clone, export_identity["export_head"], shell_files),
                                          cwd, env, timeout)
            require(code != 124, "scanner-timeout")
            require(not (name == "osv-scanner" and b"no offline version of the OSV database" in output), "scanner-database-missing")
            require(code in ({0, 183} if name == "trufflehog" else {0, 1}), "scanner-exit-code")
            reported = None
            coverage_error = None
            if name == "osv-scanner":
                report = root / "results.json"
                data = read_json(report)
                result["advisories"] = osv_advisories(data, clone, accepted_advisories)
                result["coverage"] = "covered" if any(source["packages"] for source in data["results"]) else "uncovered"
                reported = bool(result["advisories"])
                finding = any(a["blocking"] for a in result["advisories"])
                result["output_sha256"] = rc.sha256(report.read_bytes())
                _, manifests = scanner_requirements(tracked_export_paths(clone))
                scanned_locks = {(clone / source["source"]["path"]).resolve().relative_to(clone).as_posix()
                                 for source in data["results"] if source["packages"]}
                if any(not locks for locks in manifests.values()):
                    coverage_error = "dependency-lock-missing"
                elif any(not (locks & scanned_locks or Path(path).name == "go.mod" and path in scanned_locks)
                         for path, locks in manifests.items()):
                    coverage_error = "dependency-lock-unscanned"
            elif name in APPSEC_SCANNERS:
                appsec = appsec if appsec is not None else rc.Scanner([])
                if name == "powershell":
                    result["findings"] = powershell_findings(clone, appsec, shell_files, monotonic() + timeout)
                    scanned = shell_files
                    output_bytes = rc.canonical_json(result["findings"])
                elif name == "shellcheck":
                    try:
                        data = json.loads(output, object_pairs_hook=rc.unique_json_object)
                    except (ValueError, UnicodeDecodeError) as error:
                        raise rc.AuditError("scanner-report") from error
                    result["findings"] = shellcheck_findings(data, clone, appsec, shell_files)
                    scanned = shell_files
                    output_bytes = output
                else:
                    report = root / "results.json"
                    try:
                        output_bytes = report.read_bytes()
                        data = json.loads(output_bytes, object_pairs_hook=rc.unique_json_object)
                    except (OSError, ValueError, UnicodeDecodeError) as error:
                        raise rc.AuditError("scanner-report") from error
                    if name == "bandit":
                        result["findings"] = bandit_findings(data, clone, appsec)
                        scanned = data["metrics"].keys() - {"_totals"}
                    else:
                        result["findings"] = opengrep_findings(data, clone, appsec)
                        scanned = data["paths"]["scanned"]
                result["coverage"] = "checked" if scanned else "not supported"
                reported = bool(result["findings"])
                finding = any(not f["reviewed"] for f in appsec.findings)
                result["output_sha256"] = rc.sha256(output_bytes)
            elif name == "gitleaks":
                report = root / "results.json"
                rows = read_json(report)
                require(isinstance(rows, list), "scanner-report")
                finding = bool(rows)
                result["output_sha256"] = rc.sha256(report.read_bytes())
            else:
                rows = [json.loads(line) for line in output.splitlines() if line.strip()]
                require(rows and all(isinstance(row, dict) for row in rows), "scanner-report")
                require(any(row.get("msg") == "finished scanning" for row in rows), "scanner-incomplete")
                require(not any(str(row.get("level", "")).lower() in {"error", "fatal"} for row in rows), "scanner-error")
                finding = any("DetectorName" in row or "Raw" in row for row in rows)
                result["output_sha256"] = rc.sha256(output)
            require(rc.inventory_digest(clone) == before, "scanner-mutated")
            require((finding if reported is None else reported) or code == 0, "scanner-exit-code")
            if not finding and name in APPSEC_SCANNERS:
                paths = tracked_export_paths(clone)
                expected = {p for p in paths if Path(p).suffix.lower() in APPSEC_SUFFIXES[name]}
                require(name != "opengrep" or all(p in expected or not opengrep_source(Path(p)) for p in paths),
                        "scanner-language-unsupported")
                covered = {((clone / p).resolve()).relative_to(clone).as_posix() for p in scanned}
                require(expected <= covered, "scanner-coverage-review-required")
            if coverage_error and not finding:
                result["coverage"] = "incomplete"
                raise rc.AuditError(coverage_error)
            require(result.get("coverage") != "uncovered", "scanner-coverage-review-required")
            result["outcome"] = "FAIL" if finding else "PASS"
            if finding:
                result["reason"] = "scanner-findings"
    except (rc.AuditError, OSError, ValueError, TypeError, subprocess.SubprocessError) as error:
        result["reason"] = str(error) if isinstance(error, rc.AuditError) else rc.failure_cause(error)
        if isinstance(error, rc.AuditError) and error.detail:
            result["detail"] = error.detail
    return result


def osv_advisories(data, clone, accepted_advisories=frozenset()):
    require(isinstance(data, dict) and isinstance(data.get("results"), list), "scanner-report")
    advisories = []
    for source in data["results"]:
        require(isinstance(source, dict) and isinstance(source.get("source"), dict)
                and isinstance(source["source"].get("path"), str) and isinstance(source.get("packages"), list), "scanner-report")
        path, base = Path(source["source"]["path"]).resolve(), clone.resolve()
        require(path.is_relative_to(base), "scanner-report")
        for row in source["packages"]:
            require(isinstance(row, dict) and isinstance(row.get("package"), dict)
                    and all(isinstance(row["package"].get(k), str) for k in ("name", "version", "ecosystem")), "scanner-report")
            if "groups" not in row and "vulnerabilities" not in row:
                continue
            require(isinstance(row.get("groups"), list) and isinstance(row.get("vulnerabilities"), list), "scanner-report")
            package = row["package"]
            vulnerabilities = {}
            for vulnerability in row["vulnerabilities"]:
                require(isinstance(vulnerability, dict) and isinstance(vulnerability.get("id"), str)
                        and isinstance(vulnerability.get("affected", []), list), "scanner-report")
                vulnerabilities[vulnerability["id"]] = vulnerability
            groups = row["groups"]
            require({i for group in groups if isinstance(group, dict) and isinstance(group.get("ids"), list)
                     for i in group["ids"]} == set(vulnerabilities), "scanner-report")
            for group in groups:
                require(isinstance(group, dict) and isinstance(group.get("ids"), list) and group["ids"]
                        and all(i in vulnerabilities for i in group["ids"])
                        and isinstance(group.get("max_severity", ""), str), "scanner-report")
                members = [vulnerabilities[i] for i in group["ids"]]
                fixed = sorted({str(event["fixed"]) for member in members for affected in member.get("affected", [])
                                if isinstance(affected, dict) and isinstance(affected.get("package"), dict)
                                and affected["package"].get("ecosystem") == package["ecosystem"]
                                and str(affected["package"].get("name", "")).casefold() == package["name"].casefold()
                                for span in affected.get("ranges") or [] if isinstance(span, dict)
                                for event in span.get("events") or [] if isinstance(event, dict) and "fixed" in event})
                try:
                    score = float(group.get("max_severity") or "nan")
                except ValueError:
                    score = float("nan")
                labels = {str((m.get("database_specific") or {}).get("severity", "")).upper() for m in members
                          if isinstance(m.get("database_specific") or {}, dict)}
                severe = score >= 7.0 or bool(labels & OSV_BLOCKING_SEVERITIES)
                critical = score >= 9.0 or "CRITICAL" in labels
                accepted = severe and not critical and not fixed and set(group["ids"]) <= accepted_advisories
                advisories.append({"ids": sorted(group["ids"]), "aliases": sorted(map(str, group.get("aliases") or [])),
                                   "path": path.relative_to(base).as_posix(), "ecosystem": package["ecosystem"],
                                   "package": package["name"], "version": package["version"],
                                   "max_severity": group.get("max_severity", ""), "fixed": fixed,
                                   "blocking": severe and not accepted, **({"owner_accepted": True} if accepted else {})})
    return advisories


def bandit_findings(data, clone, scanner):
    require(isinstance(data, dict) and isinstance(data.get("results"), list) and isinstance(data.get("errors"), list), "scanner-report")
    if data["errors"]:
        raise rc.AuditError("scanner-error", f"bandit could not scan {len(data['errors'])} files")
    metrics = data.get("metrics")
    require(isinstance(metrics, dict) and "_totals" in metrics, "scanner-report")
    findings, base = [], clone.resolve()
    for row in data["results"]:
        require(isinstance(row, dict) and isinstance(row.get("filename"), str)
                and isinstance(row.get("test_id"), str) and re.fullmatch(r"B\d{3}", row["test_id"])
                and isinstance(row.get("test_name"), str)
                and type(row.get("line_number")) is int and row["line_number"] > 0
                and all(isinstance(row.get(k), str) and row[k] in BANDIT_LEVELS for k in ("issue_severity", "issue_confidence")), "scanner-report")
        path = Path(row["filename"]).resolve()
        require(path.is_relative_to(base) and path.is_file() and row["filename"] in metrics, "scanner-report")
        relative = path.relative_to(base).as_posix()
        finding = {"test_id": row["test_id"], "test_name": scanner.safe_path(row["test_name"]), "path": scanner.safe_path(relative),
                   "line": row["line_number"], "severity": row["issue_severity"], "confidence": row["issue_confidence"]}
        if finding["severity"] == finding["confidence"] == "HIGH":
            identity = rc.canonical_json({key: value for key, value in row.items() if key != "filename"})
            scanner.add("export", "application security", "bandit-" + row["test_id"].lower(), relative,
                        line=finding["line"], value=identity, source_sha256=rc.sha256(path.read_bytes()))
        findings.append(finding)
    return sorted(findings, key=lambda f: (f["path"], f["line"], f["test_id"]))


def opengrep_findings(data, clone, scanner):
    require(isinstance(data, dict) and isinstance(data.get("results"), list)
            and isinstance(data.get("errors"), list) and isinstance(data.get("paths"), dict)
            and isinstance(data["paths"].get("scanned"), list), "scanner-report")
    require(not data["errors"], "scanner-error")
    scanned = data["paths"]["scanned"]
    require(all(isinstance(path, str) and path for path in scanned), "scanner-report")
    base = clone.resolve()
    scanned = {(base / path).resolve() for path in scanned}
    require(all(path.is_relative_to(base) and path.is_file() for path in scanned), "scanner-report")
    findings = []
    for row in data["results"]:
        require(isinstance(row, dict) and isinstance(row.get("check_id"), str)
                and re.fullmatch(r"[a-z][a-z0-9._-]*", row["check_id"]) and isinstance(row.get("path"), str)
                and isinstance(row.get("start"), dict) and isinstance(row.get("extra"), dict), "scanner-report")
        rule, start, severity = row["check_id"], row["start"], row["extra"].get("severity")
        path = (base / row["path"]).resolve()
        require(path in scanned and all(type(start.get(k)) is int and start[k] > 0 for k in ("line", "col"))
                and severity in ("ERROR", "WARNING", "INFO"), "scanner-report")
        relative = path.relative_to(base).as_posix()
        findings.append({"rule_id": scanner.safe_path(rule), "path": scanner.safe_path(relative),
                         "line": start["line"], "severity": severity})
        if severity == "ERROR":
            identity = rc.canonical_json([rule, start["line"], start["col"], rc.sha256(OPENGREP_RULES)])
            scanner.add("export", "application security", "opengrep-" + rule, relative,
                        line=start["line"], value=identity, source_sha256=rc.sha256(path.read_bytes()))
    return sorted(findings, key=lambda f: (f["path"], f["line"], f["rule_id"]))


def parse_heredoc_delimiter(body, index):
    strip_tabs = index < len(body) and body[index] == "-"
    if strip_tabs:
        index += 1
    while index < len(body) and body[index] in " \t":
        index += 1
    delimiter = []
    while index < len(body):
        char = body[index]
        if char in " \t;&|()<>#":
            break
        if char == "\\":
            if index + 1 < len(body):
                delimiter.append(body[index + 1])
                index += 2
            else:
                index += 1
        elif char in "'\"":
            quote = char
            index += 1
            while index < len(body) and body[index] != quote:
                if quote == '"' and body[index] == "\\" and index + 1 < len(body):
                    delimiter.append(body[index + 1])
                    index += 2
                else:
                    delimiter.append(body[index])
                    index += 1
            if index < len(body):
                index += 1
        else:
            delimiter.append(char)
            index += 1
    return ("".join(delimiter), strip_tabs) if delimiter else None, index


def neutralize_shellcheck_comment(comment):
    match = SHELLCHECK_DIRECTIVE.match(comment)
    if not match:
        return comment
    prefix, space, rest = match.groups()
    kept, trailing, dropped = [], "", False
    position = 0
    while position < len(rest):
        while position < len(rest) and rest[position] in " \t":
            position += 1
        if position >= len(rest):
            break
        if rest[position] == "#":
            trailing = rest[position:]
            break
        token_start = position
        quote = None
        while position < len(rest):
            char = rest[position]
            if quote:
                if char == quote:
                    quote = None
                position += 1
            elif char in "'\"":
                quote = char
                position += 1
            elif char in " \t#":
                break
            else:
                position += 1
        token = rest[token_start:position]
        key = token.partition("=")[0] if "=" in token else ""
        if key in {"disable", "extended-analysis"}:
            dropped = True
        else:
            kept.append(token)
    if not dropped:
        return comment
    return (f"{prefix}{space}{' '.join(kept)}" + (f" {trailing}" if trailing else "")
            if kept else "#")


def neutralize_shellcheck_directives(raw):
    out = []
    in_single = in_double = in_ansi_single = False
    arith_parens = []
    pending_heredocs = []
    active_heredoc = None
    continued_word = False
    for raw_line in raw.splitlines(keepends=True):
        line = raw_line.decode("latin-1")
        eol = "\r\n" if line.endswith("\r\n") else "\n" if line.endswith("\n") else ""
        body = line[:-len(eol)] if eol else line
        if active_heredoc is not None:
            delimiter, strip_tabs = active_heredoc
            candidate = body.lstrip("\t") if strip_tabs else body
            if candidate == delimiter:
                active_heredoc = pending_heredocs.pop(0) if pending_heredocs else None
            out.append(raw_line)
            continue
        escaped = False
        word_start = not continued_word
        pre_escape_word_start = True
        continued_word = False
        index = 0
        while index < len(body):
            char = body[index]
            if escaped:
                escaped = False
                word_start = False
            elif in_single:
                if char == "'":
                    in_single = False
                word_start = False
            elif in_ansi_single:
                if char == "\\":
                    escaped = True
                elif char == "'":
                    in_ansi_single = False
                word_start = False
            elif in_double:
                if char == "\\":
                    escaped = True
                elif char == '"':
                    in_double = False
                word_start = False
            elif char == "#" and word_start and not arith_parens:
                body = body[:index] + neutralize_shellcheck_comment(body[index:])
                break
            elif char == "\\":
                pre_escape_word_start = word_start
                escaped = True
                word_start = False
            elif body[index:index + 3] == "$((":
                arith_parens.append(0)
                word_start = False
                index += 3
                continue
            elif not arith_parens and word_start and body[index:index + 2] == "((":
                arith_parens.append(0)
                word_start = False
                index += 2
                continue
            elif arith_parens and char == "(":
                arith_parens[-1] += 1
                word_start = False
            elif arith_parens and arith_parens[-1] > 0 and char == ")":
                arith_parens[-1] -= 1
                word_start = False
            elif arith_parens and arith_parens[-1] == 0 and body[index:index + 2] == "))":
                arith_parens.pop()
                word_start = False
                index += 2
                continue
            elif body[index:index + 2] == "$'":
                in_ansi_single = True
                word_start = False
                index += 2
                continue
            elif char == "'":
                in_single = True
                word_start = False
            elif char == '"':
                in_double = True
                word_start = False
            elif not arith_parens and body[index:index + 3] == "<<<":
                word_start = False
                index += 3
                continue
            elif not arith_parens and body[index:index + 2] == "<<":
                spec, index = parse_heredoc_delimiter(body, index + 2)
                if spec is not None:
                    pending_heredocs.append(spec)
                word_start = False
                continue
            else:
                word_start = char in " \t;&|()"
            index += 1
        if escaped and not (in_single or in_double or in_ansi_single):
            continued_word = not pre_escape_word_start
        if pending_heredocs and not (in_single or in_double or in_ansi_single) and not escaped:
            active_heredoc = pending_heredocs.pop(0)
        out.append((body + eol).encode("latin-1"))
    return b"".join(out)


def shellcheck_findings(data, clone, scanner, targets):
    require(isinstance(data, dict) and isinstance(data.get("comments"), list), "scanner-report")
    base = clone.resolve()
    scanned = {(base / path).resolve() for path in targets}
    require(all(path.is_relative_to(base) and path.is_file() for path in scanned), "scanner-report")
    findings = []
    for row in data["comments"]:
        require(isinstance(row, dict) and isinstance(row.get("file"), str) and row["file"]
                and type(row.get("code")) is int and row["code"] > 0
                and type(row.get("line")) is int and row["line"] > 0
                and type(row.get("column")) is int and row["column"] > 0
                and isinstance(row.get("level"), str) and row["level"] in SHELLCHECK_LEVELS, "scanner-report")
        path = (base / row["file"]).resolve()
        require(path in scanned and path.is_relative_to(base) and path.is_file(), "scanner-report")
        relative = path.relative_to(base).as_posix()
        rule_id = f"SC{row['code']}"
        findings.append({"rule_id": rule_id, "path": scanner.safe_path(relative),
                         "line": row["line"], "column": row["column"], "severity": row["level"]})
        if row["level"] in SHELLCHECK_BLOCKING_LEVELS:
            identity = rc.canonical_json([rule_id, row["line"], row["column"], row["level"]])
            scanner.add("export", "application security", "shellcheck-" + rule_id.lower(), relative,
                        line=row["line"], value=identity, source_sha256=rc.sha256(path.read_bytes()))
    return sorted(findings, key=lambda f: (f["path"], f["line"], f["column"], f["rule_id"]))


def ps_command(names):
    return r"(?<![\w$.-])(?:" + names + r")(?:\.exe)?(?![\w.-])"


def ps_parameter(name, shortest):
    return r"(?<![\w-])-(?:" + "|".join(name[:k] for k in range(len(name), shortest - 1, -1)) + r")(?![\w-])"


def ps_rule(*patterns):
    return [(view, re.compile(pattern, re.I | re.S)) for view, pattern in patterns]


PS_IEX = ps_command("invoke-expression|iex")
PS_SCRIPTBLOCK = (r"\[\s*+(?:system\.)?(?:management\.automation\.)?scriptblock\s*+\]\s*+::\s*+create(?!\w)"
                  r"|\.\s*+(?:invokescript|newscriptblock|addscript)\s*+\(")
PS_SHELL = ps_command("cmd|powershell|pwsh|bash|sh")
PS_VARIABLE = r"\$(?!(?:true|false|null)(?!\w))"
POWERSHELL_SCANNER_VERSION = "coldrelease-powershell 2"
POWERSHELL_MAX_BYTES = 2 * 1024 * 1024
POWERSHELL_RULES = {
    "powershell-invoke-expression": [ps_rule(("code", PS_IEX))],
    "powershell-dynamic-scriptblock": [ps_rule(("code", PS_SCRIPTBLOCK))],
    "powershell-dynamic-invocation": [ps_rule(("code", r"\.\s*+invokecommand(?![\w-])"))],
    "powershell-download-execute": [ps_rule(
        ("text", ps_command("invoke-webrequest|iwr|invoke-restmethod|irm|curl|wget|start-bitstransfer")
         + r"|\.\s*+download(?:string|data)|net\.webclient|\.\s*+getstring(?:async)?\s*+\("),
        ("code", PS_IEX + "|" + PS_SCRIPTBLOCK + r"|\|\s*+(?:&\s*+)?(?:powershell|pwsh)(?:\.exe)?(?![\w-])"))],
    "powershell-process-injection": [
        ps_rule(("text", r"^\s*+(?:&\s*+)?['\"]?" + PS_SHELL), ("code", PS_VARIABLE)),
        ps_rule(("code", ps_command("start-process|saps|start")
                 + r"|\[\s*+(?:system\.)?diagnostics\.process\s*+\]\s*+::\s*+start(?!\w)"),
                ("text", PS_SHELL), ("code", PS_VARIABLE)),
    ],
    "powershell-tls-bypass": [
        ps_rule(("code", r"server(?:certificate|certificatecustom)validationcallback\s*+\+?="
                         r"|dangerousacceptanyservercertificatevalidator|checkcertificaterevocationlist\s*+=\s*+\$false")),
        ps_rule(("code", ps_parameter("skipcertificatecheck", 5) + r"(?!\s*+:\s*+\$false)")),
        ps_rule(("text", r"securityprotocoltype\s*+\]\s*+::\s*+(?:ssl2|ssl3|tls|tls11)(?!\w)")),
        ps_rule(("code", r"securityprotocol(?!type)"),
                ("text", r"(?<![\w.])['\"]?(?:ssl2|ssl3|tls|tls11|12|48|192|768)(?![\w.])")),
        ps_rule(("code", ps_parameter("sslprotocol", 2)), ("text", r"(?<![\w.])(?:ssl2|ssl3|tls|tls11)(?![\w.])")),
    ],
    "powershell-plaintext-secret": [
        ps_rule(("code", ps_command("convertto-securestring")), ("code", ps_parameter("asplaintext", 1)),
                ("code", r"'[^']*+'|\"[^\"$]*+\"")),
        ps_rule(("code", r"\$(?:\w+:)?\w*(?:password|passwd|pwd|secret|apikey|api_key|token)\s*+=\s*+(?:'[^']+'|\"[^\"$]+\")")),
        ps_rule(("code", r"(?<![\w-])-(?:password|token|apikey|secret)\s++(?:'[^']+'|\"[^\"$]+\")")),
    ],
    "powershell-encoded-command": [
        ps_rule(("text", ps_parameter("encodedcommand", 6) + "|" + ps_parameter("ec", 2))),
        ps_rule(("text", ps_parameter("encodedcommand", 1)), ("text", ps_command("powershell|pwsh"))),
    ],
    "powershell-execution-policy-bypass": [
        ps_rule(("text", "(?:" + ps_parameter("executionpolicy", 2) + "|" + ps_parameter("ep", 2)
                 + r")\s*+(?::\s*+)?['\"]?\s*+(?:bypass|unrestricted)(?![\w-])")),
        ps_rule(("text", ps_command("set-executionpolicy")), ("text", r"(?<![\w-])(?:bypass|unrestricted)(?![\w-])")),
    ],
}
POWERSHELL_LOOKALIKES = str.maketrans({"‘": "'", "’": "'", "‚": "'", "‛": "'",
                                       "“": '"', "”": '"', "„": '"',
                                       "–": "-", "—": "-", "―": "-"})
PS_HERE_OPEN = re.compile(r"@(['\"])[ \t]*+(?=\n)")
PS_HERE_CLOSE = {"'": re.compile(r"\n[ \t]*+'@"), '"': re.compile(r'\n[ \t]*+"@')}
PS_SINGLE_BODY = re.compile(r"(?:[^']++|'')*+(?=')")
PS_CODE_RUN = re.compile(r"[^<#'\"`@()\-]++")
PS_STRING_RUN = re.compile(r'[^`$"\n]++')
PS_INTERPOLATION = re.compile(r"[\w{:?^$]")
PS_NOT_NEWLINE = re.compile(r"[^\n]")
PS_BRACKET = re.compile(r"[()\[\]{}]")
PS_CONCAT = re.compile(r"\s*+\+\s*+")
PS_IEX_NAME = re.compile(r"\s*+(?:microsoft\.powershell\.utility\\)?(?:invoke-expression|iex)(?:\.exe)?\s*+", re.I)
PS_INVOKE = re.compile(r"(?:(?<![\w$.)\]&])&(?!&)|(?<![\w$)\]}.])\.(?=\s*+[$(\[@\"]))\s*+"
                       r"(?:\$(?:\{?((?:\w+:)?)(\w++)\}?(?![\w.\[:]))?|[(\[@]|\"[^\"$]*+\$)", re.I)
PS_WORD = re.compile(r"(\$\{?(?:\w+:)?)?(?<![\w-])(\w++)")
PS_VARIABLE_USE = re.compile(r"(\]\s*+)?\$\{?((?:\w+:)?)(\w++)\}?(\s*+(?:[-+*/%?]*+=(?!=)|,))?")
PS_SHADOW_TEXT = re.compile(r"variable|alias|function:|sessionstate", re.I)
PS_SHADOW_CODE = re.compile(r"(?<![\w$.-])trap(?![\w-])|\.\s*+value\s*+[-+*/%?]*+=(?!=)|(?<![\w-])using\s++module(?![\w-])|(?<![\w$)\]}.])\.\s"
                            r"|(?<![\w$.-])(?:(?:set|new|clear|copy|rename|move)-item|(?:set|add|clear)-content"
                            r"|import-module|si|ni|cli|cpi|cp|copy|rni|ren|mi|mv|move|sc|ac|clc|sal|nal|ipal|ipmo)(?![\w-])"
                            r"|(?<![\w$.-])(?:function|filter)\s++(?:(?:[\w-]+:)?(?:resolve-path|join-path)(?![\w-])|['\"$])",
                            re.I)
PS_BLANK = re.compile(r"\s*+")
PS_DECLARATION = re.compile(r"\s*+(?:\[[^\]]*+\]\s*+)*(?:param|function|filter|workflow|configuration|foreach|for|catch|trap)(?![\w-])", re.I)
PS_PATH_COMMAND = re.compile(r"\s*+(\(\s*+)?(?:microsoft\.powershell\.management\\)?(?:resolve-path|join-path)(?=[\s();|]|$)",
                             re.I)
PS_PATH_TAIL = re.compile(r"\s*+(?:\.\s*+(?:path|providerpath))?\s*+", re.I)


def powershell_deadline(deadline):
    require(monotonic() <= deadline, "scanner-timeout")


def powershell_source(raw):
    try:
        text = raw.decode("utf-16") if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None
    if "\0" in text:
        return None
    return text.replace("\r\n", "\n").replace("\r", "\n").translate(POWERSHELL_LOOKALIKES)


def powershell_views(text, deadline):
    code, plain, drops, literals = [], [], [], []
    size = index = steps = 0
    stack = [["code", 0, 0, None, 0]]

    def put(code_part, text_part):
        nonlocal size
        code.append(code_part)
        plain.append(text_part)
        size += len(code_part)

    def hide(chunk):
        put(PS_NOT_NEWLINE.sub(" ", chunk), chunk)

    def views(unterminated):
        return "".join(code), "".join(plain), drops, literals, unterminated

    while index < len(text):
        steps += 1
        if steps & 0xFFFF == 0:
            powershell_deadline(deadline)
        mode = stack[-1]
        char, after = text[index], text[index + 1:index + 2]
        if mode[0] in {"code", "sub"}:
            token_start = index == 0 or text[index - 1] in " \t\n;|&(){},="
            run = PS_CODE_RUN.match(text, index)
            here = PS_HERE_OPEN.match(text, index) if char == "@" else None
            if run:
                put(run[0], run[0])
                index = run.end()
            elif char == "<" and after == "#":
                end = text.find("#>", index + 2)
                if end < 0:
                    return views(index)
                blank = PS_NOT_NEWLINE.sub(" ", text[index:end + 2])
                put(blank, blank)
                index = end + 2
            elif char == "#" and token_start or text.startswith("--%", index) and token_start:
                end = text.find("\n", index)
                end = len(text) if end < 0 else end
                chunk = text[index:end] if char == "-" else " " * (end - index)
                put(chunk, chunk)
                index = end
            elif here and here[1] == "'":
                closing = PS_HERE_CLOSE["'"].search(text, here.end())
                if closing is None:
                    return views(index)
                start = size
                put(here[0], here[0])
                hide(text[here.end():closing.start()])
                put(closing[0], closing[0])
                literals.append((start, size, text[here.end():closing.start()]))
                index = closing.end()
            elif here:
                stack.append(["here", 0, index, [], size])
                put(here[0], here[0])
                index = here.end()
            elif char == "'":
                body = PS_SINGLE_BODY.match(text, index + 1)
                if body is None:
                    return views(index)
                start = size
                put("'", "'")
                hide(body[0])
                put("'", "'")
                literals.append((start, size, body[0].replace("''", "'")))
                index = body.end() + 1
            elif char == '"':
                stack.append(["string", 0, index, [], size])
                put(char, char)
                index += 1
            elif char == "`":
                if after == "\n":
                    put("  ", "  ")
                else:
                    drops.append(size)
                    put(after, after)
                index += 1 + len(after)
            else:
                if mode[0] == "sub" and char == "(":
                    mode[1] += 1
                elif mode[0] == "sub" and char == ")":
                    if mode[1] == 0:
                        stack.pop()
                    else:
                        mode[1] -= 1
                put(char, char)
                index += 1
            continue
        closing = PS_HERE_CLOSE['"'].match(text, index) if mode[0] == "here" else None
        run = PS_STRING_RUN.match(text, index)
        if closing:
            put(closing[0], closing[0])
            stack.pop()
            if mode[3] is not None:
                literals.append((mode[4], size, "".join(mode[3])))
            index = closing.end()
        elif run:
            hide(run[0])
            if mode[3] is not None:
                mode[3].append(run[0])
            index = run.end()
        elif char == "`":
            step = 1 if mode[0] == "here" and after == "\n" else 2
            hide(text[index:index + step])
            if mode[3] is not None:
                mode[3].append(text[index + step - 1:index + step])
            index += step
        elif char == "$" and after == "(":
            put("$(", "$(")
            mode[3] = None
            stack.append(["sub", 0, index, None, size])
            index += 2
        elif char == "$" and PS_INTERPOLATION.match(after):
            put("$", "$")
            mode[3] = None
            index += 1
        elif mode[0] == "string" and char == '"' and after != '"':
            put(char, char)
            stack.pop()
            if mode[3] is not None:
                literals.append((mode[4], size, "".join(mode[3])))
            index += 1
        else:
            step = 2 if mode[0] == "string" and char == '"' else 1
            hide(text[index:index + step])
            if mode[3] is not None:
                mode[3].append(char)
            index += step
    return views(stack[-1][2] if len(stack) > 1 else None)


def powershell_statements(code, deadline):
    start, depth, tail, ahead, blocks = 0, 0, "", 0, []
    for index, char in enumerate(code):
        if index & 0xFFFF == 0:
            powershell_deadline(deadline)
        if char in "([":
            depth += 1
        elif char in ")]":
            depth = max(depth - 1, 0)
        if char in ";{}" or char == "\n" and depth == 0:
            if char == "\n":
                if tail.endswith(("|", ",", "=", "+", "(", "&&", "||")):
                    continue
                ahead = max(ahead, index + 1)
                while ahead < len(code) and code[ahead].isspace():
                    ahead += 1
                if ahead < len(code) and code[ahead] in "|.":
                    continue
            if tail:
                yield start, index, blocks[-1] if blocks else -1
            start, tail = index + 1, ""
            if char == "{":
                blocks.append(index)
            elif char == "}" and blocks:
                blocks.pop()
        elif not char.isspace():
            tail = (tail + char)[-2:]
    if tail:
        yield start, len(code), blocks[-1] if blocks else -1


def powershell_unbalanced(code):
    opened = []
    for match in PS_BRACKET.finditer(code):
        if match[0] in "([{":
            opened.append(match)
        elif not opened or opened.pop()[0] != {")": "(", "]": "[", "}": "{"}[match[0]]:
            return match.start()
    return opened[0].start() if opened else None


def powershell_constant_commands(code, literals):
    chain_start, value, previous_end = None, [], None
    for start, end, text in literals:
        if previous_end is not None and PS_CONCAT.fullmatch(code, previous_end, start):
            value.append(text)
        else:
            if chain_start is not None and PS_IEX_NAME.fullmatch("".join(value)):
                yield chain_start
            chain_start, value = start, [text]
        previous_end = end
    if chain_start is not None and PS_IEX_NAME.fullmatch("".join(value)):
        yield chain_start


def powershell_path_value(rhs):
    command = PS_PATH_COMMAND.match(rhs)
    if not command or "|" in rhs:
        return False
    if not command[1]:
        return True
    depth = 0
    for index in range(command.start(1), len(rhs)):
        depth += (rhs[index] in "([{") - (rhs[index] in ")]}")
        if depth == 0:
            return PS_PATH_TAIL.fullmatch(rhs, index + 1) is not None
    return False


def powershell_block_ends(code):
    ends, opened = {-1: len(code)}, []
    for match in re.finditer(r"[{}]", code):
        if match[0] == "{":
            opened.append(match.start())
        elif opened:
            ends[opened.pop()] = match.start()
    return ends


def powershell_path_variables(code, plain, statements, deadline):
    if PS_SHADOW_TEXT.search(plain) or PS_SHADOW_CODE.search(code):
        return set()
    unsafe = {match[2].lower() for match in PS_WORD.finditer(code) if not match[1]}
    ends = powershell_block_ends(code)
    shapes, safe, found = {}, {}, -1
    for count, use in enumerate(PS_VARIABLE_USE.finditer(code)):
        if count & 0xFFF == 0:
            powershell_deadline(deadline)
        name = use[3].lower()
        if name in unsafe:
            continue
        while found + 1 < len(statements) and statements[found + 1][0] <= use.start():
            found += 1
        start, end, block = statements[found] if found >= 0 else (0, 0, -1)
        if found not in shapes:
            shapes[found] = (PS_DECLARATION.match(code, start, end) is not None, PS_BLANK.match(code, start).end())
        declaration, first = shapes[found]
        if use[1] or declaration or not start <= use.start() < end:
            unsafe.add(name)
        elif not use[4]:
            if name not in safe or not safe[name][0] < use.start() < safe[name][1]:
                unsafe.add(name)
        elif (name in safe or use[2] or use[4].strip() != "=" or use.start() != first
              or not powershell_path_value(code[use.end():end])):
            unsafe.add(name)
        else:
            safe[name] = (block, ends.get(block, len(code)))
    powershell_deadline(deadline)
    return set(safe) - unsafe


def powershell_dynamic_invocations(code, plain, statements, deadline):
    sites = list(PS_INVOKE.finditer(code))
    safe = powershell_path_variables(code, plain, statements, deadline) if any(site[2] for site in sites) else set()
    for site in sites:
        if site[1] or not site[2] or site[2].lower() not in safe:
            yield site.start()


def powershell_scan(raw, deadline=float("inf")):
    text = powershell_source(raw)
    if text is None:
        return [("powershell-undecodable", 1, 1)]
    code, plain, drops, literals, unterminated = powershell_views(text, deadline)
    newlines = [match.start() for match in re.finditer("\n", text)]

    def position(offset):
        line = bisect_left(newlines, offset)
        return line + 1, offset - (newlines[line - 1] if line else -1)

    def located(rule_id, view_index):
        return rule_id, *position(view_index + bisect_right(drops, view_index))

    findings = set()
    if unterminated is not None:
        findings.add(("powershell-unterminated", position(unterminated)[0], 1))
    unbalanced = powershell_unbalanced(code)
    if unbalanced is not None:
        findings.add(located("powershell-unbalanced", unbalanced))
    statements = list(powershell_statements(code, deadline))
    for start, end, _ in statements:
        powershell_deadline(deadline)
        views = {"code": code[start:end], "text": plain[start:end]}
        for rule_id, alternatives in POWERSHELL_RULES.items():
            for patterns in alternatives:
                matches = [pattern.search(views[view]) for view, pattern in patterns]
                if all(matches):
                    findings.add(located(rule_id, start + matches[0].start()))
                    break
    findings.update(located("powershell-invoke-expression", index)
                    for index in powershell_constant_commands(code, literals))
    findings.update(located("powershell-dynamic-invocation", index)
                    for index in powershell_dynamic_invocations(code, plain, statements, deadline))
    powershell_deadline(deadline)
    return sorted(findings, key=lambda f: (f[1], f[2], f[0]))


def powershell_read(path, deadline):
    with path.open("rb") as handle:
        raw = handle.read(POWERSHELL_MAX_BYTES + 1)
        if len(raw) <= POWERSHELL_MAX_BYTES:
            return rc.sha256(raw), powershell_scan(raw, deadline)
        digest = hashlib.sha256(raw)
        while chunk := handle.read(1024 * 1024):
            powershell_deadline(deadline)
            digest.update(chunk)
    return digest.hexdigest(), [("powershell-too-large", 1, 1)]


def powershell_findings(clone, scanner, targets, deadline):
    base = clone.resolve()
    findings = []
    for relative in targets:
        powershell_deadline(deadline)
        path = (base / relative).resolve()
        require(path.is_relative_to(base) and path.is_file(), "scanner-report")
        source_sha256, results = powershell_read(path, deadline)
        for rule_id, line, column in results:
            findings.append({"rule_id": rule_id, "path": scanner.safe_path(relative), "line": line, "column": column,
                             "severity": "error"})
            scanner.add("export", "application security", rule_id, relative, line=line,
                        value=rc.canonical_json([rule_id, line, column, "error"]), source_sha256=source_sha256)
    return sorted(findings, key=lambda f: (f["path"], f["line"], f["column"], f["rule_id"]))


def scanner_result_passed(result):
    return result.get("outcome") == "PASS" and (result["name"] != "osv-scanner" or result.get("coverage") == "covered")


def coverage_gaps(required, results):
    require(isinstance(results, list) and all(isinstance(r, dict) and isinstance(r.get("name"), str)
            and r["name"] in SCANNERS and r.get("outcome") in ("PASS", "FAIL", "INCOMPLETE") for r in results),
            "scanner-results")
    by_name = {result["name"]: result for result in results}
    gaps = {}
    for name in required:
        result = by_name.get(name)
        if result is None:
            gaps[name] = "scanner-missing"
        elif result["outcome"] != "FAIL" and (not scanner_result_passed(result)
                or name in APPSEC_SCANNERS and result.get("coverage") != "checked"):
            gaps[name] = result.get("reason", "scanner-coverage-review-required")
    return gaps


def owner_coverage_acceptance(denylist, tree, gaps, scanner):
    if not gaps:
        return None
    raw = denylist.read_bytes()
    if not raw.lstrip().startswith(b"{"):
        return None
    policy = json.loads(raw, object_pairs_hook=rc.unique_json_object)
    acceptance = policy.get("coverage_acceptance")
    if acceptance is None:
        return None
    require(isinstance(acceptance, dict) and set(acceptance) == {"id", "export_tree", "gaps"}
            and isinstance(acceptance["id"], str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}", acceptance["id"])
            and isinstance(acceptance["export_tree"], str) and re.fullmatch(r"[a-f0-9]{40,64}", acceptance["export_tree"])
            and isinstance(acceptance["gaps"], dict) and acceptance["gaps"]
            and all(name in SCANNERS and isinstance(reason, str) and re.fullmatch(r"[a-z0-9-]+", reason)
                    for name, reason in acceptance["gaps"].items()), "coverage-acceptance-invalid")
    if acceptance["export_tree"] == tree and acceptance["gaps"] == gaps:
        require(reference_denylist(denylist, scanner)["sha256"] == rc.sha256(raw), "denylist-not-reference")
        return scanner.safe_path(acceptance["id"])
    return None


def owner_advisory_acceptance(denylist, tree, scanner):
    raw = denylist.read_bytes()
    if not raw.lstrip().startswith(b"{"):
        return frozenset()
    acceptance = json.loads(raw, object_pairs_hook=rc.unique_json_object).get("advisory_acceptance")
    if acceptance is None:
        return frozenset()
    require(isinstance(acceptance, dict) and set(acceptance) == {"export_tree", "advisories"}
            and isinstance(acceptance["export_tree"], str) and re.fullmatch(r"[a-f0-9]{40,64}", acceptance["export_tree"])
            and isinstance(acceptance["advisories"], list) and acceptance["advisories"]
            and all(isinstance(i, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,79}", i) for i in acceptance["advisories"]),
            "advisory-acceptance-invalid")
    if acceptance["export_tree"] != tree:
        return frozenset()
    require(reference_denylist(denylist, scanner)["sha256"] == rc.sha256(raw), "denylist-not-reference")
    return frozenset(acceptance["advisories"])


def approval_coverage(args, attempt, results):
    export = attempt / "export"
    required, manifests = scanner_requirements(tracked_export_paths(export))
    gaps = coverage_gaps(required, results)
    osv = next((r for r in results if r["name"] == "osv-scanner"), None)
    owner_accepted = {i for a in (osv or {}).get("advisories", []) if a.get("owner_accepted") for i in a["ids"]}
    if owner_accepted:
        tree = rc.export_identity(export)["export_tree"]
        require(owner_accepted <= owner_advisory_acceptance(args.denylist, tree, args.redactor), "advisory-acceptance-stale")
    if any(not locks for locks in manifests.values()) and osv and osv["outcome"] == "PASS":
        gaps["osv-scanner"] = "dependency-lock-missing"
    if gaps:
        require(set(gaps) <= {r["name"] for r in results if r["outcome"] == "INCOMPLETE"}
                and any(r["name"] in SECRET_SCANNERS and scanner_result_passed(r) for r in results)
                and owner_coverage_acceptance(args.denylist, rc.export_identity(export)["export_tree"], gaps, args.redactor),
                "coverage-required")
    return gaps


def scan_bindings(results, receipt, selection, accepted):
    require(sorted(r["name"] for r in results) == sorted(selection) and len(set(selection)) == len(selection)
            and set(selection) <= set(SCANNERS), "scanner-selection")
    for result in results:
        usable = (scanner_result_passed(result) and result.get("version")) or (
            result["name"] in accepted and result["outcome"] == "INCOMPLETE")
        require(usable and result.get("export_head") == receipt["export_head"]
                and result.get("export_tree") == receipt["export_tree"], "scanner-not-pass")
    return [{"name": r["name"], "result_sha256": rc.sha256(rc.canonical_json(r))} for r in sorted(results, key=lambda r: r["name"])]


def approved_baseline(repo, run):
    published = [p for p in other_runs(repo, run) if (p / "published.json").is_file() and (p / "approval.json").is_file()]
    for previous in sorted(published, key=lambda p: (p / "published.json").stat().st_mtime_ns, reverse=True):
        try:
            return read_json(previous / "approval.json")["allowlist"]
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return []


def target_value(repo, target):
    require(isinstance(target, str) and target and not target.startswith("-") and "\0" not in target, "target-invalid")
    remotes = rc.git(repo, "remote").decode().splitlines()
    if target in remotes:
        urls = rc.git(repo, "remote", "get-url", "--push", "--all", target).decode().splitlines()
        require(len(urls) == 1, "target-ambiguous")
        target = urls[0]
    require(target and not target.startswith("-"), "target-invalid")
    if ":" not in target:
        target = str((repo / target).resolve())
    require(":" in target or Path(target).is_absolute(), "target-invalid")
    return target


def refuse_source_target(repo, run, target):
    source_urls = []
    if (run / "source.json").is_file():
        source_urls.extend((read_json(run / "source.json")["url"], str(run / "mirror.git")))
    source_remotes = {"origin"}
    for entry in os.fsdecode(rc.git(repo, "config", "--null", "--list")).split("\0"):
        key, _, value = entry.partition("\n")
        if key == "remote.pushdefault" or re.fullmatch(r"branch\..+\.(?:remote|pushremote)", key):
            source_remotes.add(value)
    remotes = set(rc.git(repo, "remote").decode().splitlines())
    for remote in sorted(source_remotes & remotes):
        for flags in ((), ("--push",)):
            source_urls.extend(os.fsdecode(rc.git(repo, "remote", "get-url", "--all", *flags, remote)).splitlines())
    git_dirs = rc.git(repo, "rev-parse", "--path-format=absolute", "--git-dir", "--git-common-dir")
    source_keys = {repo, *(Path(path).resolve() for path in os.fsdecode(git_dirs).splitlines())}
    source_keys.update(repository_key(repo, url) for url in source_urls)
    require(repository_key(repo, target) not in source_keys, "target-is-source")


def public_head(repo, target, ref, timeout, credentials):
    rows = [row.split("\t") for row in rc.git(repo, "ls-remote", "--refs", target, ref, timeout=timeout, credentials=credentials).decode().splitlines()]
    named = [row for row in rows if row[-1] == ref]
    require(len(named) <= 1, "target-ambiguous")
    if not named:
        return None
    require(re.fullmatch(r"[a-f0-9]{40,64}", named[0][0]), "target-invalid")
    return named[0][0]


def public_product_names(repo, args):
    if not args.target or args.first_release:
        return frozenset(), None
    target = target_value(repo, args.target)
    match = rc.GITHUB_REPOSITORY.fullmatch(target)
    if not match or not GITHUB_NAME.fullmatch(match[1]) or not args.ref.startswith("refs/heads/"):
        return frozenset(), None
    owner, name = match[1].split("/")
    names = [name]
    with tempfile.TemporaryDirectory(prefix="public-names-") as tmp, anonymous_home():
        clone = Path(tmp)
        rc.git(clone, "init", "--bare", "-q")
        try:
            rc.git(clone, "-c", "http.followRedirects=false", "-c", "core.askPass=false",
                   "fetch", "-q", "--depth=1", "--no-tags", "--", anonymous_url(target), args.ref, timeout=args.timeout)
            head = rc.git(clone, "rev-parse", "--verify", "FETCH_HEAD^{commit}").decode().strip()
        except (rc.AuditError, subprocess.TimeoutExpired):
            return frozenset(), None
        if args.refresh_from is not None:
            require(head == args.refresh_from, "target-moved")
        metadata = head + ":pyproject.toml"
        with suppress(rc.AuditError, ValueError):
            entry = rc.git(clone, "ls-tree", head, "--", "pyproject.toml")
            if (entry.startswith((b"100644 blob ", b"100755 blob "))
                    and int(rc.git(clone, "cat-file", "-s", metadata)) <= rc.MAX_METADATA_BYTES):
                project = rc.tomllib.loads(rc.git(clone, "cat-file", "blob", metadata).decode()).get("project")
                if isinstance(project, dict):
                    names.append(project.get("name"))
                    scripts = project.get("scripts")
                    if isinstance(scripts, dict):
                        names.extend(key for key, value in scripts.items() if isinstance(value, str))
    source_owner = (source_name(repo, args.remote) or "").partition("/")[0]
    protected = {owner.casefold(), source_owner.casefold()}
    products = frozenset(value.casefold() for value in names
                         if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", value)
                         and value.casefold() not in protected)
    return products, [target, args.ref, head]


def reference_denylist(denylist, scanner):
    path = Path.home() / ".coldlocker" / "release-denylist.sha256"
    raw = denylist.read_bytes()
    entries = rc.load_terms(denylist)
    patterns = sum(isinstance(entry, dict) for entry in entries)
    used = {"path": str(denylist), "sha256": rc.sha256(raw), "terms": len(entries) - patterns, "patterns": patterns}
    described = "%s (sha256 %s, %d terms, %d patterns)" % (
        scanner.safe_path(used["path"]), used["sha256"], used["terms"], used["patterns"])
    reference_path = scanner.safe_path(str(path))
    try:
        reference = path.read_text(encoding="ascii").strip()
    except (OSError, ValueError):
        rc.explain("this host has no reference denylist hash at %s; the owner writes the reference denylist's sha256 there. "
                   "Denylist given: %s" % (reference_path, described))
        raise rc.AuditError("denylist-reference-missing") from None
    if not re.fullmatch(r"[a-f0-9]{64}", reference):
        rc.explain("%s must hold one sha256 (64 lowercase hex characters)" % reference_path)
        raise rc.AuditError("denylist-reference-invalid")
    if used["sha256"] != reference:
        rc.explain("denylist %s is not this host's reference denylist (sha256 %s from %s); pass the reference file the export used"
                   % (described, reference, reference_path))
        raise rc.AuditError("denylist-not-reference")
    return used


def check_branch_protection(target, ref, timeout, scanner):
    match = rc.GITHUB_REPOSITORY.fullmatch(target)
    if not match:
        return
    checks = GITHUB.admin_required_checks(match[1], ref.removeprefix("refs/heads/"), timeout)
    if checks:
        rc.explain("%s %s requires the status check(s) %s and applies them to admins, so GitHub will refuse the guarded push. "
                   "The owner chooses one way out: turn off 'Do not allow bypassing the above settings' for that branch "
                   "(the owner's push then lands and the checks run on it afterwards), or remove the required check. "
                   "Then rerun approve." % (scanner.safe_path(match[1]), scanner.safe_path(ref),
                                            ", ".join(scanner.safe_path(check) for check in checks)))
        raise rc.AuditError("target-requires-checks")


def receipt_age_ok(receipt):
    created = datetime.fromisoformat(receipt["created_at"])
    age = datetime.now(timezone.utc) - created
    return created.tzinfo is not None and 0 <= age.total_seconds() <= RECORD_MAX_AGE_DAYS * 86400


def push_command(run, record):
    lease = [] if record.get("target_visibility") == "PRIVATE" else [
        "--force-with-lease=" + record["ref"] + ":" + (record["expected_public_head"] or "")]
    return ["git", "-C", str(run / "release.git"), "push", *lease, "public", record["release_head"] + ":" + record["ref"]]


def push_instructions(run, record, scanner):
    push = push_command(run, record)
    if any(scanner.contains_derived_identity(arg) for arg in push):
        template = push_command(Path("PRIVATE_RUN_DIRECTORY"), {**record, "ref": "PRIVATE_REF"})
        return {"next": "substitute the private run directory and ref from approval.json into " + shlex.join(template)}
    return {"push": push, "next": shlex.join(push)}


def stage_release(repo, attempt, run, receipt, target, ref, expected, timeout, credentials):
    release = run / "release.git"
    shutil.rmtree(release, ignore_errors=True)
    rc.git(run, "init", "-q", "--bare", str(release))
    rc.git(release, "fetch", "-q", "--no-tags", str(attempt / "export"), "HEAD")
    require(rc.git(release, "rev-parse", "FETCH_HEAD").decode().strip() == receipt["export_head"], "export-ancestry")
    if "upstream_base" in receipt:
        rc.git(release, "fetch", "-q", "--no-tags", str(repo), receipt["source_head"], timeout=timeout)
        head = contribution_head(release, receipt)
    else:
        head, body = release_commit(attempt / "export", receipt, expected)
        if body is not None:
            rc.git(release, "fetch", "-q", "--no-tags", target, ref, timeout=timeout, credentials=credentials)
            require(rc.git(release, "rev-parse", "FETCH_HEAD").decode().strip() == expected, "target-moved")
            require(rc.git(release, "hash-object", "-w", "-t", "commit", "--stdin", input=body).decode().strip() == head, "export-ancestry")
    rc.git(release, "update-ref", "refs/heads/release", head)
    rc.git(release, "symbolic-ref", "HEAD", "refs/heads/release")
    rc.git(release, "remote", "add", "public", target)
    return head


def staged_gate(release, target, ref, head, expected, args, scanner, *, contribution=False, missing_repo=False, first_release=False):
    scanner.history(release, published=True)
    findings = [f for f in scanner.findings if not (f.get("reviewable") or f["reviewed"])]
    if findings:
        failed = any(f["category"] != "coverage" and f["kind"] not in rc.INCOMPLETE_KINDS for f in findings)
        result = {"outcome": "FAIL" if failed else "INCOMPLETE", "reasons": sorted({f["kind"] for f in findings})}
        rc.print_fail_findings({**result, "findings": findings})
        return result
    if missing_repo:
        return None
    raw = rc.git(release, "ls-remote", "--symref", target, timeout=args.timeout, credentials=args.use_git_credentials)
    rows = [line.split("\t") for line in raw.decode().splitlines()]
    if first_release:
        require(not rows, "first-release-target-not-empty")
    require([oid for oid, name in rows if name == ref] == ([] if expected is None else [expected]), "target-moved")
    follows_ref = ["ref: " + ref, "HEAD"] in rows
    projected = [[head if name == "HEAD" and follows_ref and not oid.startswith("ref: ") else oid, name]
                 for oid, name in rows if name != ref]
    tags = rc.published_tags(release, target, ref, head, [*projected, [head, ref]], args.timeout, args.use_git_credentials,
                             contribution=contribution)
    require(all(scanner.safe_path(tag) == tag for tag in tags), "published-extra-refs")
    return None


def guard_records_root():
    return Path.home() / ".local" / "state" / "coldlocker" / "release-approvals"


def write_guard_record(target, head, record, attempt, *, previous=None):
    match = GUARD_REMOTE.fullmatch(target)
    if not match:
        return None
    folder = guard_records_root() / match[1].removesuffix(".git").replace("/", "__") / head
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    files = {"receipt.json": (attempt / "receipt.json").read_bytes(), "approval.json": rc.canonical_json(record) + b"\n"}
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for name, data in files.items():
            path = folder / name
            try:
                write_bytes(path, data)
            except FileExistsError:
                current = path.read_bytes()
                if current == data:
                    continue
                require(name == "approval.json" and previous is not None
                        and current == rc.canonical_json(previous) + b"\n", "guard-record-exists")
                write_bytes(path, data, replace=True)
    finally:
        os.close(fd)
    return folder


def listing_reminder(target, source):
    name = re.split(r"[/:\\]", target.rstrip("/\\"))[-1].removesuffix(".git")
    try:
        text = source.expanduser().read_text(errors="replace")
    except OSError:
        return "Published " + name + ", but the listing source could not be read; check that it is listed."
    if re.search(r"(?<![\w-])" + re.escape(name) + r"(?![\w-])", text, re.IGNORECASE):
        return None
    return "Published " + name + ", but it is not in the listing source; add it to the product listing."


OWNER_GUARDS = ("publication", "dispatch", "reminders", "keep_going", "public_push")


def owner_allows_public(target):
    path = Path.home() / ".coldlocker" / "guards.json"
    try:
        if path.is_symlink() or (path.exists() and not path.is_file()):
            return False
        config = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=rc.unique_json_object)
    except FileNotFoundError:
        return True
    except (OSError, ValueError, RecursionError):
        return False
    if not isinstance(config, dict) or set(config) - {"default", "repos"} or not isinstance(config.get("repos", {}), dict):
        return False
    repos = config.get("repos", {})
    if not all(re.fullmatch(r"[\w.-]+/[\w.-]+", name) for name in repos):
        return False
    for switches in [config.get("default", {})] + list(repos.values()):
        if not isinstance(switches, dict) or any(guard not in OWNER_GUARDS or not isinstance(value, bool)
                                                 for guard, value in switches.items()):
            return False
    match = re.fullmatch(r"(?:(?:https?|ssh)://(?:[^@/]+@)?|(?:[\w.-]+@)?)(?i:(?:ssh\.)?github\.com)(?::\d+)?[:/]"
                         r"([\w.-]+/[\w.-]+?)(?:\.git)?/?", target)
    default = config.get("default", {}).get("public_push", True)
    if not match:
        return default and all(switches.get("public_push", True) for switches in repos.values())
    repos = {name.lower(): switches for name, switches in repos.items()}
    return repos.get(match[1].lower(), {}).get("public_push", default)


def approved_release_tag_ref(repo, record, receipt):
    if "release_tag" not in record:
        return None
    tag = record["release_tag"]
    require(type(tag) is str and "first_release_repository_id" not in record
            and record["expected_public_head"] and "upstream_base" not in receipt, "approval-invalid")
    return release_tag_ref(repo, tag)


def check_approval(record, args, repo, attempt, receipt):
    require(record["schema_version"] == 1 and set(record) <= APPROVAL_KEYS, "approval-invalid")
    approved_release_tag_ref(repo, record, receipt)
    require(record["receipt_sha256"] == receipt["receipt_sha256"]
            and record.get("source_head") == receipt["source_head"]
            and record.get("source_tree") == receipt["source_tree"], "approval-receipt")
    require(matches_verification_request(args, receipt), "approved-verification-policy-mismatch")
    selection = [r["name"] for r in record["scanners"]]
    scans = read_json(attempt / "scanners.json")
    accepted = approval_coverage(args, attempt, scans)
    require(scan_bindings(scans, receipt, selection, accepted) == record["scanners"], "approval-scanners")
    require(record["allowlist"] == read_json(attempt / "allowlist.json"), "approval-allowlist")
    require(record.get("recipe") == recipe_of(read_json(attempt / "manifest.json")), "approval-recipe")
    require(record.get("changes_sha256") == attempt_changes(attempt), "approval-changes")
    require(args.target is not None and target_value(repo, args.target) == record["target"], "approval-target")
    require(owner_allows_public(record["target"]), "owner-public-push-no")
    require(args.ref == record["ref"] and args.ref.startswith("refs/heads/"), "approval-ref")
    rc.git(repo, "check-ref-format", args.ref)
    expected = record["expected_public_head"]
    require(expected is None or isinstance(expected, str) and re.fullmatch(r"[a-f0-9]{40,64}", expected), "approval-lease")
    if args.refresh_from is not None:
        require("upstream_base" not in receipt, "refresh-contribution")
        require(args.refresh_from == expected, "target-moved")
    release = (contribution_head(repo, receipt) if "upstream_base" in receipt
               else release_commit(attempt / "export", receipt, expected)[0])
    require(record.get("release_head") == release, "approval-invalid")
    if "first_release_repository_id" in record:
        require(expected is None and "upstream_base" not in receipt, "approval-invalid")
        require_first_release_destination(args, record)
        current = first_release_head(args, attempt / "export", record["target"], head=release)
    else:
        current = public_head(attempt / "export", record["target"], args.ref, args.timeout, args.use_git_credentials)
    require(current in (expected, release), "target-moved")
    return expected, current == release


def contribution_head(repo, receipt):
    head = receipt["source_head"]
    commit = rc.git(repo, "--no-replace-objects", "cat-file", "commit", head)
    headers = commit.split(b"\n\n", 1)[0].splitlines()
    require(headers[0] == b"tree " + receipt["export_tree"].encode(), "contribution-tree-mismatch")
    parents = [header[7:] for header in headers if header.startswith(b"parent ")]
    require(parents == [receipt["upstream_base"].encode()], "upstream-base-mismatch")
    return head


def release_commit(export, receipt, parent):
    tree, rest = rc.git(export, "cat-file", "commit", receipt["export_head"]).split(b"\n", 1)
    require(tree == b"tree " + receipt["export_tree"].encode() and not rest.startswith(b"parent "), "export-ancestry")
    if parent is None:
        return receipt["export_head"], None
    body = tree + b"\nparent " + parent.encode() + b"\n" + rest
    return rc.git(export, "hash-object", "-t", "commit", "--stdin", input=body).decode().strip(), body


def gate_error(text):
    for line in reversed(text.splitlines()):
        try:
            value = json.loads(line)
        except ValueError:
            continue
        if isinstance(value, dict) and isinstance(value.get("error"), str):
            return value["error"]
    return None


def gate_verification_flags(receipt):
    policy = rc.receipt_verification_policy(receipt)
    return [*(["--verify-backend", "coldbox"] if policy["backend"] == "coldbox" else []),
            *(["--allow-host-fallback"] if policy["allow_host_fallback"] else [])]


def matches_verification_request(args, receipt):
    return args.verify_backend == "host" or rc.receipt_verification_policy(receipt) == {
        "backend": args.verify_backend, "allow_host_fallback": args.allow_host_fallback}


VISIBILITY_BACKOFF = (2, 4, 8)
CONFIRM_CREDENTIAL_HINT = "For standalone confirm-public, omit --use-git-credentials."


def retry_timeouts(timeout, backoff):
    started = monotonic()
    yield timeout
    for delay in backoff:
        if monotonic() - started + delay >= timeout:
            return
        sleep(delay)
        remaining = timeout - (monotonic() - started)
        if remaining <= 0:
            return
        yield remaining


def final_gate(args, reports, target, manifest, head, tree, *, contribution=False, verification_flags=(), release_tag_ref=None,
               clone_backoff=()):
    with tempfile.TemporaryDirectory(prefix="final-gate-") as tmp:
        clone = Path(tmp) / "published"
        for timeout in retry_timeouts(args.timeout, clone_backoff):
            if clone.exists():
                shutil.rmtree(clone)
            try:
                rc.git(Path(tmp), "clone", "-q", "--no-local", "--branch", args.ref.removeprefix("refs/heads/"), target, str(clone),
                       timeout=timeout, credentials=args.use_git_credentials)
                break
            except (rc.AuditError, subprocess.SubprocessError):
                pass
        else:
            return {"outcome": "INCOMPLETE", "report": None, "error": "published-clone-failed"}
        argv = [str(clone), "--denylist", str(args.denylist), "--reports", str(reports), "--verify",
                "--timeout", str(args.timeout), "--published-target", target, args.ref, "--manifest", str(manifest),
                "--expected-export", head, tree, *verification_flags,
                *(flag for name in args.private_repo for flag in ("--private-repo", name)),
                *(["--use-git-credentials"] if args.use_git_credentials else [])]
        output, errors = io.StringIO(), io.StringIO()
        options = {"source_terms": args.redactor.derived_terms} if hasattr(args, "redactor") else {}
        if contribution:
            options["contribution"] = True
        with redirect_stdout(output), redirect_stderr(errors):
            code = rc.main(argv, **options)
        sys.stderr.write(errors.getvalue())
    lines = output.getvalue().splitlines()
    summary = json.loads(lines[0]) if lines else {}
    if code == 0 and release_tag_ref is not None:
        require(summary["published_target"]["tags"] == [release_tag_ref], "published-extra-refs")
    error = gate_error(errors.getvalue() + "\n" + output.getvalue()) if code else None
    return {"outcome": {0: "PASS", 1: "FAIL"}.get(code, "INCOMPLETE"), "report": summary.get("report"),
            **({"error": error} if error else {}),
            **({"github_settings": summary["github_settings"]} if "github_settings" in summary else {})}


def anonymous_url(target):
    match = rc.GITHUB_REPOSITORY.fullmatch(target)
    if match:
        return "https://github.com/" + match[1] + ".git"
    parts = urllib.parse.urlsplit(target)
    require(parts.scheme in {"http", "https"} and "@" not in parts.netloc, "public-url-unknown")
    return target


@contextmanager
def anonymous_home():
    saved = {name: os.environ.get(name) for name in ("HOME", "CURL_HOME", "XDG_CONFIG_HOME", "NETRC")}
    with tempfile.TemporaryDirectory(prefix="anonymous-home-") as home:
        os.environ.update(HOME=home, CURL_HOME=home, XDG_CONFIG_HOME=home)
        os.environ.pop("NETRC", None)
        try:
            yield
        finally:
            for name, value in saved.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value


class GitHub:
    def url(self, name):
        return "https://github.com/" + name + ".git"

    def gh(self, timeout, *argv):
        return subprocess.run(["gh", *argv], capture_output=True, stdin=subprocess.DEVNULL, timeout=timeout,
                              env={**os.environ, "GH_HOST": "github.com"}, start_new_session=True)

    def repositories(self, owner, timeout):
        result = self.gh(timeout, "repo", "list", owner, "--limit", "1000", "--json", "nameWithOwner", "--jq", ".[].nameWithOwner")
        require(result.returncode == 0, "github-unreadable")
        names = result.stdout.decode().split()
        require(all(GITHUB_NAME.fullmatch(name) and name.split("/")[0].lower() == owner.lower() for name in names), "github-unreadable")
        require(len(names) < 1000, "survey-limit")
        return names

    def admin_required_checks(self, name, branch, timeout):
        quoted = urllib.parse.quote(branch, safe="")
        result = self.gh(timeout, "api", "--hostname", "github.com", "--method", "GET", "repos/%s/branches/%s/protection" % (name, quoted))
        require(result.returncode == 0 or b"(HTTP 404)" in result.stderr, "github-unreadable")
        protection = json.loads(result.stdout) if result.returncode == 0 else {}
        enforced = (protection.get("enforce_admins") or {}).get("enabled") is True
        checks = list((protection.get("required_status_checks") or {}).get("contexts", [])) if enforced else []
        result = self.gh(timeout, "api", "--hostname", "github.com", "--method", "GET", "repos/%s/rules/branches/%s" % (name, quoted))
        require(result.returncode == 0, "github-unreadable")
        checks += [c["context"] for rule in json.loads(result.stdout) if rule.get("type") == "required_status_checks"
                   for c in rule.get("parameters", {}).get("required_status_checks", [])]
        return sorted(set(checks))

    def visibility(self, name, timeout, *, allow_missing=False):
        result = self.repository(name, timeout, ".visibility", allow_missing=allow_missing)
        if result is None:
            return None
        value = result.decode().strip().upper()
        require(value in {"PUBLIC", "PRIVATE"}, "target-visibility")
        return value

    def repository(self, name, timeout, fields, *, allow_missing=False):
        result = self.gh(timeout, "api", "--hostname", "github.com", "--method", "GET", "repos/" + name, "--jq", fields)
        if (allow_missing and result.returncode == 1
                and result.stderr.removesuffix(b"\n") == b"gh: Not Found (HTTP 404)"):
            if not result.stdout:
                return None
            try:
                body = json.loads(result.stdout)
            except ValueError:
                body = None
            if (isinstance(body, dict) and body.keys() <= {"message", "documentation_url", "status"}
                    and body.get("message") == "Not Found" and body.get("status", "404") == "404"):
                return None
        require(result.returncode == 0, "github-unreadable")
        return result.stdout

    def set_visibility(self, repository_id, value, timeout):
        result = self.gh(timeout, "api", "--hostname", "github.com", "--method", "PATCH", "repositories/%d" % repository_id,
                         "-f", "visibility=" + value, "--jq", ".visibility")
        if result.returncode:
            status = re.search(rb"\(HTTP ([0-9]{3})\)", result.stderr)
            raise rc.AuditError("github-visibility-failed", "HTTP " + status[1].decode() if status else None)

    def is_private(self, repository_id, timeout):
        result = self.gh(timeout, "api", "--hostname", "github.com", "--method", "GET", "repositories/%d" % repository_id,
                         "--jq", ".private")
        require(result.returncode == 0 and result.stdout.strip() in {b"true", b"false"}, "github-unreadable")
        return result.stdout.strip() == b"true"

    def create_private(self, name, timeout):
        require(self.gh(timeout, "repo", "create", name, "--private").returncode == 0, "github-create-failed")


GITHUB = GitHub()
GITHUB_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]*/(?!\.\.?$)[A-Za-z0-9_.-]+")


def first_release_destination(target, ref, timeout, *, allow_missing=False):
    match = rc.GITHUB_REPOSITORY.fullmatch(target)
    require(match and GITHUB_NAME.fullmatch(match[1]), "first-release-github-target-required")
    name = match[1]
    response = GITHUB.repository(name, timeout, "{id, full_name, visibility, default_branch}", allow_missing=allow_missing)
    if response is None:
        return None
    destination = json.loads(response)
    require(type(destination["id"]) is int and destination["id"] > 0, "github-unreadable")
    require(destination["full_name"].casefold() == name.casefold(), "target-moved")
    require("refs/heads/" + destination["default_branch"] == ref, "first-release-default-branch")
    require(destination["visibility"] in {"private", "public"}, "target-visibility")
    return destination


def require_first_release_destination(args, record):
    destination = first_release_destination(record["target"], record["ref"], args.timeout)
    require(destination["id"] == record["first_release_repository_id"], "target-moved")
    require(destination["visibility"] == "private", "first-release-target-not-private")


def first_release_head(args, repo, target, *, head, release_tag_ref=None):
    raw = rc.git(repo, "ls-remote", "--symref", target, timeout=args.timeout, credentials=args.use_git_credentials)
    rows = [line.split("\t") for line in raw.decode().splitlines()]
    if not rows:
        return None
    require([oid for oid, name in rows if name == args.ref] == [head], "target-moved")
    expected = [["ref: " + args.ref, "HEAD"], [head, "HEAD"], [head, args.ref]]
    if release_tag_ref is not None:
        expected.append([head, release_tag_ref])
    require(sorted(rows) == sorted(expected), "published-extra-refs")
    return head


def flip_command(target):
    match = rc.GITHUB_REPOSITORY.fullmatch(target)
    return match and "gh repo edit " + match[1] + " --visibility public --accept-visibility-change-consequences"


def export_attempt(run):
    attempt_name = read_json(run / "export.json")["attempt"]
    require(isinstance(attempt_name, str) and Path(attempt_name).name == attempt_name and attempt_name.startswith("export-"), "export-invalid")
    attempt = run / "attempts" / attempt_name
    require(not any(p.is_symlink() for p in (attempt, attempt.parent)), "run-symlink")
    return attempt


def absolute(path, placeholder):
    return str(path.expanduser().resolve()) if path is not None else placeholder


def source_root(args):
    repo = args.repo.expanduser().resolve()
    source = repo.parent / "source.json"
    if repo.name == "source" and repo.parent.parent.parent == runs_root() and source.is_file():
        if (bound_head := read_json(source).get("source_head")) is not None:
            head = rc.git(repo, "rev-parse", "--verify", "HEAD^{commit}").decode().strip()
            require(head == bound_head, "source-revision-changed")
    if not hasattr(args, "redactor"):
        require(rc.git_repository(repo, "rev-parse", "--show-toplevel").decode().strip() == str(repo), "repository-root-required")
        args.redactor = rc.Scanner([], args.private_repo, derived_terms=rc.source_identity_terms(repo))
    return repo


def published_release(args, repo, run, done):
    record = read_json(run / "approval.json")
    attempts = run / "attempts"
    require(not attempts.is_symlink(), "run-symlink")
    matches = [a for a in sorted(attempts.glob("export-*")) if not a.is_symlink()
               and not (a / "receipt.json").is_symlink() and (a / "receipt.json").is_file()
               and read_json(a / "receipt.json").get("receipt_sha256") == done["receipt_sha256"]]
    require(len(matches) == 1, "published-attempt-missing")
    receipt = read_json(matches[0] / "receipt.json")
    body = {key: value for key, value in receipt.items() if key != "receipt_sha256"}
    require(rc.sha256(rc.canonical_json(body)) == receipt["receipt_sha256"] == record["receipt_sha256"]
            and receipt["export_head"] == done["export_head"], "receipt-invalid")
    parent = record["expected_public_head"]
    head = (contribution_head(repo, receipt) if "upstream_base" in receipt
            else release_commit(matches[0] / "export", receipt, parent)[0])
    require(done.get("published_head", head) == head and done.get("parent", parent) == parent, "receipt-invalid")
    if "release_tag" in record:
        require(record["release_head"] == head, "approval-invalid")
        approved_release_tag_ref(matches[0] / "export", record, receipt)
    return record, matches[0], receipt, head


VISIBILITY_INTENT = "visibility-intent.json"


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def clear_visibility_intent(run):
    sync_directory(run)
    (run / VISIBILITY_INTENT).unlink()
    sync_directory(run)


def recovery_action(repository_id):
    return ("gh api --hostname github.com --method PATCH repositories/%d -f visibility=private, then check: "
            "gh api --hostname github.com repositories/%d --jq .private" % (repository_id, repository_id))


def visibility_intent_id(run, record, head):
    path = run / VISIBILITY_INTENT
    require(not path.is_symlink(), "visibility-intent-invalid")
    try:
        intent = read_json(path)
    except FileNotFoundError:
        return None
    repository_id = record.get("first_release_repository_id")
    require(type(repository_id) is int and repository_id > 0 and type(intent["repository_id"]) is int
            and intent == {"repository_id": repository_id, "published_head": head}, "visibility-intent-invalid")
    return repository_id


def pending_visibility(args, run, record, head):
    repository_id = visibility_intent_id(run, record, head)
    if repository_id is None:
        return None
    try:
        private = GITHUB.is_private(repository_id, args.timeout)
    except (rc.AuditError, OSError, subprocess.SubprocessError):
        private = None
    action = recovery_action(repository_id)
    if private is True:
        action = ("Repository %d currently reads private. This run cannot be reused to make it public. "
                  "Recheck in a minute for a delayed request. If it stays private, recovery is complete. "
                  "If it becomes public, run: %s" % (repository_id, action))
    state = "unverified-public" if private is False else "visibility-indeterminate"
    return {"outcome": "INCOMPLETE", "state": state, "reasons": [state], "run": args.redactor.safe_path(args.run),
            "repository_id": repository_id, "published_head": head, "next": action}


def confirm_public(args):
    repo = source_root(args)
    require(args.run, "run-required")
    run = run_directory(repo, args.run)
    require((run / "published.json").is_file(), "not-published")
    with run_lock(run):
        result = verify_public(args, repo, run)
        intent = run / VISIBILITY_INTENT
        if result["outcome"] == "PASS" and intent.exists():
            clear_visibility_intent(run)
        return result


def require_policy(args, repo):
    require(args.denylist is not None, "policy-required")
    args.denylist = args.denylist.expanduser().resolve()
    require(not args.denylist.is_relative_to(repo), "denylist-inside-source")


def release_tag_ref(repo, tag):
    ref = "refs/tags/" + tag
    try:
        rc.git(repo, "check-ref-format", ref)
    except rc.AuditError:
        raise rc.AuditError("release-tag-invalid") from None
    return ref


def approve_published_tag(args, repo, run, scanner):
    record, attempt, receipt, head = published_release(args, repo, run, read_json(run / "published.json"))
    require(args.refresh_from == record["expected_public_head"]
            and "upstream_base" not in receipt and "first_release_repository_id" not in record, "release-tag-selection")
    ref = release_tag_ref(repo, args.release_tag)
    require(scanner.safe_path(ref) == ref, "published-extra-refs")
    require(record.get("release_tag", args.release_tag) == args.release_tag, "release-tag-selection")
    require(receipt_age_ok(receipt), "receipt-expired")
    denylist = reference_denylist(args.denylist, scanner)
    require(denylist["sha256"] == record["denylist"]["sha256"], "approval-denylist")
    validate_export(attempt, args)
    _, landed = check_approval(record, args, repo, attempt, receipt)
    require(landed, "target-moved")
    if "release_tag" not in record:
        require(public_head(attempt / "export", record["target"], ref, args.timeout, args.use_git_credentials) in (None, head),
                "release-tag-mismatch")
        require(rc.sha256(args.denylist.read_bytes()) == denylist["sha256"], "denylist-changed")
        require(owner_allows_public(record["target"]), "owner-public-push-no")
        updated = {**record, "release_tag": args.release_tag}
        (run / "public-verified.json").unlink(missing_ok=True)
        write_guard_record(record["target"], head, updated, attempt, previous=record)
        write_json(run / "approval.json", updated, replace=True)
    return {"outcome": "PASS", "approval": "ready", "run": scanner.safe_path(args.run),
            "release_head": head, "release_tag": args.release_tag, "receipt_sha256": receipt["receipt_sha256"]}


def verify_public(args, repo, run):
    marker = run / "public-verified.json"
    marker.unlink(missing_ok=True)
    if args.use_git_credentials:
        raise rc.AuditError("git-credentials-selection", CONFIRM_CREDENTIAL_HINT)
    require_policy(args, repo)
    record, attempt, receipt, head = published_release(args, repo, run, read_json(run / "published.json"))
    first_release = "first_release_repository_id" in record
    tag = record.get("release_tag")
    if args.release_tag is not None:
        require(first_release or args.release_tag == tag, "release-tag-selection")
        tag = args.release_tag
    tag_ref = release_tag_ref(attempt / "export", tag) if tag is not None else None
    args.verify = True
    validate_export(attempt, args)
    args.ref = record["ref"]
    target = anonymous_url(record["target"])
    reports = run / "public-gate"
    with anonymous_home():
        if tag_ref and not first_release:
            require(public_head(attempt / "export", target, tag_ref, args.timeout, False) == head, "release-tag-mismatch")
        gate = final_gate(args, reports, target, attempt / "manifest.json", head, receipt["export_tree"],
                          contribution="upstream_base" in receipt, verification_flags=gate_verification_flags(receipt),
                          release_tag_ref=tag_ref if first_release else None,
                          clone_backoff=VISIBILITY_BACKOFF if args.command == "make-public" else ())
        if gate["outcome"] == "PASS":
            if first_release:
                require(first_release_head(args, attempt / "export", target, head=head, release_tag_ref=tag_ref) == head,
                        "target-moved")
            elif tag_ref:
                raw = rc.git(attempt / "export", "ls-remote", "--refs", target, args.ref, tag_ref, timeout=args.timeout)
                rows = [line.split("\t") for line in raw.decode().splitlines()]
                require([oid for oid, ref in rows if ref == args.ref] == [head], "target-moved")
                require([oid for oid, ref in rows if ref == tag_ref] == [head], "release-tag-mismatch")
    result = {"outcome": gate["outcome"], "run": args.redactor.safe_path(args.run), "published_head": head, "public_gate": gate}
    if gate["outcome"] != "PASS":
        return {**result, "reasons": [gate.get("error") or "public-gate-not-pass"]}
    require(gate["report"], "reports-unwritable")
    if visibility_intent_id(run, record, head) is not None or args.command == "make-public":
        destination = first_release_destination(record["target"], record["ref"], args.timeout)
        require(destination["id"] == record["first_release_repository_id"] and destination["visibility"] == "public", "target-moved")
    locator = (reports / gate["report"]).relative_to(run).as_posix()
    write_json(marker, {"published_head": head, "export_tree": receipt["export_tree"],
                        "receipt_sha256": receipt["receipt_sha256"], "report": locator})
    return {**result, "state": "public-verified"}


AGENT_MARKERS = ("AI_AGENT", "CLAUDECODE", "CODEX_THREAD_ID", "T3CODE_THREAD_ID")


def make_public(args):
    require(not any(os.environ.get(marker) for marker in AGENT_MARKERS), "agent-session")
    require(os.isatty(0) and os.isatty(2), "owner-tty-required")
    repo = source_root(args)
    require(args.run, "run-required")
    run = run_directory(repo, args.run)
    require((run / "published.json").is_file(), "not-published")
    with run_lock(run):
        record, attempt, _, head = published_release(args, repo, run, read_json(run / "published.json"))
        require("first_release_repository_id" in record, "first-release-approval-required")
        if pending := pending_visibility(args, run, record, head):
            return pending
        ready = run / "ready-to-publish.json"
        require(ready.is_file() and read_json(ready).get("published_head") == head, "not-ready-to-publish")
        name = rc.GITHUB_REPOSITORY.fullmatch(record["target"])[1]
        print("Type " + name + " to make it public: ", end="", file=sys.stderr, flush=True)
        require(sys.stdin.readline().strip() == name, "owner-confirmation-mismatch")
        require(owner_allows_public(record["target"]), "owner-public-push-no")
        require_policy(args, repo)
        args.verify = True
        validate_export(attempt, args)
        args.ref = record["ref"]
        require_first_release_destination(args, record)
        require(first_release_head(args, attempt / "export", record["target"], head=head) == head, "target-moved")
        require_first_release_destination(args, record)
        args.use_git_credentials = False
        repository_id = record["first_release_repository_id"]
        intent = run / VISIBILITY_INTENT
        cancel = {"phase": "flip", "cancelled": False}

        def on_signal(signum, frame):
            first, cancel["cancelled"] = not cancel["cancelled"], True
            if first and cancel["phase"] == "gate":
                raise KeyboardInterrupt

        signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
        previous = {sig: signal.signal(sig, on_signal) for sig in signals}
        requested = False
        settled = False
        result = {"outcome": "FAIL", "reasons": ["interrupted"]}
        try:
            replace_file(intent, lambda path: write_json(path, {"repository_id": repository_id, "published_head": head}))
            sync_directory(run)
            requested = True
            GITHUB.set_visibility(repository_id, "public", args.timeout)
            settled = True
            cancel["phase"] = "gate"
            if not cancel["cancelled"]:
                result = verify_public(args, repo, run)
        except BaseException as error:
            if not requested:
                intent.unlink(missing_ok=True)
                with suppress(OSError):
                    sync_directory(run)
                raise
            result = {"outcome": "FAIL", "reasons": [str(error) if isinstance(error, rc.AuditError)
                                                     else "interrupted" if isinstance(error, KeyboardInterrupt)
                                                     else "workflow-incomplete"]}
        finally:
            cancel["phase"] = "rollback"
            if requested and result["outcome"] != "PASS":
                result = {**result, "outcome": "FAIL",
                          **restore_private(name, repository_id, args.timeout, result.get("reasons", []), settled=settled)}
                try:
                    (run / "public-verified.json").unlink(missing_ok=True)
                except OSError:
                    result["reasons"] = [*result.get("reasons", []), "public-verified-marker-stale"]
            for sig, handler in previous.items():
                signal.signal(sig, handler)
        if result["outcome"] == "PASS" or (result["state"] == "flipped-back"
                                            and "public-verified-marker-stale" not in result["reasons"]):
            clear_visibility_intent(run)
        return result


def restore_private(name, repository_id, timeout, reasons, *, settled):
    for request_timeout in retry_timeouts(timeout, VISIBILITY_BACKOFF):
        patch_status = "accepted"
        try:
            GITHUB.set_visibility(repository_id, "private", request_timeout)
        except Exception as error:
            patch_status = (error.detail or str(error)) if isinstance(error, rc.AuditError) else rc.failure_cause(error)
        try:
            private = GITHUB.is_private(repository_id, request_timeout)
        except Exception:
            private = None
        if private:
            break
    if private and settled:
        return {"state": "flipped-back", "flip_back": {"private": True, "repository_id": repository_id}}
    recover = recovery_action(repository_id)
    if private:
        print("ALERT: the request to make repository %d (%s) public did not answer; it reads private now but GitHub may "
              "still apply it. Check again in a minute and, if it is public, run: %s" % (repository_id, name, recover),
              file=sys.stderr)
        return {"state": "flip-back-indeterminate", "flip_back": {"private": True, "repository_id": repository_id},
                "reasons": [*reasons, "public-request-indeterminate"]}
    print("Private PATCH: %s. Visibility readback: %s." % (patch_status, "public" if private is False else "unreadable"),
          file=sys.stderr)
    print("ALERT: flip-back to private FAILED; repository %d (%s) may still be public. Run now: %s"
          % (repository_id, name, recover), file=sys.stderr)
    return {"state": "flip-back-failed", "flip_back": {"private": False}, "reasons": [*reasons, "flip-back-failed"]}


def status(args):
    repo = source_root(args)
    require(args.run, "run-required")
    run = run_directory(repo, args.run, read_only=True)
    scanner = args.redactor
    audit =["--denylist", absolute(args.denylist, "DENYLIST"),
             *(flag for name in args.private_repo for flag in ("--private-repo", name)),
             *(["--timeout", str(args.timeout)] if args.timeout != 300 else [])]
    policy = [*audit, *(["--manifest", absolute(args.manifest, None)] if args.manifest else [])]
    credentials = ["--use-git-credentials"] if args.use_git_credentials else []

    def command(name, *extra, run_id=args.run):
        return shlex.join(["coldrelease", name, args.remote or str(repo), "--run", run_id, *policy, *extra])

    def target_flags(target, ref):
        return ["--verify", "--target", target, "--ref", ref, *credentials]

    def show_command(command):
        if any(scanner.contains_derived_identity(arg) for arg in shlex.split(command)):
            return "use your local repository, run, policy, target, and ref for this step"
        return command

    def state(name, next_command, **extra):
        return {"outcome": "PASS", "run": scanner.safe_path(args.run), "state": name, "next": show_command(next_command), **extra}

    if run.is_relative_to(repo):
        return {"outcome": "PASS", "run": scanner.safe_path(args.run), "state": "legacy-read-only",
                "has_plan": (run / "plan.json").is_file(),
                "next": "start a new run or migrate this run to external state"}
    if not run.is_dir():
        return state("new", command("preflight"))
    if (run / "published.json").is_file():
        record, attempt, receipt, head = published_release(args, repo, run, read_json(run / "published.json"))
        require(not args.first_release or "first_release_repository_id" in record, "first-release-approval-required")
        if pending := pending_visibility(args, run, record, head):
            return pending
        verified = run / "public-verified.json"
        if verified.is_file() and read_json(verified).get("published_head") == head:
            return state("public-verified", command("confirm-public"), published_head=head)
        if "first_release_repository_id" in record:
            ready = run / "ready-to-publish.json"
            ship = command("ship", *target_flags(record["target"], record["ref"]))
            if ready.is_file() and read_json(ready).get("published_head") == head:
                return state("ready-to-publish", ship, published_head=head, then=show_command(command("make-public", *credentials)))
            return state("pushed", ship, published_head=head)
        clone = "PUBLISHED_CLONE"
        gate = shlex.join(["coldrelease", clone, *audit, "--reports", str(run / "final-gate"), "--verify",
                           "--published-target", record["target"], record["ref"],
                           "--manifest", str(attempt / "manifest.json"),
                           "--expected-export", head, receipt["export_tree"], *gate_verification_flags(receipt), *credentials])
        fetch = shlex.join(["git", "clone", "-q", "--branch", record["ref"].removeprefix("refs/heads/"), record["target"], clone])
        return state("published", fetch + " && " + gate, published_head=head)
    proposal, accepted = run / "proposed-release-check.json", run / "release-check.json"
    if proposal.is_file() and not accepted.exists():
        return state("recipe-proposed", shlex.join(["mv", str(proposal), str(accepted)]))
    if not (run / "plan.json").is_file():
        return state("preflighted", command("plan"))
    if not (run / "export.json").is_file():
        return state("planned", command("export", "--verify"))
    attempt = export_attempt(run)
    receipt = read_json(attempt / "receipt.json")
    scanned = read_json(attempt / "scanners.json")
    rescan = command("plan", run_id="NEW_RUN")
    if args.remote:
        rescan = command("preflight", run_id="NEW_RUN") + " && " + rescan
    record_path = run / "approval.json"
    try:
        accepted = approval_coverage(args, attempt, scanned)
    except rc.AuditError as error:
        if str(error) != "coverage-required":
            raise
        if record_path.is_file():
            return state("approval-stale", rescan, reasons=["coverage-required"])
        return state("export-not-pass", command("export", "--verify"), attempt=attempt.name, reasons=["coverage-required"])
    if receipt["outcome"] != "PASS" or not all(scanner_result_passed(r) or r["name"] in accepted for r in scanned):
        return state("export-not-pass", command("export", "--verify"), attempt=attempt.name)
    if not record_path.is_file():
        if args.first_release:
            return state("staged", command("approve", "--first-release", *target_flags(args.target or "TARGET", args.ref)))
        return state("exported", command("approve", *target_flags(args.target or "TARGET", args.ref)))
    record = read_json(record_path)
    require(not args.first_release or "first_release_repository_id" in record, "first-release-approval-required")
    if record["receipt_sha256"] != receipt["receipt_sha256"]:
        return state("approval-stale", command("preflight", run_id="NEW_RUN"))
    body = {key: value for key, value in receipt.items() if key != "receipt_sha256"}
    require(rc.sha256(rc.canonical_json(body)) == record["receipt_sha256"]
            and receipt["source_head"] == record["source_head"], "receipt-invalid")
    if {r["name"] for r in record["scanners"]} != {r["name"] for r in scanned}:
        return state("approval-stale", rescan, reasons=["coverage-required"])
    return state("approved", push_instructions(run, record, scanner)["next"],
                 release_head=record["release_head"], expected_public_head=record["expected_public_head"],
                 source_head=receipt["source_head"], export_tree=receipt["export_tree"],
                 receipt_sha256=receipt["receipt_sha256"],
                 then=show_command(command("publish", *target_flags(record["target"], record["ref"]))))


def receipt_references(directory, names):
    records = [directory / name for name in names]
    require(not any(record.is_symlink() for record in records), "run-symlink")
    return {read_json(record)["receipt_sha256"] for record in records if record.exists()}


def export_attempt_size(attempt):
    def raise_error(error):
        raise error

    return sum((Path(root) / name).lstat().st_size
               for root, dirs, files in os.walk(attempt, onerror=raise_error)
               for name in [*dirs, *files])


def prune_export_budget(current):
    try:
        prune_export_budget_locked(current)
    except (OSError, rc.AuditError, ValueError, KeyError, TypeError, RecursionError):
        with suppress(OSError):
            print("retention: export pruning deferred because run state is busy or unreadable", file=sys.stderr)


def prune_export_budget_locked(current):
    root = runs_root()
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        with ExitStack() as locks:
            attempts = []
            latest = {}
            pointers = {}
            protected = {current}
            bound = set()
            for source in root.iterdir():
                if source.is_symlink() or not source.is_dir():
                    continue
                for run in source.iterdir():
                    if run.is_symlink() or not run.is_dir() or not re.fullmatch(RUN_ID, run.name):
                        continue
                    directory = run / "attempts"
                    require(not directory.is_symlink(), "run-symlink")
                    if not directory.is_dir():
                        continue
                    locks.enter_context(run_lock(run))
                    references = receipt_references(run, ("approval.json", "published.json", "public-verified.json"))
                    bound.update(references)
                    pointer = run / "export.json"
                    require(not pointer.is_symlink(), "run-symlink")
                    if pointer.is_file():
                        attempt = export_attempt(run)
                        pointers[attempt] = pointer
                        target = read_json(pointer).get("target_key", source.name)
                        row = (pointer.stat().st_mtime_ns, attempt)
                        if target not in latest or row > latest[target]:
                            latest[target] = row
                        if references or run == current.parent.parent:
                            protected.add(attempt)
                    for attempt in directory.glob("export-*"):
                        if not attempt.is_symlink() and attempt.is_dir():
                            receipt = attempt / "receipt.json"
                            require(not receipt.is_symlink(), "run-symlink")
                            digest = read_json(receipt)["receipt_sha256"] if receipt.exists() else None
                            attempts.append((attempt.stat().st_mtime_ns, attempt, export_attempt_size(attempt), digest))
            guard = guard_records_root()
            for folder in guard.glob("*/*"):
                if not folder.parent.is_symlink() and not folder.is_symlink() and folder.is_dir():
                    bound.update(receipt_references(folder, ("approval.json", "receipt.json")))
            protected.update(attempt for _, attempt in latest.values())
            count = len(attempts)
            size = sum(size for _, _, size, _ in attempts)
            for _, attempt, attempt_size, digest in sorted(attempts):
                if count <= EXPORT_ATTEMPT_LIMIT and size <= EXPORT_ATTEMPT_BYTES:
                    break
                if attempt in protected or digest in bound:
                    continue
                if attempt in pointers:
                    pointers[attempt].unlink()
                shutil.rmtree(attempt)
                count -= 1
                size -= attempt_size
            if count > EXPORT_ATTEMPT_LIMIT or size > EXPORT_ATTEMPT_BYTES:
                print(f"retention: protected export evidence exceeds the retention budget "
                      f"({count}/{EXPORT_ATTEMPT_LIMIT} attempts, {size}/{EXPORT_ATTEMPT_BYTES} bytes)", file=sys.stderr)
    finally:
        os.close(fd)


def prune(args):
    repo = source_root(args)
    require(args.run, "run-required")
    require(args.keep is not None, "keep-required")
    run = run_directory(repo, args.run)
    require(run.is_dir(), "run-missing")
    with run_lock(run):
        attempts = run / "attempts"
        require(not attempts.is_symlink(), "run-symlink")
        found = sorted((a for a in attempts.iterdir() if a.is_dir() and not a.is_symlink()
                        and a.name.startswith(("check-", "export-"))),
                       key=lambda a: a.stat().st_mtime_ns, reverse=True) if attempts.is_dir() else []
        bound = {read_json(run / name)["receipt_sha256"] for name in ("approval.json", "published.json") if (run / name).is_file()}
        protected = {export_attempt(run).name} if (run / "export.json").is_file() else set()
        protected |= {a.name for a in found if (a / "receipt.json").is_file()
                      and read_json(a / "receipt.json").get("receipt_sha256") in bound}
        removed = [a for a in found if a.name not in protected][args.keep:]
        for attempt in removed:
            shutil.rmtree(attempt)
    return {"outcome": "PASS", "run": args.redactor.safe_path(args.run),
            "removed": sorted(args.redactor.safe_path(a.name) for a in removed),
            "kept": sorted(args.redactor.safe_path(a.name) for a in found if a not in removed)}


def unresolved_findings(run, candidate_paths):
    attempts = run / "attempts"
    require(not attempts.is_symlink(), "run-symlink")
    reports = [*run.glob("preflight-*.json"), *(attempts.glob("*/report.json") if attempts.is_dir() else [])]
    reports = [p for p in reports if p.is_file() and not p.is_symlink() and not p.parent.is_symlink()]
    require(reports, "review-needs-check")
    latest = max(reports, key=lambda p: p.stat().st_mtime_ns)
    findings = read_json(latest)["findings"]
    discovery = run / SOURCE_DISCOVERY
    if latest.parent == run and not (run / "changes.json").exists() and discovery.is_file():
        require(not discovery.is_symlink(), "run-symlink")
        keys = ("scope", "kind", "path", "line", "fingerprint")
        seen = {tuple(f[k] for k in keys) for f in findings}
        findings.extend(f for f in read_json(discovery)["findings"]
                        if f["scope"] == "tree" and f["path"] in candidate_paths and tuple(f[k] for k in keys) not in seen)
    return sorted((f for f in findings if not f["reviewed"]), key=lambda f: (f["path"], f["line"], f["scope"], f["kind"]))


def ask(prompt):
    print(prompt, end="", file=sys.stderr, flush=True)
    line = sys.stdin.readline()
    return line.strip() if line else None


def replace_file(path, write):
    temp = path.with_name("." + path.name + ".review")
    temp.unlink(missing_ok=True)
    write(temp)
    temp.replace(path)


def confirm_transform(item, manifest, path, redactor):
    if not guarded(manifest, path):
        return True
    answer = ask(f"Allow {item['op']} on protected file {redactor.safe_path(path)}? [y/N]: ")
    if (answer or "").lower() not in {"y", "yes"}:
        return False
    item["approve_protected"] = True
    return True


def review(args):
    repo = source_root(args)
    require(args.run, "run-required")
    run = run_directory(repo, args.run)
    require(run.is_dir(), "run-missing")
    with run_lock(run):
        triage_path = run / "triage.json"
        triage = read_json(triage_path) if triage_path.exists() else []
        require(isinstance(triage, list) and all(isinstance(item, dict) and isinstance(item.get("path"), str)
                                                 and item.get("decision", "approve") in REVIEW_DECISIONS for item in triage),
                "triage-schema")
        identity = ("scope", "kind", "path", "fingerprint")
        recorded = {tuple(item.get(k) for k in identity): item.get("decision", "approve") for item in triage}
        excluded = excluded_paths(triage)
        manifest = effective_manifest(repo, run, rc.manifest_for(repo, args.manifest), triage)
        spec = run / "transforms.json"
        require(not spec.is_symlink(), "run-symlink")
        transforms = read_json(spec) if spec.exists() else []
        require(isinstance(transforms, list) and all(isinstance(item, dict) for item in transforms), "transforms-schema")
        mutable = not (run / "approval.json").exists()
        paths = set()
        committed = set()
        previews = {}
        if mutable:
            head = rc.git(repo, "rev-parse", "--verify", "HEAD^{commit}").decode().strip()
            entries = rc.git(repo, "ls-tree", "-rz", head).split(b"\0")
            committed = {os.fsdecode(entry.split(b"\t", 1)[1]) for entry in entries
                         if entry.startswith((b"100644 ", b"100755 "))}
            paths = set(proposed_paths(repo, manifest)) & committed
            allowlist = run / "public-export.txt"
            if allowlist.exists():
                paths.intersection_update(allowlist.read_text().splitlines())
            if args.denylist is not None:
                terms = rc.export_terms(rc.load_terms(args.denylist.expanduser().resolve()), repo)
        pending = [f for f in unresolved_findings(run, paths) if f["path"] not in excluded]
        print(f"{len(pending)} unresolved finding(s). Answer a approve, e exclude the file from the export, "
              "f fix it in the source, s skip.", file=sys.stderr)
        initial_count = len(transforms)
        dropped = {item.get("path") for item in transforms if item.get("op") == "drop"}
        added, resolved, answered = [], 0, set()
        for number, finding in enumerate(pending, 1):
            path = finding["path"]
            label = f"{number}. {finding['scope']} {args.redactor.safe_path(path)}:{finding['line']} {finding['kind']}"
            if path in dropped:
                print(label + " (candidate drop queued)", file=sys.stderr)
                resolved += 1
                continue
            if path in excluded or tuple(finding[k] for k in identity) in answered:
                print(label + (" (excluded above)" if path in excluded else " (same decision as above)"), file=sys.stderr)
                resolved += 1
                continue
            earlier = recorded.get(tuple(finding[k] for k in identity))
            source = repo / path
            is_source = (not Path(path).is_absolute() and ".." not in Path(path).parts and source.is_file()
                         and not any(p.is_symlink() for p in (source, *source.parents)) and source.resolve().is_relative_to(repo))
            on_path = [item for item in transforms if item.get("path") == path]
            operations = {}
            if path in paths and "\n" not in path and "\r" not in path:
                operations["d"] = {"op": "drop", "path": path}
                fingerprint = finding["fingerprint"]
                if args.denylist is not None and finding["scope"] == "tree" and all(item.get("op") == "replace" for item in on_path):
                    if path not in previews:
                        original = raw = head_blobs(repo, head, [path])[path]
                        try:
                            for item in on_path:
                                raw, _ = replace_finding(terms, args.private_repo, path, raw, item)
                        except rc.AuditError:
                            raw = None
                        previews[path] = (original, raw)
                    original, raw = previews[path]
                    if raw is not None:
                        if (raw != original and fingerprint not in finding_values(terms, args.private_repo, path, raw)
                                and fingerprint in finding_values(terms, args.private_repo, path, original)):
                            print(label + " (covered by a queued replacement)", file=sys.stderr)
                            resolved += 1
                            continue
                        item = {"op": "replace", "path": path, "fingerprint": fingerprint, "placeholder": "[redacted]"}
                        with suppress(rc.AuditError):
                            updated, _ = replace_finding(terms, args.private_repo, path, raw, item)
                            operations["r"] = item
            print(label + (f" (recorded: {earlier}, still unresolved)" if earlier else ""), file=sys.stderr)
            choices = {key: value for key, value in REVIEW_CHOICES.items()
                       if (value not in {"approve", "exclude"} or is_source)
                       and (value != "exclude" or not on_path)}
            choices.update({key: item["op"] for key, item in operations.items()})
            if operations:
                print("Candidate options: " + ", ".join("d drop file" if key == "d" else "r replace value with [redacted]"
                                                        for key in operations), file=sys.stderr)
            prompt = "decision [" + "/".join(key for key in choices if key) + "]: "
            choice = ask(prompt)
            while choice is not None:
                choice = choice.lower()
                if choice not in choices:
                    print("Choose one of the available decisions.", file=sys.stderr)
                else:
                    operation = operations.get(choice)
                    if choice == "e":
                        operation = {"op": "exclude"}
                    if operation is None or confirm_transform(operation, manifest, path, args.redactor):
                        break
                choice = ask(prompt)
            decision = choices[choice] if choice is not None else None
            if decision == "approve":
                prompt = ("false-positive reason: " if finding["category"] == "application security"
                          else "reason (do not repeat the value): ")
                reason = ask(prompt)
                while reason is not None and not (reason and reason.isprintable()):
                    reason = ask(prompt)
                decision = decision if reason is not None else None
            if decision is None:
                break
            if choice in operations:
                transforms.append(operations[choice])
                resolved += 1
                answered.add(tuple(finding[k] for k in identity))
                if decision == "drop":
                    dropped.add(path)
                elif decision == "replace":
                    previews[path] = (original, updated)
                continue
            resolved += decision != "skip"
            answered.add(tuple(finding[k] for k in identity))
            if decision == "approve":
                added.append({"decision": "approve", **{k: finding[k] for k in identity}, "reason": reason,
                              "file_sha256": rc.sha256(source.read_bytes())})
                if finding["category"] == "application security":
                    added[-1].update(classification="false-positive", source_sha256=finding["source_sha256"], line=finding["line"])
            elif decision == "exclude":
                added.append({"decision": "exclude", "path": path})
                excluded.add(path)
            elif decision == "fix":
                added.append({"decision": "fix", **{k: finding[k] for k in identity}, "line": finding["line"]})
        if mutable and not any(item.get("op") == "env-example" or item.get("path") == ".env.example" for item in transforms) and env_keys(repo):
            prompt = ("Use a blank .env.example in the candidate in place of the committed example"
                      if ".env.example" in committed else "Add a blank .env.example to the candidate")
            answer = ask(prompt + " using root environment keys? [y/N]: ")
            if (answer or "").lower() in {"y", "yes"}:
                item = {"op": "env-example"}
                if confirm_transform(item, manifest, ".env.example", args.redactor):
                    transforms.append(item)
        queued = len(transforms) - initial_count
        if queued:
            replace_file(spec, lambda temp: write_json(temp, transforms))
        if added:
            replaced = {tuple(item.get(k) for k in identity) for item in added}
            kept = [item for item in triage if tuple(item.get(k) for k in identity) not in replaced
                    and item.get("path") not in excluded_paths(added)]
            replace_file(triage_path, lambda temp: write_json(temp, [*kept, *added]))
    counts = {}
    for item in added:
        counts[item["decision"]] = counts.get(item["decision"], 0) + 1
    remaining = len(pending) - resolved
    return {"outcome": "FAIL" if remaining else "PASS", "run": args.redactor.safe_path(args.run), "decisions": counts, "pending": remaining,
            **({"transforms_queued": queued, "next": "run coldrelease sanitize with the same source, run and policy, then resume release"}
               if queued else {})}


def export_passed(run, head, args):
    if not (run / "export.json").is_file():
        return False
    attempt = export_attempt(run)
    receipt = read_json(attempt / "receipt.json")
    if not (receipt["outcome"] == "PASS" and receipt.get("source_head") == head
            and attempt_changes(attempt) == attempt_changes(run)
            and matches_verification_request(args, receipt)):
        return False
    results = read_json(attempt / "scanners.json")
    try:
        accepted = approval_coverage(args, attempt, results)
    except rc.AuditError as error:
        if str(error) != "coverage-required":
            raise
        return False
    return all(scanner_result_passed(r) or r["name"] in accepted for r in results)


def release(args):
    require(args.run, "run-required")
    require(args.verify, "verification-not-authorized")
    if args.create is not None:
        require(GITHUB_NAME.fullmatch(args.create), "create-name-invalid")
        args.target = args.target or GITHUB.url(args.create)
        match = rc.GITHUB_REPOSITORY.fullmatch(args.target)
        require(match and match[1].casefold() == args.create.casefold(), "create-target-mismatch")
    require(args.target is not None, "approval-target-required")
    require(args.denylist is not None, "policy-required")
    args.denylist = args.denylist.expanduser().resolve()
    args.repo, args.remote = resolve_source(args)
    repo = source_root(args)
    run = run_directory(repo, args.run)
    run_label = args.redactor.safe_path(args.run)
    rerun = ", then rerun this release command"
    if any(args.redactor.contains_derived_identity(value) for value in (str(repo), args.run)):
        triage = "run coldrelease review with the local repository and run ID" + rerun
    else:
        triage = shlex.join(["coldrelease", "review", str(repo), "--run", args.run]) + rerun

    def stage(name):
        result = workflow(argparse.Namespace(**{**vars(args), "command": name}), discover=name != "plan")
        if "source_discovery" in result:
            discovery = result["source_discovery"]
            print(f"release: source discovery found {discovery['finding_count']} finding(s) "
                  f"(see {discovery['report']} in the private run directory)", file=sys.stderr)
        print("release: %s %s" % (name, result["outcome"]), file=sys.stderr)
        return result

    def stopped(result):
        if result["outcome"] != "FAIL":
            return result
        if result.get("outstanding_findings", 1):
            print("Use the same denylist, manifest and private repository options in review to see candidate transforms.",
                  file=sys.stderr)
            return {**result, "next": triage}
        return {**result, "next": "fix what the scanner lines above name (scanners.json in attempt "
                + result["attempt"] + "), commit" + rerun}

    head = rc.git(repo, "rev-parse", "--verify", "HEAD^{commit}").decode().strip()
    planned = (run / "plan.json").is_file()
    exporting = not (run / "approval.json").is_file() and not export_passed(run, head, args)
    if not planned or exporting:
        result = stage("preflight")
        recipe_only = {f["kind"] for f in result.get("findings", []) if not f["reviewed"]} <= RECIPE_FINDINGS
        if result["outcome"] != "PASS" and not (recipe_only and not planned):
            rc.print_fail_findings(result)
            return stopped(result)
    if not planned:
        result = stage("plan")
        if result["outcome"] != "PASS":
            return result
    proposal, accepted = run / "proposed-release-check.json", run / "release-check.json"
    if proposal.is_file() and not accepted.exists():
        if args.redactor.contains_derived_identity(str(run)):
            guidance = "review proposed-release-check.json and accept it as release-check.json in the private run directory"
        else:
            guidance = "review " + str(proposal) + ", accept it with " + shlex.join(["mv", str(proposal), str(accepted)])
        return {"outcome": "INCOMPLETE", "run": run_label, "reasons": ["recipe-not-accepted"], "next": guidance + rerun}
    if not (run / "approval.json").is_file():
        if exporting:
            result = stage("export")
            if result["outcome"] != "PASS":
                return stopped(result)
        result = stage("approve")
        if args.create is not None and result.get("reasons") == ["first-release-create-private"]:
            GITHUB.create_private(args.create, args.timeout)
            print("release: created the private destination", file=sys.stderr)
            result = stage("approve")
        if result["outcome"] != "PASS":
            return result
    record = read_json(run / "approval.json")
    if args.first_release:
        require("first_release_repository_id" in record, "first-release-approval-required")
    require(args.release_tag is None or args.release_tag == record.get("release_tag"), "release-tag-selection")
    if not (run / "published.json").is_file():
        if record["source_head"] != head:
            return {"outcome": "INCOMPLETE", "run": run_label, "reasons": ["source-changed"],
                    "next": "the source changed after approve; rerun this release command with a new --run"}
        result = stage("publish")
        if result["outcome"] != "PASS":
            return result
    record, attempt, receipt, published = published_release(args, repo, run, read_json(run / "published.json"))
    if args.refresh_from is not None:
        require("upstream_base" not in receipt, "refresh-contribution")
        require(record["expected_public_head"] == args.refresh_from, "target-moved")
        require(target_value(repo, args.target) == record["target"], "approval-target")
        require(args.ref == record["ref"], "approval-ref")
    validate_export(attempt, args)
    require(matches_verification_request(args, receipt), "approved-verification-policy-mismatch")
    if "first_release_repository_id" in record:
        require(target_value(repo, args.target) == record["target"], "approval-target")
        require(args.ref == record["ref"], "approval-ref")
    gate_args = argparse.Namespace(**{**vars(args), "ref": record["ref"]})
    result = {"outcome": "PASS", "run": run_label, "published_head": published,
              "source_head": receipt["source_head"], "export_tree": receipt["export_tree"]}
    scanner = rc.Scanner(rc.load_terms(args.denylist), args.private_repo, derived_terms=args.redactor.derived_terms)
    with run_lock(run):
        result = finish_release(gate_args, run, record, attempt, receipt, result, scanner)
    print("release: final-gate " + result["outcome"], file=sys.stderr)
    return result


def status_text(result):
    if result["outcome"] != "PASS":
        text = result["outcome"] + ": " + ", ".join(result["reasons"])
        return text + ("\nnext: " + result["next"] if "next" in result else "")
    lines = [result["state"] + (" " + result["published_head"] if "published_head" in result else "")]
    lines += ["reason: " + reason for reason in result.get("reasons", [])]
    lines.append("next: " + result["next"])
    if "then" in result:
        lines.append("then: " + result["then"])
        if result["state"] == "ready-to-publish":
            lines.append(CONFIRM_CREDENTIAL_HINT)
    return "\n".join(lines)


def workflow(args, *, discover=True):
    repo = source_root(args)
    require(rc.git(repo, "rev-parse", "--is-shallow-repository").strip() == b"false", "source-shallow")
    require(args.denylist is not None and args.timeout > 0, "policy-required")
    args.denylist = args.denylist.expanduser().resolve()
    require(not args.denylist.is_relative_to(repo), "denylist-inside-source")
    policy_sha256 = rc.sha256(args.denylist.read_bytes())
    terms = rc.load_terms(args.denylist)
    manifest = rc.manifest_for(repo, args.manifest)
    derived_terms = args.redactor.derived_terms
    scanner = rc.Scanner(terms, args.private_repo, derived_terms=derived_terms)
    run_id = args.run or datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    run = run_directory(repo, run_id)
    if args.command == "plan":
        require(not run.exists() or all(p.name.startswith(".") or p.name in {"triage.json", "public-export.txt", "release-check.json", "proposed-release-check.json", "source.json", "mirror.git", "source", "transforms.json", "changes.json", "candidate", SOURCE_DISCOVERY} or p.name.startswith("preflight-") and p.suffix == ".json" for p in run.iterdir()), "run-exists")
        run.mkdir(parents=True, exist_ok=True, mode=0o700)
    else:
        require(args.command == "preflight" or args.run, "run-required")
        run.mkdir(parents=True, exist_ok=True, mode=0o700)
    with ExitStack() as cleanup, run_lock(run):
        if args.command == "approve" and args.release_tag is not None and (run / "published.json").is_file():
            return approve_published_tag(args, repo, run, scanner)
        if args.command in {"preflight", "sanitize"}:
            if (run / "triage.json").is_file():
                manifest = effective_manifest(repo, run, manifest)
            triage = read_json(run / "triage.json") if (run / "triage.json").is_file() else []
            paths = (paths_for(repo, run, manifest) if (run / "public-export.txt").exists()
                     else [p for p in proposed_paths(repo, manifest) if p not in excluded_paths(triage)])
            if args.command == "sanitize":
                discovery = discover_source(repo, run, args, manifest, terms)
                record = sanitize(repo, run, manifest, terms, args.private_repo, paths)
                return {"outcome": "PASS", "run": scanner.safe_path(run_id), "changes_sha256": rc.sha256((run / "changes.json").read_bytes()),
                        "changes": [{"op": c["op"], "path": scanner.safe_path(c["path"])} for c in record["changes"]],
                        "source_discovery": discovery}
            discovery = {"run": scanner.safe_path(run_id)}
            if discover:
                discovery["source_discovery"] = discover_source(repo, run, args, manifest, terms)
                args.preflight_discovery = discovery
            root, paths, _ = scan_target(repo, run, paths, manifest)
            policy_path = args.manifest or rc.default_manifest(repo)
            policy_digest = rc.sha256(rc.canonical_json([
                rc.sha256(args.denylist.read_bytes()),
                rc.sha256(policy_path.read_bytes()) if policy_path.exists() else None,
            ]))
            result = preflight(root, manifest, terms, args.private_repo, paths,
                               use_cache=not args.no_cache, policy_digest=policy_digest)
            write_json(run / ("preflight-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ") + ".json"), result)
            result["findings"] = [{**finding, "path": scanner.redact_derived_path(finding["path"])} for finding in result["findings"]]
            if "npm_source_reviews" in result["license"]:
                result["license"]["npm_source_reviews"] = [
                    {**item, "path": scanner.redact_derived_path(item["path"])} for item in result["license"]["npm_source_reviews"]]
            return {**result, **discovery}
        if args.command == "plan":
            previous = sorted((p for p in other_runs(repo, run)
                               if all((p / name).is_file() for name in ("public-export.txt", "plan.json", "triage.json"))),
                              key=lambda p: (p / "plan.json").stat().st_mtime_ns)
            triage_path = run / "triage.json"
            triage = read_json(triage_path) if triage_path.exists() else read_json(previous[-1] / "triage.json") if previous else []
            manifest = effective_manifest(repo, run, manifest, triage)
            discovery = {"source_discovery": discover_source(repo, run, args, manifest, terms)} if discover else {}
            proposal = run / "proposed-release-check.json"
            proposed = not manifest["quickstart"] and not manifest["checks"]
            if proposed:
                if not proposal.exists():
                    write_json(proposal, propose_recipe(repo))
                manifest = {**manifest, **recipe_of(rc.manifest_for(repo, proposal))}
            allowlist = run / "public-export.txt"
            paths = [p for p in (paths_for(repo, run, manifest) if allowlist.exists() else proposed_paths(repo, manifest))
                     if p not in excluded_paths(triage)]
            root, scan_paths, _ = scan_target(repo, run, paths, manifest)
            result = preflight(root, manifest, terms, args.private_repo, scan_paths)
            require(result["outcome"] == "PASS" or not proposed
                    or not any(f["kind"] in RECIPE_FINDINGS for f in result["findings"]),
                    "recipe-proposal-incomplete")
            require(result["outcome"] == "PASS", "preflight-not-pass")
            require(not any("\n" in p or "\r" in p for p in paths), "allowlist-path")
            for name in args.scanner:
                if name != "powershell" and shutil.which(name):
                    require_supported_flags(name, scanner_binary(name, repo), args.timeout)
            if not allowlist.exists():
                allowlist.write_text("".join(p + "\n" for p in paths))
            required, _ = scanner_requirements(scan_paths)
            write_json(run / "plan.json", {"scanners": sorted(set(args.scanner) | set(required)),
                                           "requested_scanners": sorted(args.scanner)})
            if not triage_path.exists():
                write_json(triage_path, triage)
            baseline = (previous[-1] / "public-export.txt").read_text().splitlines() if previous else []
            return {"outcome": "PASS", "run": scanner.safe_path(run_id), "file_count": len(paths), "required_scanners": required, **discovery,
                    **({"recipe": "proposed-release-check.json"} if proposed else {}),
                    "allowlist_diff": {k: [scanner.safe_path(p) for p in v] for k, v in difference(paths, baseline).items()}}
        plan = read_json(run / "plan.json")
        require(isinstance(plan, dict), "scanner-selection")
        requested = plan.get("requested_scanners", plan.get("scanners"))
        require(isinstance(requested, list) and all(isinstance(n, str) and n in SCANNERS for n in requested)
                and len(set(requested)) == len(requested), "scanner-selection")
        if args.command in {"check", "export"}:
            require(args.verify, "verification-not-authorized")
            manifest = effective_manifest(repo, run, manifest)
            require(not (run / "proposed-release-check.json").exists() or (run / "release-check.json").exists(),
                    "recipe-not-accepted")
            root, paths, changes = scan_target(repo, run, paths_for(repo, run, manifest), manifest)
            result = preflight(root, manifest, terms, args.private_repo, paths)
            require(result["outcome"] == "PASS", "preflight-not-pass")
            attempts = run / "attempts"
            require(not attempts.is_symlink(), "run-symlink")
            attempts.mkdir(exist_ok=True)
            attempt = Path(tempfile.mkdtemp(prefix=args.command + "-", dir=attempts))
            if args.command == "export":
                cleanup.callback(prune_export_budget, attempt)
            write_json(attempt / "manifest.json", manifest)
            rc.copy_tree(root, attempt / "export", manifest, scanner, allowlist=paths)
            validate_paths(attempt / "export", paths, manifest)
            require(all(not forbidden(path)
                        or rc.git(attempt / "export", "show", "HEAD:" + path) == (attempt / "export" / path).read_bytes()
                        for path in paths), "allowlist-path")
            source = committed_source(root, attempt / "export", paths)
            if changes is not None:
                source = {key: changes[key] for key in ("source_head", "source_tree")}
                write_json(attempt / "changes.json", changes)
            if args.upstream_base is not None:
                commit = rc.git(repo, "--no-replace-objects", "cat-file", "commit", source["source_head"])
                headers = commit.split(b"\n\n", 1)[0].splitlines()
                parents = [header[7:].decode("ascii") for header in headers if header.startswith(b"parent ")]
                require(parents == [args.upstream_base], "upstream-base-mismatch")
                source["upstream_base"] = args.upstream_base
            before = rc.inventory_digest(attempt / "export")
            public_names, destination = public_product_names(repo, args)
            terms = rc.export_terms(terms, repo, public_names)
            if any(term.casefold() in public_names for term in derived_terms):
                source["public_name_destination"] = destination
            report = rc.audit(attempt / "export", terms, manifest, args.private_repo, True, attempt, args.timeout,
                              tool_exclusions=(repo, run), source=repo, allowlist=paths,
                              verify_backend=args.verify_backend, host_fallback=args.allow_host_fallback)
            rc.preserve_historical_attribution(repo, attempt / "export", report, terms,
                                               owner_holders=rc.load_owner_holders(args.denylist))
            audited = rc.inventory_digest(attempt / "export")
            if audited != before:
                scanner.add("export", "quality", "candidate-mutated", ".")
            report["findings"].extend(scanner.findings)
            identity = rc.export_identity(attempt / "export")
            report.update(identity)
            report["allowlist_diff"] = {key: [scanner.safe_path(path) for path in delta]
                                       for key, delta in difference(paths, approved_baseline(repo, run)).items()}
            if changes is not None:
                report["candidate_changes"] = [{"op": change["op"], "path": scanner.safe_path(change["path"])}
                                               for change in changes["changes"]]
            results = []
            if args.command == "export":
                required, manifests = scanner_requirements(paths)
                selection = sorted(set(requested) | set(required))
                appsec = {name: rc.Scanner(terms, args.private_repo, manifest["approvals"])
                          for name in selection if name in APPSEC_SCANNERS}
                accepted_advisories = (owner_advisory_acceptance(args.denylist, identity["export_tree"], scanner)
                                       if "osv-scanner" in selection else frozenset())
                results = [scan_export(attempt, name, identity, args.timeout, repo, appsec=appsec[name])
                           if name in appsec else scan_export(attempt, name, identity, args.timeout, repo,
                                                              accepted_advisories=accepted_advisories)
                           for name in selection]
                report["required_scanners"] = required
                report["scanners"] = [
                    {**{key: scan[key] for key in ("name", "outcome", "reason", "coverage", "database", "output_sha256", "rules_sha256") if key in scan},
                     "scope": SCANNER_SCOPES[scan["name"]], "result_sha256": rc.sha256(rc.canonical_json(scan))}
                    for scan in results]
                coverage = {entry["category"]: entry for entry in report["coverage"]["categories"]}
                missing_locks = [scanner.safe_path(path) for path, locks in manifests.items() if not locks]
                if missing_locks:
                    report["manifests_without_lockfiles"] = missing_locks
                if results:
                    coverage["external scanners"].update(status="see scanner results",
                        detail=", ".join(f"{scan['name']}: {scan['outcome']}" for scan in results))
                appsec_results = [result for result in results if result["name"] in appsec]
                if not appsec_results:
                    coverage["application security"].update(status="unconfigured", detail="Select Bandit, Opengrep, ShellCheck or PowerShell")
                else:
                    statuses = {r["name"]: "incomplete" if r["outcome"] == "INCOMPLETE" else r["coverage"] for r in appsec_results}
                    status = next(value for value in ("incomplete", "checked", "not supported") if value in statuses.values())
                    coverage["application security"].update(status=status, detail=", ".join(
                        f"{APPSEC_SCANNERS[name]}: {value}" for name, value in statuses.items()))
                    findings = [f for name, value in statuses.items() if value != "incomplete" for f in appsec[name].findings]
                    report["findings"].extend(findings)
                    blockers = sum(not f["reviewed"] for f in findings)
                    if blockers:
                        report["counts"]["application security"] = blockers
                    report["reviewed_count"] += len(findings) - blockers
                    review_keys = ("scope", "kind", "path", "fingerprint")
                    matched = {tuple(f[k] for k in review_keys) for f in findings if f["reviewed"]}
                    report["stale_approvals"] = [a for a in report["stale_approvals"]
                                                 if tuple(a.get(k) for k in review_keys) not in matched]
            gaps = coverage_gaps(report.get("required_scanners", []), results)
            accepted = (any(r["name"] in SECRET_SCANNERS and scanner_result_passed(r) for r in results)
                        and owner_coverage_acceptance(args.denylist, identity["export_tree"], gaps, scanner))
            if accepted:
                report["coverage"]["residual_risk"] += f" Owner coverage acceptance {accepted}: " + ", ".join(
                    f"{name} ({reason})" for name, reason in sorted(gaps.items())) + "."
            report.update(rc.outcome({**report, "scanners": [s for s in report.get("scanners", [])
                          if not (accepted and s["name"] in gaps and s["outcome"] == "INCOMPLETE")]}))
            rc.write_reports(attempt, report)
            rc.write_receipt(attempt, attempt / "export", report, receipt_args(args, attempt / "manifest.json"), inventory=audited, source=source)
            if rc.sha256(args.denylist.read_bytes()) != policy_sha256:
                (attempt / "receipt.json").unlink()
                raise rc.AuditError("denylist-changed")
            write_evidence(attempt, report, manifest, source_name(repo, args.remote))
            write_json(attempt / "scanners.json", results)
            write_json(attempt / "allowlist.json", paths)
            if args.command == "export":
                pointer = run / "export.json"
                pending = attempt / "export-pointer.json"
                record = {"attempt": attempt.name}
                if args.target:
                    target = target_value(repo, args.target)
                    record["target_key"] = rc.sha256(os.fsencode(repository_key(repo, target)))
                write_json(pending, record)
                pending.replace(pointer)
            hint = rc.fingerprint_upgrade_hint([report])
            if hint:
                print(hint, file=sys.stderr)
            rc.print_fail_findings(report)
            for result in results:
                if result["outcome"] == "FAIL" and result["name"] == "osv-scanner":
                    ids = ", ".join(sorted({i for a in result["advisories"] if a["blocking"] for i in a["ids"]}))
                    print(f"dependencies: osv-scanner found blocking advisories in @export ({ids}). Upgrade, replace, or remove the affected packages and rerun export (see scanners.json).", file=sys.stderr)
                elif result["name"] == "osv-scanner" and result.get("reason") == "scanner-coverage-review-required":
                    print("dependencies: osv-scanner coverage is uncovered. Manual dependency review required. Provide a supported dependency inventory and rerun export (see scanners.json).", file=sys.stderr)
                elif result["name"] in APPSEC_SCANNERS and result["outcome"] != "INCOMPLETE" and result.get("findings"):
                    id_key = "test_id" if result["name"] == "bandit" else "rule_id"
                    ids = ", ".join(sorted({f[id_key] for f in result["findings"]}))
                    print(f"appsec: {APPSEC_SCANNERS[result['name']]} findings in @export ({ids}); see scanners.json", file=sys.stderr)
                    if result["outcome"] == "FAIL":
                        print("appsec: fix the high-risk findings or use coldrelease review for exact false positives, then rerun export", file=sys.stderr)
                elif result["outcome"] == "FAIL":
                    print(f"secrets: {result['name']} found blockers in @export; remove secrets from the tree and history and rerun the scanner (see README)", file=sys.stderr)
                elif result["outcome"] == "INCOMPLETE":
                    print(f"scanner: {result['name']} INCOMPLETE ({result.get('detail') or result['reason']}); see scanners.json", file=sys.stderr)
            return {"outcome": report["outcome"], "reasons": report["reasons"], "run": scanner.safe_path(run_id),
                    "attempt": attempt.name, "report": (attempt.relative_to(run) / "report.json").as_posix(),
                    "outstanding_findings": sum(not f["reviewed"] for f in report["findings"]),
                    "scanners": [{"name": r["name"], "outcome": r["outcome"]} for r in results]}
        attempt = export_attempt(run)
        denylist = reference_denylist(args.denylist, scanner) if args.command == "approve" else None
        if args.command == "approve":
            results = read_json(attempt / "scanners.json")
            accepted = approval_coverage(args, attempt, results)
        receipt = validate_export(attempt, args)
        manifest = effective_manifest(repo, run, manifest)
        require(manifest == read_json(attempt / "manifest.json"), "recipe-changed")
        require(not excluded_paths(read_json(run / "triage.json")) & set(read_json(attempt / "allowlist.json")), "allowlist-changed")
        if args.command == "approve":
            require(args.target is not None, "approval-target-required")
            require(not (run / "approval.json").exists(), "approval-exists")
            require(args.ref.startswith("refs/heads/") and rc.git(repo, "check-ref-format", args.ref) == b"", "ref-invalid")
            if args.release_tag is not None:
                require(scanner.safe_path(release_tag_ref(repo, args.release_tag)) == "refs/tags/" + args.release_tag,
                        "published-extra-refs")
            target = target_value(repo, args.target)
            refuse_source_target(repo, run, target)
            require(GUARD_REMOTE.fullmatch(target) or "github.com" not in target.lower(), "target-invalid")
            require(owner_allows_public(target), "owner-public-push-no")
            require(receipt_age_ok(receipt), "receipt-expired")
            paths = read_json(attempt / "allowlist.json")
            _, current, changes = scan_target(repo, run, paths_for(repo, run, manifest), manifest)
            require(current == paths, "allowlist-changed")
            require(changes == (read_json(attempt / "changes.json") if attempt_changes(attempt) else None), "candidate-changed")
            required, _ = scanner_requirements(paths)
            binding = scan_bindings(results, receipt, sorted(set(requested) | set(required)), accepted)
            contribution = "upstream_base" in receipt
            require(not (args.first_release and contribution), "first-release-contribution")
            github = GUARD_REMOTE.fullmatch(target)
            github_name = github[1].removesuffix(".git") if github else None
            visibility = None
            missing_repo = False
            destination = None
            if args.first_release:
                destination = first_release_destination(target, args.ref, args.timeout, allow_missing=True)
                if destination is None:
                    return {"outcome": "INCOMPLETE", "state": "staged", "run": scanner.safe_path(run_id),
                            "reasons": ["first-release-create-private"],
                            "target": scanner.safe_path(target), "ref": scanner.safe_path(args.ref),
                            "next": "create the private GitHub destination yourself with no README, license, or .gitignore, "
                                    "then rerun this command with the same run, target, and default branch, "
                                    "or let release create it with --create OWNER/NAME"}
                visibility = destination["visibility"].upper()
                require(visibility == "PRIVATE", "first-release-target-not-private")
            if github_name and contribution:
                visibility = GITHUB.visibility(github_name, args.timeout, allow_missing=True)
                missing_repo = visibility is None
            expected = None
            if not missing_repo:
                check_branch_protection(target, args.ref, args.timeout, scanner)
                if github_name and not contribution and not args.first_release:
                    visibility = GITHUB.visibility(github_name, args.timeout)
                if not args.first_release:
                    expected = public_head(attempt / "export", target, args.ref, args.timeout, args.use_git_credentials)
            if args.refresh_from is not None:
                require(not contribution, "refresh-contribution")
                require(args.refresh_from == expected, "target-moved")
            if "public_name_destination" in receipt:
                require(receipt["public_name_destination"] == [target, args.ref, expected], "approval-target")
            head = stage_release(repo, attempt, run, receipt, target, args.ref, expected, args.timeout, args.use_git_credentials)
            gate = staged_gate(run / "release.git", target, args.ref, head, expected, args,
                               rc.Scanner(terms, args.private_repo, manifest["approvals"]),
                               contribution=contribution, missing_repo=missing_repo, first_release=args.first_release)
            if gate is not None:
                return gate
            record = {"schema_version": 1, "receipt_sha256": receipt["receipt_sha256"],
                      "source_head": receipt["source_head"], "source_tree": receipt["source_tree"],
                      "scanners": binding, "target": target, "ref": args.ref,
                      "expected_public_head": expected, "release_head": head, "denylist": denylist,
                      "recipe": recipe_of(manifest),
                      "allowlist": paths, "allowlist_diff": difference(paths, approved_baseline(repo, run)),
                      **({"release_tag": args.release_tag} if args.release_tag is not None else {}),
                      **({"changes_sha256": attempt_changes(attempt)} if changes is not None else {}),
                      **({"first_release_repository_id": destination["id"]} if destination is not None else {}),
                      **({"target_visibility": visibility} if visibility else {})}
            if destination is not None:
                require_first_release_destination(args, record)
            shareable_denylist = {**denylist, "path": scanner.safe_path(denylist["path"])}
            denylist_text = "%(path)s sha256 %(sha256)s, %(terms)d terms, %(patterns)d patterns" % shareable_denylist
            summary = ("Approved %s for %s %s: export %s, release commit %s on public head %s; denylist %s; receipt valid until %s"
                       % (scanner.safe_path(run_id), scanner.safe_path(target), scanner.safe_path(args.ref), receipt["export_head"],
                          head, expected or "none (new ref)", denylist_text,
                          (datetime.fromisoformat(receipt["created_at"]) + timedelta(days=RECORD_MAX_AGE_DAYS)).isoformat()))
            result = {"outcome": "PASS", "run": scanner.safe_path(run_id), "approval": "ready",
                      "receipt_sha256": receipt["receipt_sha256"], "file_count": len(paths), "outstanding_findings": 0,
                      "target": scanner.safe_path(target), "ref": scanner.safe_path(args.ref),
                      "expected_public_head": expected, "release_head": head, "denylist": shareable_denylist,
                      "guard_record": GUARD_REMOTE.fullmatch(target) is not None,
                      "then": "coldrelease publish (same flags), on any host that has the run",
                      "scanners": [{**item, "outcome": "INCOMPLETE" if item["name"] in accepted else "PASS",
                                    "export_head": receipt["export_head"]} for item in binding],
                      "allowlist_diff": {k: [scanner.safe_path(p) for p in v] for k, v in record["allowlist_diff"].items()},
                      **push_instructions(run, record, scanner)}
            if "release_tag" in record:
                tag_ref = "refs/tags/" + record["release_tag"]
                push_run = run if "push" in result else Path("PRIVATE_RUN_DIRECTORY")
                result["tag_push"] = shlex.join([
                    "git", "-C", str(push_run / "release.git"), "push",
                    "--force-with-lease=" + tag_ref + ":", "public", head + ":" + tag_ref,
                ])
            if destination is not None:
                result["state"] = "approved"
            require(owner_allows_public(target), "owner-public-push-no")
            try:
                write_json(run / "approval.json", record)
            except FileExistsError:
                raise rc.AuditError("approval-exists") from None
            try:
                require(rc.sha256(args.denylist.read_bytes()) == policy_sha256, "denylist-changed")
                write_guard_record(target, head, record, attempt)
            except BaseException:
                (run / "approval.json").unlink()
                raise
            with suppress(OSError):
                print(summary, file=sys.stderr)
            return result
        record_path = run / "approval.json"
        require(record_path.is_file(), "approval-missing")
        record = read_json(record_path)
        if args.command == "ship" and "first_release_repository_id" in record and (run / "published.json").is_file():
            record, attempt, receipt, head = published_release(args, repo, run, read_json(run / "published.json"))
            validate_export(attempt, args)
            require(args.target is not None and target_value(repo, args.target) == record["target"], "approval-target")
            require(args.ref == record["ref"], "approval-ref")
            return finish_release(args, run, record, attempt, receipt,
                                  {"outcome": "PASS", "run": scanner.safe_path(run_id), "published_head": head}, scanner)
        expected, landed = check_approval(record, args, repo, attempt, receipt)
        if not landed and args.create is not None and "first_release_repository_id" in record:
            require_first_release_destination(args, record)
            pusher = Path(tempfile.mkdtemp(prefix="push-", dir=run))
            try:
                rc.git(pusher, "init", "-q", "--bare", "--template=", ".")
                (pusher / "objects" / "info").mkdir(exist_ok=True)
                (pusher / "objects" / "info" / "alternates").write_text("../../release.git/objects\n")
                rc.git(pusher, "push", record["target"], record["release_head"] + ":" + record["ref"],
                       timeout=args.timeout, credentials=args.use_git_credentials)
            finally:
                shutil.rmtree(pusher, ignore_errors=True)
            try:
                pushed = first_release_destination(record["target"], record["ref"], args.timeout)
            except Exception:
                pushed = None
            if not pushed or pushed["id"] != record["first_release_repository_id"] or pushed["visibility"] != "private":
                raise rc.AuditError("first-release-exposed", "the destination could not be confirmed as the approved private "
                                    "repository after the push; the release may be public now, so check the destination at once")
            print("release: pushed the root commit to the private destination", file=sys.stderr)
            expected, landed = check_approval(record, args, repo, attempt, receipt)
            require(landed, "target-moved")
        if not landed:
            if "first_release_repository_id" in record:
                return {"outcome": "INCOMPLETE", "state": "approved", "run": scanner.safe_path(run_id),
                        "reasons": ["release-not-pushed"], **push_instructions(run, record, scanner)}
            raise rc.AuditError("release-not-pushed", "run the guarded push first: " + push_instructions(run, record, scanner)["next"])
        head = record["release_head"]
        try:
            write_json(run / "published.json", {"export_head": receipt["export_head"], "receipt_sha256": receipt["receipt_sha256"],
                                                "parent": expected, "published_head": head})
        except FileExistsError:
            raise rc.AuditError("already-published") from None
        result = {"outcome": "PASS", "run": scanner.safe_path(run_id), "published_head": head}
        if "first_release_repository_id" in record:
            result["state"] = "pushed"
        reminder = args.listing_source and listing_reminder(record["target"], args.listing_source)
        if reminder:
            result["reminder"] = scanner.safe_path(reminder)
        if args.command == "ship":
            return finish_release(args, run, record, attempt, receipt, result, scanner)
        return result


def finish_release(args, run, record, attempt, receipt, result, scanner):
    target, head = record["target"], result["published_head"]
    first_release = "first_release_repository_id" in record
    contribution = "upstream_base" in receipt
    ready = run / "ready-to-publish.json"
    if first_release:
        if pending := pending_visibility(args, run, record, head):
            return pending
        ready.unlink(missing_ok=True)
    gate = final_gate(args, run / "final-gate", target, attempt / "manifest.json", head, receipt["export_tree"],
                      contribution=contribution, verification_flags=gate_verification_flags(receipt))
    if first_release:
        result["state"] = "pushed"
        if gate["outcome"] == "PASS":
            require(owner_allows_public(target), "owner-public-push-no")
            require_first_release_destination(args, record)
            require(first_release_head(args, attempt / "export", target, head=head) == head, "target-moved")
            result["visibility_checkpoint"] = {"visibility": "private", "ref": scanner.safe_path(args.ref),
                                               "head": head, "tree": receipt["export_tree"]}
            result["state"] = "ready-to-publish"
            write_json(ready, {"published_head": head})
    result = gated(result, gate, target, scanner, contribution=contribution, refresh=args.refresh_from is not None)
    if result.get("state") == "ready-to-publish":
        result["next"] = ("from your own terminal, run coldrelease make-public on this run; "
                          "it flips visibility, verifies anonymously and flips back on failure. " + CONFIRM_CREDENTIAL_HINT)
    return result


def gated(result, gate, target, scanner, *, contribution=False, refresh=False):
    result.update(outcome=gate["outcome"], final_gate=gate)
    if contribution or refresh:
        if gate["outcome"] == "PASS":
            confirm = "run coldrelease confirm-public on this run"
            result["next"] = (f"if the destination is public, {confirm}. Run coldrelease --build-info on each install"
                              if refresh else confirm)
        else:
            result["reasons"] = ["final-gate-not-pass"]
            result["next"] = "read the final gate report, fix the source and start a new run"
    elif gate["outcome"] == "PASS":
        flip = flip_command(target)
        result["next"] = (scanner.safe_path(flip) if flip else
                          "make the target public with its host, then run coldrelease confirm-public on this run")
    else:
        result["reasons"] = ["final-gate-not-pass"]
        result["next"] = ("do not make the target public; the export is on the still-private target, "
                          "so read the final gate report, fix the source and start a new run")
    return result


def non_negative_count(value):
    if not re.fullmatch(r"[0-9]+", value):
        raise argparse.ArgumentTypeError("must be a whole number of attempts, 0 or more")
    return int(value)


def survey_targets(text, timeout):
    if match := re.fullmatch(r"([A-Za-z0-9-]{1,39})/\*", text):
        return [(name, GITHUB.url(name)) for name in GITHUB.repositories(match[1], timeout)]
    lines = [line.strip() for line in Path(text).expanduser().read_text().splitlines()]
    return [(line, line) for line in lines if line and not line.startswith("#")]


def survey(args):
    require(args.denylist is not None, "policy-required")
    scanner = rc.Scanner(rc.load_terms(args.denylist.expanduser()), args.private_repo)
    rows = []
    for label, source in survey_targets(args.repo, args.timeout):
        source_args = argparse.Namespace(**{**vars(args), "command": "preflight", "repo": source})
        result = run_command(source_args)
        discovery = result.get("source_discovery")
        outcome = result["outcome"]
        if discovery and discovery["unresolved"]["exposure"]:
            outcome = "FAIL"
        elif discovery and discovery["unresolved"]["coverage"] and outcome == "PASS":
            outcome = "INCOMPLETE"
        safe = scanner.safe_path(label)
        if hasattr(source_args, "redactor"):
            safe = source_args.redactor.redact_derived_path(safe)
        if re.search(r"://[^/@\s]*:[^/@\s]*@", label):
            safe = "[path-" + rc.fingerprint(label) + "]"
        rows.append({"repository": safe, "outcome": outcome, "discovery": discovery, "run": result.get("run"),
                     "findings": result.get("findings", []), "reasons": result.get("reasons", [])})
    require(rows, "survey-empty")
    outcome = "FAIL" if any(r["outcome"] == "FAIL" for r in rows) else "INCOMPLETE" if any(r["outcome"] == "INCOMPLETE" for r in rows) else "PASS"
    return {"outcome": outcome, "repositories": rows}


def survey_table(rows):
    def cell(text):
        return json.dumps(text, ensure_ascii=True)[1:-1].replace("|", "\\|")
    lines = ["| Repository | Outcome | Top blockers by category | Missing documents | Source discovery |", "| --- | --- | --- | --- | --- |"]
    for row in rows:
        counts = {}
        for finding in row["findings"]:
            counts[finding["category"]] = counts.get(finding["category"], 0) + 1
        blockers = [f"{category} {count}" for category, count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))]
        missing = [f["path"] + (" limitations" if f["kind"] == "missing-limitations" else "")
                   for f in row["findings"] if f["kind"].startswith("missing-")]
        discovery = row.get("discovery")
        evidence = "unavailable"
        if discovery is not None:
            summary = [f"{group}: " + (", ".join(f"{name} {count}" for name, count in sorted(findings.items())) or "none")
                       for group, findings in discovery["unresolved"].items()]
            evidence = "; ".join([*summary, f"run: {row['run']}"])
        lines.append("| " + " | ".join(cell(text) for text in (
            row["repository"], row["outcome"], ", ".join(blockers + row["reasons"]) or "none", ", ".join(missing) or "none", evidence)) + " |")
    lines.append("\nPASS covers structural preflight and static inspection of tracked files, eligible untracked files, "
                 "and history reachable from local refs and reflogs. Ignored untracked files and untracked generated directories "
                 "are outside the scan. Recipe execution and dependency/export verification are deferred.")
    return "\n".join(lines)


def run_command(args):
    try:
        require(len(args.scanner) == len(set(args.scanner)) and (not args.scanner or args.command in {"plan", "release"}), "scanner-selection")
        require(not args.use_git_credentials or args.command in {"preflight", "survey", "approve", "publish", "ship", "status", "confirm-public", "make-public", "release"},
                "git-credentials-selection")
        require(args.create is None or (args.command == "release" and args.first_release), "create-not-supported")
        require(not args.first_release or (args.command in {"approve", "release", "status"} and args.refresh_from is None),
                "first-release-selection")
        require(args.release_tag is None or args.command == "confirm-public"
                or (args.command in {"approve", "release"} and args.refresh_from is not None), "release-tag-selection")
        require(args.keep is None or args.command == "prune", "keep-selection")
        require(args.command != "ship" or args.verify, "verification-not-authorized")
        require(args.verify_backend == "host" or args.command in {"check", "export", "release"}, "verify-backend-selection")
        require(not args.allow_host_fallback or args.verify_backend == "coldbox", "host-fallback-selection")
        require(args.upstream_base is None or args.command in {"check", "export"}, "upstream-base-selection")
        require(args.refresh_from is None or (args.command in {"release", "approve"}
                and re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", args.refresh_from)), "refresh-base-selection")
        if args.command == "survey":
            require(args.run is None, "run-selection")
            require(args.source_revision is None, "source-revision-selection")
            return survey(args)
        if args.command == "release":
            return release(args)
        args.repo, args.remote = resolve_source(args)
        handler = {"status": status, "prune": prune, "confirm-public": confirm_public, "make-public": make_public, "review": review}.get(args.command)
        return handler(args) if handler else workflow(args)
    except (rc.AuditError, OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, subprocess.SubprocessError) as error:
        reason = str(error) if isinstance(error, rc.AuditError) else "workflow-incomplete"
        refused = reason in {"target-moved", "published-extra-refs", "release-tag-mismatch", "first-release-target-not-empty", "first-release-exposed",
                             "agent-session", "owner-tty-required", "owner-confirmation-mismatch", "owner-public-push-no"}
        result = {"outcome": "FAIL" if refused else "INCOMPLETE",
                  "ready": False, "reasons": [reason], **getattr(args, "preflight_discovery", {})}
        if reason == "candidate-stale":
            result["next"] = "run coldrelease sanitize with the same source, run and policy"
        detail = error.detail if isinstance(error, rc.AuditError) else rc.failure_cause(error)
        if detail:
            redactor = getattr(args, "redactor", None)
            result["detail"] = "[redacted]" if redactor and redactor.contains_derived_identity(detail) else detail
        return result


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = rc.PrivateParser(argv, description=__doc__)
    parser.add_argument("command", choices=COMMANDS, help="approve: the record it writes on disk is the approval, even if its output "
                        "is lost; status shows whether a run has one (state approved)")
    parser.add_argument("repo", help="local checkout, or a remote to clone for preflight or release: OWNER/REPO, https://, ssh://, file:// or git@host:path; "
                        "survey takes OWNER/* (listed with gh) or a file with one such source per line")
    parser.add_argument("--run")
    parser.add_argument("--denylist", type=Path)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--private-repo", action="append", default=[])
    parser.add_argument("--no-cache", action="store_true", help="Rerun preflight static checks without the local content cache")
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--upstream-base", metavar="SHA",
                        help="check or export a fork contribution whose sole parent is this upstream commit SHA")
    parser.add_argument("--timeout", type=rc.positive_seconds, default=300)
    parser.add_argument("--verify-backend", choices=rc.VERIFY_BACKENDS, default="host",
                        help="check, export and release only: select the backend for candidate verification (default: host)")
    parser.add_argument("--allow-host-fallback", action="store_true",
                        help="With --verify-backend coldbox: run on this host when Coldbox does not answer, instead of INCOMPLETE")
    parser.add_argument("--scanner", choices=SCANNERS, action="append", default=[])
    parser.add_argument("--target")
    parser.add_argument("--first-release", action="store_true",
                        help="release, approve or status: guide the first release to an empty private GitHub repository")
    parser.add_argument("--release-tag", metavar="TAG",
                        help="approve or release with --refresh-from: bind this lightweight tag; confirm-public: require it at the approved head")
    parser.add_argument("--refresh-from", metavar="SHA",
                        help="release or approve: require this exact existing destination commit as the refresh parent")
    parser.add_argument("--create", metavar="OWNER/NAME",
                        help="release --first-release only: create this empty private GitHub repository as the target, "
                             "push the root commit and stop at ready-to-publish; making it public stays with the owner")
    parser.add_argument("--source-revision", metavar="REV",
                        help="remote source branch, tag or commit to pin for this run (default: remote HEAD on a new run)")
    parser.add_argument("--ref", default="refs/heads/main", help="destination ref (default: refs/heads/main)")
    parser.add_argument("--use-git-credentials", action="store_true",
                        help="allow credential helpers for private target reads, including the make-public precheck; omit for confirm-public; "
                             "with a remote source, preflight and release use them to read-only clone it")
    parser.add_argument("--keep", type=non_negative_count,
                        help="prune only: keep this many newest unbound attempts; the approved, published and current export attempts always stay")
    parser.add_argument("--listing-source", type=Path, default=os.environ.get("COLDRELEASE_LISTING_SOURCE") or None,
                        help="After publish, remind when the published repository name is absent from this file")
    args = parser.parse_args(argv)
    if args.denylist is None and (denylist := rc.env_value("DENYLIST")):
        args.denylist = Path(denylist)
    os.umask(0o077)
    result = run_command(args)
    result["notice"] = NOTICE
    code = {"PASS": 0, "FAIL": 1, "INCOMPLETE": 2}[result["outcome"]]
    with suppress(OSError):
        print_result(args, result)
    return code


def print_result(args, result):
    if args.command == "status":
        if args.json:
            rc.print_cli_json(result, True)
        else:
            print(status_text(result))
        return
    if args.command == "survey" and "repositories" in result and not args.json:
        print(survey_table(result["repositories"]))
        print(NOTICE)
        return
    if args.command == "preflight":
        rc.print_fail_findings(result)
    if result.get("reminder"):
        print(result["reminder"], file=sys.stderr)
    if result.get("next"):
        print("Next, run this yourself: " + result["next"] if result["next"].startswith("gh ") else "Next: " + result["next"],
              file=sys.stderr)
    if result.get("tag_push"):
        print(result["tag_push"], file=sys.stderr)
    if result.get("then"):
        print("Then: " + result["then"], file=sys.stderr)
    rc.print_cli_json(result, args.json)


if __name__ == "__main__":
    raise SystemExit(main())
