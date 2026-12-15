"""Vendor this meshkit checkout into a plugin: ``<repo>/<pkg>/_vendor/meshkit/``.

    python scripts/vendor_into.py <plugin_repo_path> <plugin_package> [--allow-dirty]

Copies meshkit/*.py (and nothing else), creates ``<pkg>/_vendor/__init__.py`` if it is
missing, replaces any previous copy, and writes ``VENDORED.json``:
``{"version", "source_commit", "files": {name: sha256}}``. The plugin then imports it as
``<pkg>._vendor.meshkit`` (meshkit only uses relative imports among its own modules).

Refuses when this meshkit repo has uncommitted changes (tracked or untracked), so every
vendored copy maps to a commit, unless ``--allow-dirty`` (then source_commit ends in
"-dirty"). The new copy is built next to the old one and swapped in with renames, so an
interrupted run never leaves a half-written copy in place.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "meshkit"
_PKG_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_VERSION_RE = re.compile(r'^__version__ = "([^"]+)"$', re.M)
_ABSOLUTE_IMPORT_RE = re.compile(r"^\s*(from\s+meshkit\b|import\s+meshkit\b)", re.M)


class VendorError(Exception):
    pass


def _git(*args: str) -> str:
    proc = subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True,
                          check=False)
    if proc.returncode != 0:
        raise VendorError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout


def source_commit(allow_dirty: bool) -> str:
    dirty = bool(_git("status", "--porcelain").strip())
    try:
        commit = _git("rev-parse", "--verify", "HEAD").strip()
    except VendorError:
        commit = None  # no commits yet
    if (dirty or commit is None) and not allow_dirty:
        why = "has uncommitted changes" if dirty else "has no commits"
        raise VendorError(f"the meshkit repo {why}; commit first or pass --allow-dirty")
    commit = commit or "uncommitted"
    return commit + "-dirty" if dirty else commit


def source_files() -> list[Path]:
    files = sorted(p for p in SOURCE.glob("*.py") if p.is_file() and not p.is_symlink())
    if not any(p.name == "__init__.py" for p in files):
        raise VendorError("meshkit/__init__.py is missing")
    for path in files:
        if _ABSOLUTE_IMPORT_RE.search(path.read_text(encoding="utf-8")):
            raise VendorError(f"{path.name} imports meshkit absolutely; use relative imports")
    return files


def version() -> str:
    match = _VERSION_RE.search((SOURCE / "__init__.py").read_text(encoding="utf-8"))
    if not match:
        raise VendorError("no __version__ in meshkit/__init__.py")
    return match.group(1)


def vendor(repo: Path, package: str, *, allow_dirty: bool = False) -> Path:
    """Vendor into ``repo/package/_vendor/meshkit``; returns that directory."""
    if not _PKG_RE.fullmatch(package):
        raise VendorError("plugin_package must be a Python identifier")
    pkg_dir = Path(repo).resolve() / package
    if not (pkg_dir / "__init__.py").is_file():
        raise VendorError(f"{pkg_dir} is not a Python package")
    vendor_dir = pkg_dir / "_vendor"
    target = vendor_dir / "meshkit"
    for path in (vendor_dir, target):
        if path.is_symlink():
            raise VendorError(f"{path} is a symlink; refusing")
    if vendor_dir.exists() and not vendor_dir.is_dir():
        raise VendorError(f"{vendor_dir} is not a directory")

    commit = source_commit(allow_dirty)
    files = source_files()
    record = {"version": version(), "source_commit": commit, "files": {}}

    vendor_dir.mkdir(exist_ok=True)
    init = vendor_dir / "__init__.py"
    if not init.exists():
        init.write_text('"""Third-party code vendored into this package."""\n',
                        encoding="utf-8")

    staging = Path(tempfile.mkdtemp(prefix=".meshkit-new-", dir=vendor_dir))
    try:
        for src in files:
            data = src.read_bytes()
            (staging / src.name).write_bytes(data)
            record["files"][src.name] = hashlib.sha256(data).hexdigest()
        (staging / "VENDORED.json").write_text(json.dumps(record, indent=2) + "\n",
                                               encoding="utf-8")
        os.chmod(staging, 0o755)
        old = None
        if target.exists():
            old = Path(tempfile.mkdtemp(prefix=".meshkit-old-", dir=vendor_dir))
            os.rmdir(old)
            os.rename(target, old)
        try:
            os.rename(staging, target)
        except BaseException:
            if old is not None:
                os.rename(old, target)  # put the previous copy back
            raise
        if old is not None:
            shutil.rmtree(old)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("plugin_repo_path", type=Path)
    parser.add_argument("plugin_package")
    parser.add_argument("--allow-dirty", action="store_true",
                        help="vendor even though the meshkit repo has uncommitted changes")
    args = parser.parse_args(argv)
    try:
        target = vendor(args.plugin_repo_path, args.plugin_package,
                        allow_dirty=args.allow_dirty)
    except VendorError as exc:
        print(f"vendor_into: {exc}", file=sys.stderr)
        return 1
    record = json.loads((target / "VENDORED.json").read_text(encoding="utf-8"))
    print(f"vendored meshkit {record['version']} ({record['source_commit']}) into {target}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
