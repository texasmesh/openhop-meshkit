"""Vendoring: meshkit works as ``<plugin_pkg>._vendor.meshkit``, and scripts/vendor_into.py
copies, records and refuses as documented."""

from __future__ import annotations

import ast
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MODULES = sorted(p.name for p in (ROOT / "meshkit").glob("*.py"))


@pytest.mark.parametrize("name", MODULES)
def test_meshkit_imports_itself_only_relatively(name):
    tree = ast.parse((ROOT / "meshkit" / name).read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert not any(a.name.split(".")[0] == "meshkit" for a in node.names), name
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            assert (node.module or "").split(".")[0] != "meshkit", name


def test_init_is_light():
    code = ("import sys, meshkit; "
            "assert 'openhop_core' not in sys.modules, 'heavy import'; "
            "assert not any(m.startswith('meshkit.') for m in sys.modules); "
            "print(meshkit.__version__)")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                         check=True, cwd=ROOT)
    assert out.stdout.strip() == "0.3.0"


def _git(cwd, *args):
    subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True,
                   text=True)


@pytest.fixture
def kit(tmp_path):
    """A committed copy of this repo's meshkit/ and scripts/ (so dirtiness is ours)."""
    root = tmp_path / "meshkit-repo"
    shutil.copytree(ROOT / "meshkit", root / "meshkit",
                    ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(ROOT / "scripts", root / "scripts",
                    ignore=shutil.ignore_patterns("__pycache__"))
    _git(tmp_path, "init", "-q", str(root))
    _git(root, "add", "-A")
    _git(root, "-c", "user.name=t", "-c", "user.email=t@example.invalid",
         "-c", "commit.gpgsign=false", "commit", "-q", "-m", "init")
    return root


@pytest.fixture
def plugin(tmp_path):
    repo = tmp_path / "plugin-repo"
    (repo / "myplugin").mkdir(parents=True)
    (repo / "myplugin" / "__init__.py").write_text("")
    return repo


def _vendor(kit, *args):
    return subprocess.run([sys.executable, str(kit / "scripts" / "vendor_into.py"),
                           *map(str, args)], capture_output=True, text=True, check=False)


def test_vendor_and_import(kit, plugin):
    proc = _vendor(kit, plugin, "myplugin")
    assert proc.returncode == 0, proc.stderr
    target = plugin / "myplugin" / "_vendor" / "meshkit"
    assert (plugin / "myplugin" / "_vendor" / "__init__.py").is_file()
    assert sorted(p.name for p in target.iterdir()) == sorted(MODULES + ["VENDORED.json"])
    record = json.loads((target / "VENDORED.json").read_text())
    head = subprocess.run(["git", "-C", str(kit), "rev-parse", "HEAD"], capture_output=True,
                          text=True, check=True).stdout.strip()
    assert record["version"] == "0.3.0" and record["source_commit"] == head
    assert record["files"] == {n: hashlib.sha256((kit / "meshkit" / n).read_bytes())
                               .hexdigest() for n in MODULES}
    code = ("import sys\n"
            "from myplugin._vendor.meshkit import channels, openhop, webhook, sanitize, token\n"
            "assert openhop.__name__ == 'myplugin._vendor.meshkit.openhop'\n"
            "assert 'meshkit' not in sys.modules\n"
            "assert channels.hashtag_secret('#bot').hex()\n"
            "print(openhop.USER_AGENT)\n")
    out = subprocess.run([sys.executable, "-c", code], cwd=plugin, capture_output=True,
                         text=True, check=False)
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == "meshkit/0.3.0"


def test_revendor_replaces_the_old_copy(kit, plugin):
    assert _vendor(kit, plugin, "myplugin").returncode == 0
    target = plugin / "myplugin" / "_vendor" / "meshkit"
    (target / "stale.py").write_text("x = 1\n")
    (plugin / "myplugin" / "_vendor" / "__init__.py").write_text("# kept\n")
    assert _vendor(kit, plugin, "myplugin").returncode == 0
    assert not (target / "stale.py").exists()
    assert (plugin / "myplugin" / "_vendor" / "__init__.py").read_text() == "# kept\n"
    leftovers = [p.name for p in (plugin / "myplugin" / "_vendor").iterdir()]
    assert sorted(leftovers) == ["__init__.py", "meshkit"]


def test_refuses_a_dirty_repo_unless_allowed(kit, plugin):
    (kit / "meshkit" / "sanitize.py").write_text(
        (kit / "meshkit" / "sanitize.py").read_text() + "\n# local edit\n")
    proc = _vendor(kit, plugin, "myplugin")
    assert proc.returncode == 1 and "uncommitted changes" in proc.stderr
    assert not (plugin / "myplugin" / "_vendor").exists()
    proc = _vendor(kit, plugin, "myplugin", "--allow-dirty")
    assert proc.returncode == 0, proc.stderr
    record = json.loads((plugin / "myplugin" / "_vendor" / "meshkit" / "VENDORED.json")
                        .read_text())
    assert record["source_commit"].endswith("-dirty")


def test_untracked_files_count_as_dirty(kit, plugin):
    (kit / "notes.txt").write_text("x")
    assert _vendor(kit, plugin, "myplugin").returncode == 1


def test_refuses_absolute_self_imports(kit, plugin):
    (kit / "meshkit" / "bad.py").write_text("from meshkit import sanitize\n")
    proc = _vendor(kit, plugin, "myplugin", "--allow-dirty")
    assert proc.returncode == 1 and "relative imports" in proc.stderr


@pytest.mark.parametrize("package", ["../evil", "my-plugin", "", "1abc", "missing"])
def test_refuses_bad_packages(kit, plugin, package):
    proc = _vendor(kit, plugin, package)
    assert proc.returncode != 0


def test_refuses_a_symlinked_vendor_dir(kit, plugin, tmp_path):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (plugin / "myplugin" / "_vendor").symlink_to(elsewhere)
    proc = _vendor(kit, plugin, "myplugin")
    assert proc.returncode == 1 and "symlink" in proc.stderr
    assert list(elsewhere.iterdir()) == []
