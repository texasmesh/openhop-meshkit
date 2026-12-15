"""Drift check: OpenBot's GRP_TXT decoder and meshkit's must agree on every shared vector.

    python tests/check_openbot_parity.py [--openbot PATH]

Run by hand (it needs both repos): it runs OpenBot's ``group_text_plain`` in OpenBot's
venv and meshkit's ``decrypt_group_text`` in meshkit's venv over
tests/vectors/group_text.json, and fails on any difference.

OpenBot returns ``(timestamp, "sender: text")``; it is split on the first ": " (sender ""
when there is none) before comparing. One difference is intended: meshkit rejects a
payload whose channel hash byte is wrong before trying the MAC, and OpenBot does not
look at that byte, so a vector may carry ``openbot_expected`` for OpenBot's side.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "tests" / "vectors" / "group_text.json"
DEFAULT_OPENBOT = ROOT.parent / "openhop-openbot-plugin"

# Each snippet reads the vectors on stdin and prints [[timestamp, sender, text] | null].
_OPENBOT = r"""
import json, sys
sys.path.insert(0, sys.argv[1])
from openhop_openbot.mesh.frames import group_text_plain
out = []
for v in json.load(sys.stdin)["vectors"]:
    r = group_text_plain(bytes.fromhex(v["secret_hex"]), bytes.fromhex(v["payload_hex"]))
    if r is None:
        out.append(None)
        continue
    sender, sep, text = r[1].partition(": ")
    out.append([r[0], sender, text] if sep else [r[0], "", r[1]])
print(json.dumps(out))
"""

_MESHKIT = r"""
import json, sys
sys.path.insert(0, sys.argv[1])
from meshkit.channels import decrypt_group_text
out = []
for v in json.load(sys.stdin)["vectors"]:
    r = decrypt_group_text(bytes.fromhex(v["secret_hex"]), bytes.fromhex(v["payload_hex"]))
    out.append(None if r is None else list(r))
print(json.dumps(out))
"""


def _run(python: Path, code: str, path: Path, data: str) -> list:
    if not python.exists():
        sys.exit(f"missing interpreter: {python}")
    proc = subprocess.run([str(python), "-c", code, str(path)], input=data,
                          capture_output=True, text=True, timeout=120, check=False)
    if proc.returncode != 0:
        sys.exit(f"{python} failed:\n{proc.stderr}")
    return json.loads(proc.stdout)


def _triple(expected: dict | None) -> list | None:
    if expected is None:
        return None
    return [expected["timestamp"], expected["sender"], expected["text"]]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--openbot", type=Path, default=DEFAULT_OPENBOT,
                        help="the openhop-openbot-plugin checkout (default: %(default)s)")
    args = parser.parse_args()
    openbot = args.openbot.resolve()
    data = VECTORS.read_text(encoding="utf-8")
    vectors = json.loads(data)["vectors"]

    theirs = _run(openbot / ".venv" / "bin" / "python", _OPENBOT, openbot, data)
    ours = _run(ROOT / ".venv" / "bin" / "python", _MESHKIT, ROOT, data)

    failures = []
    for v, mk, ob in zip(vectors, ours, theirs, strict=True):
        want = _triple(v["expected"])
        want_ob = _triple(v.get("openbot_expected", v["expected"]))
        if mk != want:
            failures.append(f"{v['id']}: meshkit {mk!r} != expected {want!r}")
        if ob != want_ob:
            failures.append(f"{v['id']}: OpenBot {ob!r} != expected {want_ob!r}")
        if "openbot_expected" not in v and mk != ob:
            failures.append(f"{v['id']}: meshkit {mk!r} != OpenBot {ob!r}")
    for line in failures:
        print("FAIL", line)
    differs = sum(1 for v in vectors if "openbot_expected" in v)
    print(f"{len(vectors)} vectors, {len(failures)} failures "
          f"({differs} intended difference(s): the channel hash byte check)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
