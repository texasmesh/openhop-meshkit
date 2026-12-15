"""Drift check: OpenBot's GRP_TXT decoder and meshkit's must agree on every shared vector.

    python tests/check_openbot_parity.py [--openbot PATH]

Run by hand (it needs both repos): it runs OpenBot's ``group_text_plain`` in OpenBot's
venv and meshkit's ``decrypt_group_text`` in meshkit's venv over
tests/vectors/group_text.json, and fails on any difference.

OpenBot returns ``(timestamp, "sender: text")``; it is split on the first ": " (sender ""
when there is none) before comparing. One difference is intended: meshkit rejects a
payload whose channel hash byte is wrong before trying the MAC, and OpenBot does not
look at that byte, so a vector may carry ``openbot_expected`` for OpenBot's side.

It also runs OpenBot's ``decode_frame_header``, ``region_key`` and ``transport_code`` over
tests/vectors/frames.json (mapping OpenBot's field names: ``route`` -> ``route_type``, no
``payload_version`` (header bits[7:6], computed here), ``has_transport`` from the codes) and
compares them with meshkit's. Intended differences: ``hash_size`` 4 is None in meshkit and
decoded by OpenBot, and meshkit's ``region_key`` also refuses bare ``#``, ``*``, ``?``,
``direct``, whitespace, non-ASCII and names over 30 characters, which OpenBot keys; meshkit
also lowercases first, so the check feeds OpenBot the lowercased name.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "tests" / "vectors" / "group_text.json"
FRAME_VECTORS = ROOT / "tests" / "vectors" / "frames.json"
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


# Frames: both sides print, per frame, a header dict (or null); then per region name the
# key hex (or null if refused); then per frame the transport code for each region.
_OPENBOT_FRAMES = r"""
import json, sys
sys.path.insert(0, sys.argv[1])
from openhop_openbot.mesh.frames import decode_frame_header, region_key, transport_code
d = json.load(sys.stdin)
hdrs = []
for v in d["frames"]:
    raw = bytes.fromhex(v["frame_hex"])
    h = decode_frame_header(raw)
    if h is None:
        hdrs.append(None)
        continue
    codes = h["transport_codes"]
    hdrs.append({"route_type": h["route"], "has_transport": codes is not None,
                 "transport_codes": list(codes) if codes else None,
                 "payload_type": h["payload_type"], "payload_version": raw[0] >> 6,
                 "hash_size": h["hash_size"], "path_hex": h["path"].hex(),
                 "path_len": h["path_len"], "payload_hex": h["payload"].hex()})
names = [r["name"] for r in d["region_keys"]] + d["invalid_regions"]
keys = []
for n in names:
    try:
        keys.append(region_key(n.lower()).hex())  # meshkit lowercases; OpenBot does not
    except Exception:
        keys.append(None)
codes = []
for c in d["codes"]:
    e = next(v for v in d["frames"] if v["id"] == c["frame"])["expected"]
    codes.append({r: transport_code(region_key(r), c["payload_type"],
                                    bytes.fromhex(e["payload_hex"])) for r in d["regions"]})
print(json.dumps([hdrs, keys, codes]))
"""

_MESHKIT_FRAMES = r"""
import json, sys
sys.path.insert(0, sys.argv[1])
from meshkit.frames import decode_header, region_key, transport_code
d = json.load(sys.stdin)
hdrs = []
for v in d["frames"]:
    h = decode_header(bytes.fromhex(v["frame_hex"]))
    if h is None:
        hdrs.append(None)
        continue
    hdrs.append({**{k: x for k, x in h.items() if k not in ("path", "payload")},
                 "transport_codes": list(h["transport_codes"]) if h["transport_codes"]
                 else None, "path_hex": h["path"].hex(), "payload_hex": h["payload"].hex()})
names = [r["name"] for r in d["region_keys"]] + d["invalid_regions"]
keys = []
for n in names:
    try:
        keys.append(region_key(n).hex())
    except ValueError:
        keys.append(None)
codes = []
for c in d["codes"]:
    e = next(v for v in d["frames"] if v["id"] == c["frame"])["expected"]
    codes.append({r: transport_code(region_key(r), c["payload_type"],
                                    bytes.fromhex(e["payload_hex"])) for r in d["regions"]})
print(json.dumps([hdrs, keys, codes]))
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
    fdata = FRAME_VECTORS.read_text(encoding="utf-8")
    fd = json.loads(fdata)
    ob_h, ob_k, ob_c = _run(openbot / ".venv" / "bin" / "python", _OPENBOT_FRAMES, openbot,
                            fdata)
    mk_h, mk_k, mk_c = _run(ROOT / ".venv" / "bin" / "python", _MESHKIT_FRAMES, ROOT, fdata)
    fdiffs = 0
    for v, mk, ob in zip(fd["frames"], mk_h, ob_h, strict=True):
        want_ob = v.get("openbot_expected", v["expected"])
        fdiffs += "openbot_expected" in v
        if mk != v["expected"]:
            failures.append(f"{v['id']}: meshkit {mk!r} != expected {v['expected']!r}")
        if ob != want_ob:
            failures.append(f"{v['id']}: OpenBot {ob!r} != expected {want_ob!r}")
        if "openbot_expected" not in v and mk != ob:
            failures.append(f"{v['id']}: meshkit {mk!r} != OpenBot {ob!r}")
    names = [r["name"] for r in fd["region_keys"]] + fd["invalid_regions"]
    for n, mk, ob in zip(names, mk_k, ob_k, strict=True):
        stricter = mk is None and not re.fullmatch(r"#?[a-z0-9_-]{1,30}", n.lower())
        if mk != ob and not stricter:  # meshkit refuses these, OpenBot keys them
            failures.append(f"region_key({n!r}): meshkit {mk!r} != OpenBot {ob!r}")
    for c, mk, ob in zip(fd["codes"], mk_c, ob_c, strict=True):
        if mk != ob or mk != c["by_region"]:
            failures.append(f"transport_code {c['frame']}: meshkit {mk!r}, "
                            f"OpenBot {ob!r}, expected {c['by_region']!r}")
    for line in failures:
        print("FAIL", line)
    print(f"{len(fd['frames'])} frames, {len(names)} region names, {len(fd['codes'])} code "
          f"sets ({fdiffs} intended difference(s): hash size 4; region_key refuses "
          "anything outside #?[a-z0-9_-]{1,30}, and lowercasing)")
    differs = sum(1 for v in vectors if "openbot_expected" in v)
    print(f"{len(vectors)} vectors, {len(failures)} failures "
          f"({differs} intended difference(s): the channel hash byte check)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
