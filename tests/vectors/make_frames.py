"""Regenerate frames.json: raw MeshCore frames (header, transport codes, path, payload)
whose payloads come from openhop_core's PacketBuilder, plus expected decodings and region
codes from openhop_core's own transport_keys.

    .venv/bin/python tests/vectors/make_frames.py

Deterministic. The vectors are shared: meshkit's tests and tests/check_openbot_parity.py
(OpenBot's decode_frame_header / region_key / transport_code) both read them.
"""

from __future__ import annotations

import json
import time
from unittest import mock
from pathlib import Path

from openhop_core.protocol.identity import LocalIdentity
from openhop_core.protocol.packet_builder import PacketBuilder
from openhop_core.protocol.transport_keys import calc_transport_code, get_auto_key_for

OUT = Path(__file__).with_name("frames.json")
SEED = bytes(range(32))
TS = 1765800000
REGIONS = ["#tx-dfw", "#de-nrw", "#usa", "#mesh_ops-2"]
ADVERT, GRP_TXT = 4, 5


class _P:
    def __init__(self, ptype, payload):
        self.t, self.p = ptype, payload

    def get_payload_type(self):
        return self.t

    def get_payload(self):
        return self.p


def code(region: str, ptype: int, payload: bytes) -> int:
    return calc_transport_code(get_auto_key_for(region), _P(ptype, payload))


def frame(route, ptype, payload, *, hash_size=1, hops=0, codes=None, version=0):
    path = bytes((i * 37 + 11) & 0xFF for i in range(hops * hash_size))
    out = bytes([route | (ptype << 2) | (version << 6)])
    if codes is not None:
        out += codes[0].to_bytes(2, "little") + codes[1].to_bytes(2, "little")
    return out + bytes([((hash_size - 1) << 6) | hops]) + path + payload


def decoded(route, ptype, payload, *, hash_size=1, hops=0, codes=None, version=0):
    path = bytes((i * 37 + 11) & 0xFF for i in range(hops * hash_size))
    return {"route_type": route, "has_transport": codes is not None,
            "transport_codes": list(codes) if codes else None, "payload_type": ptype,
            "payload_version": version, "hash_size": hash_size, "path_hex": path.hex(),
            "path_len": ((hash_size - 1) << 6) | hops, "payload_hex": payload.hex()}


def main() -> None:
    ident = LocalIdentity(seed=SEED)
    with mock.patch.object(time, "time", return_value=float(TS)):  # adverts carry the time
        advert = bytes(PacketBuilder.create_advert(ident, "node-a", lat=32.7, lon=-96.8)
                       .get_payload())
    grp = bytes(PacketBuilder.create_group_datagram(
        "#bot", ident, "hello mesh", "alice", [{"name": "#bot", "secret": b"\x01" * 16}],
        timestamp=TS).get_payload())

    frames = []

    def add(fid, route, ptype, payload, note="", **kw):
        frames.append({"id": fid, "frame_hex": frame(route, ptype, payload, **kw).hex(),
                       "expected": decoded(route, ptype, payload, **kw), "note": note})

    add("flood_advert", 1, ADVERT, advert)
    add("flood_group_text", 1, GRP_TXT, grp, hops=2)
    add("direct_group_text", 2, GRP_TXT, grp, hops=1)
    add("direct_no_path", 2, GRP_TXT, grp)
    for hs in (1, 2, 3):
        add(f"flood_hash{hs}_3hops", 1, GRP_TXT, grp, hash_size=hs, hops=3)
        add(f"flood_hash{hs}_max_hops", 1, ADVERT, advert, hash_size=hs, hops=(63 // hs) or 1,
            note="long path")
    add("flood_empty_payload", 1, GRP_TXT, b"", note="header and path_len only")
    add("version_1", 1, GRP_TXT, grp, version=1)
    for region in REGIONS[:2]:
        c = code(region, GRP_TXT, grp)
        add(f"transport_flood_group_{region[1:]}", 0, GRP_TXT, grp, hops=1,
            codes=(c, 0), note=f"scoped to {region}")
    c = code("#tx-dfw", ADVERT, advert)
    add("transport_flood_advert_tx-dfw", 0, ADVERT, advert, hash_size=2, hops=2,
        codes=(c, 0), note="scoped to #tx-dfw")
    add("transport_direct_group_usa", 3, GRP_TXT, grp, hash_size=3, hops=1,
        codes=(code("#usa", GRP_TXT, grp), 0x1234))
    add("transport_second_code", 0, GRP_TXT, grp,
        codes=(0x0001, code("#de-nrw", GRP_TXT, grp)), note="region in the second code")
    add("transport_unknown_region", 0, GRP_TXT, grp, codes=(0xBEEF, 0xCAFE))

    good = frame(1, GRP_TXT, grp, hash_size=2, hops=2)
    tf = frame(0, GRP_TXT, grp, hops=1, codes=(1, 2))

    def bad(fid, raw, note, expected=None):
        frames.append({"id": fid, "frame_hex": raw.hex(), "expected": expected, "note": note})

    bad("empty", b"", "no bytes")
    bad("one_byte", good[:1], "header only")
    bad("transport_short_codes", tf[:4], "transport route cut inside the codes")
    bad("transport_no_path_len", tf[:5], "codes but no path_len")
    bad("path_truncated", good[:3], "path_len says 2 hops of 2 bytes, 1 byte present")
    bad("path_truncated_by_one", good[:2 + 4 - 1], "one byte short of the path")
    bad("garbage_ff", b"\xff" * 8, "route 3 with hash size 4")
    bad("garbage_ff_long", b"\xff" * 80, "route 3 with hash size 4, plenty of bytes")
    bad("reserved_hash_size_4", bytes([0x15, 0xC1, 1, 2, 3, 4]),
        "path_len bits[7:6]=3 (hash size 4): reserved, meshkit refuses; OpenBot decodes it",
        None)
    frames[-1]["openbot_expected"] = {
        "route_type": 1, "has_transport": False, "transport_codes": None, "payload_type": 5,
        "payload_version": 0, "hash_size": 4, "path_hex": "01020304", "path_len": 0xC1,
        "payload_hex": ""}
    bad("garbage_00", b"\x00" * 3, "route 0 with 3 bytes")

    regions = []
    for name in REGIONS + ["tx-dfw", "TX-DFW", "#Mesh_Ops-2", "#" + "x" * 30]:
        canon = name.lower()
        canon = canon if canon.startswith("#") else "#" + canon
        regions.append({"name": name, "canonical": canon,
                        "key_hex": get_auto_key_for(canon).hex()})
    invalid = ["", "   ", "#", "$private", "#café", "*", "?", "#" + "x" * 64]

    # transport codes OpenBot/meshkit must reproduce, from the framed payloads above
    codes = []
    for fr in frames:
        e = fr["expected"]
        if e and e["transport_codes"] is not None:
            payload = bytes.fromhex(e["payload_hex"])
            codes.append({"frame": fr["id"], "payload_type": e["payload_type"],
                          "by_region": {r: code(r, e["payload_type"], payload)
                                        for r in REGIONS}})

    OUT.write_text(json.dumps({"description": "MeshCore frame and region vectors; see "
                               "make_frames.py", "regions": REGIONS, "frames": frames,
                               "region_keys": regions, "invalid_regions": invalid,
                               "codes": codes}, indent=2, ensure_ascii=False) + "\n",
                   encoding="utf-8")
    print(f"wrote {len(frames)} frames to {OUT}")


if __name__ == "__main__":
    main()
