"""meshkit/frames.py against the shared vectors (tests/vectors/frames.json)."""

from __future__ import annotations

import hashlib
import json
import random
from pathlib import Path

import pytest

from meshkit.frames import decode_header, region_key, region_matches, transport_code

DATA = json.loads((Path(__file__).parent / "vectors" / "frames.json").read_text(encoding="utf-8"))
FRAMES = DATA["frames"]


def _as_header(e: dict) -> dict:
    return {**e, "transport_codes": tuple(e["transport_codes"]) if e["transport_codes"]
            else None, "path": bytes.fromhex(e["path_hex"]),
            "payload": bytes.fromhex(e["payload_hex"])} | {"path_hex": None, "payload_hex": None}


def _strip(h: dict) -> dict:
    return {k: v for k, v in h.items() if not k.endswith("_hex")}


@pytest.mark.parametrize("v", FRAMES, ids=[v["id"] for v in FRAMES])
def test_decode_vectors(v):
    got = decode_header(bytes.fromhex(v["frame_hex"]))
    if v["expected"] is None:
        assert got is None
    else:
        assert got == _strip(_as_header(v["expected"]))
        assert isinstance(got["path"], bytes) and isinstance(got["payload"], bytes)


def test_vectors_cover_the_required_cases():
    ids = {v["id"] for v in FRAMES}
    assert {"flood_advert", "flood_group_text", "direct_group_text", "empty",
            "transport_flood_group_tx-dfw", "transport_direct_group_usa"} <= ids
    ok = [v["expected"] for v in FRAMES if v["expected"]]
    assert {e["hash_size"] for e in ok} == {1, 2, 3}
    assert {e["route_type"] for e in ok} == {0, 1, 2, 3}
    assert {e["payload_type"] for e in ok} >= {4, 5}


def test_vectors_are_reproducible(tmp_path, monkeypatch):
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "make_frames", Path(__file__).parent / "vectors" / "make_frames.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "OUT", tmp_path / "out.json")
    mod.main()
    assert json.loads((tmp_path / "out.json").read_text(encoding="utf-8")) == DATA


def test_decode_never_raises_on_random_bytes():
    rng = random.Random(1234)
    for _ in range(20000):
        raw = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 40)))
        h = decode_header(raw)
        if h is not None:
            assert 1 <= h["hash_size"] <= 3
            assert len(h["path"]) % h["hash_size"] == 0
            assert len(h["path"]) == (h["path_len"] & 0x3F) * h["hash_size"]


def test_decode_every_truncation_of_every_vector():
    for v in FRAMES:
        raw = bytes.fromhex(v["frame_hex"])
        for n in range(len(raw)):
            decode_header(raw[:n])


@pytest.mark.parametrize("bad", [None, 5, "abc", [1, 2, 300], object()])
def test_decode_hostile_types(bad):
    assert decode_header(bad) is None


def test_decode_accepts_bytearray_and_memoryview():
    raw = bytes.fromhex(FRAMES[0]["frame_hex"])
    assert decode_header(bytearray(raw)) == decode_header(memoryview(raw)) == decode_header(raw)


# ---------------------------------------------------------------------- regions

@pytest.mark.parametrize("r", DATA["region_keys"], ids=[r["name"] for r in DATA["region_keys"]])
def test_region_key(r):
    assert region_key(r["name"]) == bytes.fromhex(r["key_hex"])
    assert region_key(r["name"]) == hashlib.sha256(r["canonical"].encode()).digest()[:16]
    assert r["canonical"] == r["canonical"].lower()


def test_region_key_error_is_a_value_error_without_the_name():
    with pytest.raises(ValueError) as e:
        region_key("$secret-name")
    assert "secret-name" not in str(e.value)


def test_region_key_hash_prefix_optional():
    assert region_key("tx-dfw") == region_key("#tx-dfw") == region_key("#TX-DFW")
    assert region_key("#Usa") == region_key("#usa")


@pytest.mark.parametrize("name", DATA["invalid_regions"] + [None, 5, b"#usa"])
def test_region_key_refuses(name):
    with pytest.raises(ValueError):
        region_key(name)


@pytest.mark.parametrize("c", DATA["codes"], ids=[c["frame"] for c in DATA["codes"]])
def test_transport_code_vectors(c):
    e = next(v for v in FRAMES if v["id"] == c["frame"])["expected"]
    for region, want in c["by_region"].items():
        assert transport_code(region_key(region), c["payload_type"],
                              bytes.fromhex(e["payload_hex"])) == want


def test_transport_code_reserved_values():
    key = region_key("#a")
    seen = {transport_code(key, 5, i.to_bytes(3, "big")) for i in range(2000)}
    assert 0 not in seen and 0xFFFF not in seen


def test_region_matches_vectors():
    keys = {r: region_key(r) for r in DATA["regions"]}
    want = {
        "transport_flood_group_tx-dfw": ["#tx-dfw"],
        "transport_flood_group_de-nrw": ["#de-nrw"],
        "transport_flood_advert_tx-dfw": ["#tx-dfw"],
        "transport_direct_group_usa": ["#usa"],
        "transport_second_code": ["#de-nrw"],
        "transport_unknown_region": [],
        "flood_group_text": [],
        "direct_group_text": [],
    }
    by_id = {v["id"]: v for v in FRAMES}
    for fid, names in want.items():
        h = decode_header(bytes.fromhex(by_id[fid]["frame_hex"]))
        assert region_matches(h["transport_codes"], h["payload_type"], h["payload"], keys) \
            == names, fid


def test_region_matches_edges():
    keys = {"#a": region_key("#a"), "#b": region_key("#b")}
    ca = transport_code(keys["#a"], 5, b"p")
    cb = transport_code(keys["#b"], 5, b"p")
    assert region_matches(None, 5, b"p", keys) == []
    assert region_matches((), 5, b"p", keys) == []
    assert region_matches((ca, cb), 5, b"p", keys) == ["#a", "#b"]
    assert region_matches((0, cb), 5, b"p", keys) == ["#b"]
    assert region_matches((ca, 0), 6, b"p", keys) in ([], ["#a"])  # type is part of the HMAC
    assert region_matches((ca, 0), 5, b"p", {}) == []
