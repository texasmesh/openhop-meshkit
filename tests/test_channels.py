"""meshkit/channels.py against the shared vectors (tests/vectors/group_text.json)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from meshkit import channels
from meshkit.channels import GroupText, channel_hash_byte, decrypt_group_text, hashtag_secret

VECTORS = json.loads((Path(__file__).parent / "vectors" / "group_text.json")
                     .read_text(encoding="utf-8"))["vectors"]


@pytest.mark.parametrize("v", VECTORS, ids=[v["id"] for v in VECTORS])
def test_vectors(v):
    secret = bytes.fromhex(v["secret_hex"])
    if v["channel"]:
        assert hashtag_secret(v["channel"]) == secret
    got = decrypt_group_text(secret, bytes.fromhex(v["payload_hex"]))
    want = v["expected"]
    if want is None:
        assert got is None
    else:
        assert got == GroupText(want["timestamp"], want["sender"], want["text"])
        assert isinstance(got.timestamp, int)


def test_vectors_cover_the_required_cases():
    ids = {v["id"] for v in VECTORS}
    assert {"bot_hello", "wrong_key", "wrong_key_same_hash_byte", "tampered_mac",
            "too_short_3", "empty", "wrong_hash_byte", "no_sender"} <= ids
    assert {v["channel"] for v in VECTORS} >= {"#bot", "#test", "#Mesh_Ops-2"}


def test_vectors_are_reproducible(tmp_path, monkeypatch):
    """make_group_text.py, rerun, writes the same file (deterministic encryption)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "make_group_text", Path(__file__).parent / "vectors" / "make_group_text.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "OUT", tmp_path / "out.json")
    mod.main()
    assert json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))["vectors"] == VECTORS


# ---------------------------------------------------------------------- hashtag_secret

@pytest.mark.parametrize("name", ["#bot", "#test", "#a", "#" + "x" * 31, "#Mesh_Ops-2", "#9"])
def test_hashtag_secret(name):
    assert hashtag_secret(name) == hashlib.sha256(name.encode()).digest()[:16]


def test_hashtag_names_are_case_sensitive():
    assert hashtag_secret("#Bot") != hashtag_secret("#bot")


@pytest.mark.parametrize("name", [
    "bot", "#", "##bot", "#" + "x" * 32, "#emoji-🙂", "#bot ", " #bot", "#bot\n", "#b.t",
    "#bøt", "#bot!", "", None, b"#bot", "#ｂｏｔ",
])
def test_hashtag_secret_refuses(name):
    with pytest.raises(ValueError):
        hashtag_secret(name)


# ---------------------------------------------------------------------- channel_hash_byte

def test_channel_hash_byte():
    s16 = hashtag_secret("#bot")
    assert channel_hash_byte(s16) == hashlib.sha256(s16).digest()[0]
    assert channel_hash_byte(s16 + bytes(16)) == channel_hash_byte(s16)  # zero tail
    full = bytes(range(32))
    assert channel_hash_byte(full) == hashlib.sha256(full).digest()[0]
    assert channel_hash_byte(bytearray(s16)) == channel_hash_byte(memoryview(s16))


def test_channel_hash_byte_matches_openhop_core():
    from openhop_core.protocol.identity import LocalIdentity
    from openhop_core.protocol.packet_builder import PacketBuilder
    for secret in (hashtag_secret("#bot"), bytes(range(32)), bytes(range(16)) + bytes(16)):
        pkt = PacketBuilder.create_group_datagram(
            "c", LocalIdentity(), "x", "y", [{"name": "c", "secret": secret}], timestamp=1)
        assert pkt.get_payload()[0] == channel_hash_byte(secret)


@pytest.mark.parametrize("secret,exc", [
    (b"", ValueError), (b"x" * 15, ValueError), (b"x" * 17, ValueError),
    (b"x" * 33, ValueError), ("x" * 16, TypeError), (None, TypeError),
])
def test_bad_secrets(secret, exc):
    with pytest.raises(exc):
        channel_hash_byte(secret)
    with pytest.raises(exc):
        decrypt_group_text(secret, b"\x00" * 20)


# ---------------------------------------------------------------------- decrypt_group_text

def _hello():
    v = next(v for v in VECTORS if v["id"] == "bot_hello")
    return bytes.fromhex(v["secret_hex"]), bytes.fromhex(v["payload_hex"])


def test_payload_types():
    secret, payload = _hello()
    want = decrypt_group_text(secret, payload)
    assert decrypt_group_text(secret, bytearray(payload)) == want
    assert decrypt_group_text(secret, memoryview(payload)) == want
    assert decrypt_group_text(secret, payload.hex()) is None
    assert decrypt_group_text(secret, None) is None


def test_hash_byte_is_checked_before_the_mac(monkeypatch):
    secret, payload = _hello()
    calls = []
    real = channels.CryptoUtils.mac_then_decrypt
    monkeypatch.setattr(channels.CryptoUtils, "mac_then_decrypt",
                        lambda *a: calls.append(a) or real(*a))
    assert decrypt_group_text(secret, bytes([payload[0] ^ 1]) + payload[1:]) is None
    assert calls == []
    assert decrypt_group_text(secret, payload) is not None
    assert len(calls) == 1


def test_every_single_bit_flip_is_rejected():
    secret, payload = _hello()
    for i in range(len(payload)):
        for bit in range(8):
            bad = bytearray(payload)
            bad[i] ^= 1 << bit
            assert decrypt_group_text(secret, bytes(bad)) is None, (i, bit)


def test_every_truncation_is_rejected_without_raising():
    secret, payload = _hello()
    for cut in range(len(payload)):  # unaligned ciphertext included
        assert decrypt_group_text(secret, payload[:cut]) is None, cut


def test_group_text_is_a_tuple():
    secret, payload = _hello()
    ts, sender, text = decrypt_group_text(secret, payload)
    assert (sender, text) == ("alice", "hello mesh")


# ---------------------------------------------------------------------- probe_group_text

def _vec(vid):
    v = next(v for v in VECTORS if v["id"] == vid)
    return bytes.fromhex(v["secret_hex"]), bytes.fromhex(v["payload_hex"])


def _payload(secret, text):
    """A GRP_TXT payload for any text, through openhop_core's encrypt path."""
    from openhop_core.protocol.crypto import CryptoUtils
    key = secret.ljust(32, b"\x00")
    plain = (1765800000).to_bytes(4, "little") + b"\x00" + text.encode()
    return bytes([channel_hash_byte(secret)]) + CryptoUtils.encrypt_then_mac(key[:16], key, plain)


def test_probe_matches_decrypt_on_every_vector():
    for v in VECTORS:
        secret, payload = bytes.fromhex(v["secret_hex"]), bytes.fromhex(v["payload_hex"])
        ok, tags = channels.probe_group_text(secret, payload, harvest_tags=True)
        want = v["expected"]
        assert ok == bool(want and want["sender"] and "\ufffd" not in want["text"]
                          and "\ufffd" not in want["sender"]), v["id"]
        assert ok or tags == []


def test_probe_returns_only_a_bool_and_tags():
    secret, payload = _vec("bot_hello")
    assert channels.probe_group_text(secret, payload) == (True, [])
    assert channels.probe_group_text(secret, payload, harvest_tags=True) == (True, [])


def test_probe_canary_never_leaks_plaintext(caplog):
    import logging
    marker_text, marker_sender = "CANARY-7f3a91-text", "CANARY-2b8c44-sender"
    secret = hashtag_secret("#bot")
    payload = _payload(secret, f"{marker_sender}: {marker_text} #Alpha")
    with caplog.at_level(logging.DEBUG):
        got = channels.probe_group_text(secret, payload, harvest_tags=True)
    assert got == (True, ["#alpha"])
    blob = repr(got) + str(got) + caplog.text
    assert "CANARY" not in blob and "canary" not in blob.lower() or "#alpha" in blob
    assert marker_text not in blob and marker_sender not in blob
    assert caplog.text == ""


def test_probe_tags():
    secret = hashtag_secret("#bot")

    def probe(text):
        return channels.probe_group_text(secret, _payload(secret, text), harvest_tags=True)

    assert probe("a: join #Tx-DFW and #tx-dfw, also #de_nrw!") == (True, ["#tx-dfw", "#de_nrw"])
    assert probe("a: x" + " #t" * 30)[1] == ["#t"]
    many = " ".join(f"#t{i}" for i in range(40))
    assert probe("a: " + many)[1] == [f"#t{i}" for i in range(16)]
    assert probe("a: #" + "x" * 31)[1] == ["#" + "x" * 31]
    assert probe("a: #" + "x" * 32)[1] == []
    assert probe("a: nothing#here #caf\u00e9 ##x #")[1] == []
    # tags in the sender part do not count
    assert probe("#spy: hello") == (True, [])
    assert channels.probe_group_text(secret, _payload(secret, "a: #t")) == (True, [])


def test_probe_shape_and_utf8():
    secret = hashtag_secret("#bot")
    assert channels.probe_group_text(secret, _payload(secret, "no sender here")) == (False, [])
    assert channels.probe_group_text(secret, _payload(secret, ": leading")) == (False, [])
    bad = _payload(secret, "a: x")  # valid
    assert channels.probe_group_text(secret, bad)[0]
    from openhop_core.protocol.crypto import CryptoUtils
    key = secret.ljust(32, b"\x00")
    plain = bytes(4) + b"\x00" + b"a: bad \xff"
    raw = bytes([channel_hash_byte(secret)]) + CryptoUtils.encrypt_then_mac(key[:16], key, plain)
    assert channels.probe_group_text(secret, raw) == (False, [])


@pytest.mark.parametrize("secret,payload", [
    (b"short", b"x" * 40), (None, b"x"), (hashtag_secret("#bot"), None),
    (hashtag_secret("#bot"), b""), (hashtag_secret("#bot"), "text"), (123, 456),
    (hashtag_secret("#bot"), bytes(range(64))),
])
def test_probe_swallows_everything(secret, payload):
    assert channels.probe_group_text(secret, payload, harvest_tags=True) == (False, [])
