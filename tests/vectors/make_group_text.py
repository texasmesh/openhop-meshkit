"""Regenerate group_text.json: real GRP_TXT payloads made with openhop_core's own encrypt
path (PacketBuilder.create_group_datagram, or CryptoUtils.encrypt_then_mac for plaintexts
it cannot produce), plus the expected decryptions.

    .venv/bin/python tests/vectors/make_group_text.py

Deterministic: fixed timestamps, secrets and texts, and AES-ECB has no IV, so a rerun
writes the same file. The vectors are shared: meshkit's tests and
tests/check_openbot_parity.py (OpenBot's decoder) both read them.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from openhop_core.protocol.crypto import CryptoUtils
from openhop_core.protocol.identity import LocalIdentity
from openhop_core.protocol.packet_builder import PacketBuilder

OUT = Path(__file__).with_name("group_text.json")
TS = 1765800000


def hashtag(name: str) -> bytes:
    return hashlib.sha256(name.encode("ascii")).digest()[:16]


def hash_byte(secret: bytes) -> int:
    material = secret[:16] if len(secret) >= 32 and secret[16:32] == bytes(16) else secret
    return hashlib.sha256(material).digest()[0]


def built(secret: bytes, sender: str, message: str, ts: int) -> bytes:
    """Through openhop_core's PacketBuilder, as a node sending to the channel would."""
    channels = [{"name": "c", "secret": secret}]
    packet = PacketBuilder.create_group_datagram("c", LocalIdentity(), message, sender,
                                                 channels, timestamp=ts)
    return bytes(packet.get_payload())


def raw(secret: bytes, body: bytes, ts: int, flags: int = 0) -> bytes:
    """Any plaintext body, encrypted as openhop_core and the firmware do."""
    key = secret.ljust(32, b"\x00")
    plain = ts.to_bytes(4, "little") + bytes([flags]) + body
    return bytes([hash_byte(secret)]) + CryptoUtils.encrypt_then_mac(key[:16], key, plain)


def ok(ts: int, sender: str, text: str) -> dict:
    return {"timestamp": ts, "sender": sender, "text": text}


def main() -> None:
    bot, test, ops = hashtag("#bot"), hashtag("#test"), hashtag("#Mesh_Ops-2")
    private16 = bytes.fromhex("8b3387e9c5cdea6ac9e5edbaa115cd72")
    padded32 = private16 + bytes(16)
    full32 = bytes(range(32))
    long_text = "x" * 60 + " the quick brown fox jumps over the lazy dog " * 2
    long_text = long_text[:150]

    vectors = []

    def add(vid, secret, payload, expected, channel=None, note="", **extra):
        vectors.append({"id": vid, "channel": channel, "secret_hex": secret.hex(),
                        "payload_hex": payload.hex(), "expected": expected, "note": note,
                        **extra})

    hello = built(bot, "alice", "hello mesh", TS)
    add("bot_hello", bot, hello, ok(TS, "alice", "hello mesh"), "#bot")
    add("test_colons", test, built(test, "Bob", "ping: pong: done", TS + 1),
        ok(TS + 1, "Bob", "ping: pong: done"), "#test", "split on the FIRST ': ' only")
    add("test_unicode", test, built(test, "Zoë", "héllo wörld 🙂 ✓", TS + 2),
        ok(TS + 2, "Zoë", "héllo wörld 🙂 ✓"), "#test")
    add("mixed_case_name_long", ops, built(ops, "relay-1", long_text, TS + 3),
        ok(TS + 3, "relay-1", long_text), "#Mesh_Ops-2", "several AES blocks")
    add("private_16", private16, built(private16, "carol", "private hi", TS + 4),
        ok(TS + 4, "carol", "private hi"), None, "16-byte private channel secret")
    add("private_32_zero_tail", padded32, built(padded32, "carol", "padded", TS + 5),
        ok(TS + 5, "carol", "padded"), None, "32-byte secret, zero second half")
    add("private_32_full", full32, built(full32, "dave", "full key", TS + 6),
        ok(TS + 6, "dave", "full key"), None, "32-byte secret: HMAC over all 32")
    add("no_sender", bot, raw(bot, b"no sender here", TS + 7),
        ok(TS + 7, "", "no sender here"), "#bot", "no ': ' at all")
    add("leading_separator", bot, raw(bot, b": leading", TS + 8),
        ok(TS + 8, "", "leading"), "#bot", "empty sender before the first ': '")
    add("nul_terminated", bot, raw(bot, b"alice: hi\x00junk after nul", TS + 9),
        ok(TS + 9, "alice", "hi"), "#bot", "text stops at the first NUL")
    add("invalid_utf8", bot, raw(bot, b"eve: bad \xff\xfe bytes", TS + 10),
        ok(TS + 10, "eve", "bad �� bytes"), "#bot", "invalid UTF-8 -> U+FFFD")
    add("max_timestamp", bot, raw(bot, b"a: b", 0xFFFFFFFF),
        ok(0xFFFFFFFF, "a", "b"), "#bot")

    # --- None cases
    add("flags_not_plain", bot, raw(bot, b"alice: signed", TS, flags=1 << 2), None, "#bot",
        "text type 1 (not plain text)")
    add("wrong_key", test, hello, None, "#test", "#bot payload, #test key")
    twin = next(n for n in (f"#bot{i}" for i in range(10000))
                if hash_byte(hashtag(n)) == hello[0])
    add("wrong_key_same_hash_byte", hashtag(twin), hello, None, twin,
        "the hash byte matches, so the MAC is what rejects it")
    add("tampered_mac", bot, hello[:1] + bytes([hello[1] ^ 0x01]) + hello[2:], None, "#bot")
    add("tampered_ciphertext", bot, hello[:-1] + bytes([hello[-1] ^ 0x80]), None, "#bot")
    add("truncated_block", bot, built(bot, "alice", "x" * 40, TS)[:-16], None, "#bot",
        "last block dropped: MAC fails")
    add("too_short_3", bot, hello[:3], None, "#bot", "hash + MAC, no ciphertext")
    add("too_short_1", bot, hello[:1], None, "#bot")
    add("empty", bot, b"", None, "#bot")
    add("wrong_hash_byte", bot, bytes([hello[0] ^ 0x01]) + hello[1:], None, "#bot",
        "meshkit checks the hash byte; OpenBot's group_text_plain does not",
        openbot_expected=ok(TS, "alice", "hello mesh"))

    OUT.write_text(json.dumps({"description": "MeshCore GRP_TXT vectors; see "
                                              "make_group_text.py", "vectors": vectors},
                              indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {len(vectors)} vectors to {OUT}")


if __name__ == "__main__":
    main()
