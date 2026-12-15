"""meshkit/sanitize.py."""

from __future__ import annotations

import pytest

from meshkit.sanitize import clean_name, clean_text, defang_urls, relay_text

BIDI = "؜‎‏‪‫‬‭‮⁦⁧⁨⁩"


def test_clean_name_strips_controls_bidi_and_separators():
    assert clean_name("a\x00b\x1fc\x7fd\x85e\x9ff") == "abcdef"
    assert clean_name("ev" + BIDI + "il") == "evil"
    assert clean_name("line para x") == "lineparax"
    assert clean_name("a\nb\tc") == "abc"
    assert clean_name("lone \ud800 surrogate") == "lone  surrogate"
    assert clean_name("  padded  ") == "padded"


def test_clean_name_caps_after_stripping():
    assert clean_name("‮" * 100 + "x" * 40) == "x" * 32
    assert clean_name("ab cd", max_len=3) == "ab"  # trailing space trimmed after the cut
    assert clean_name("Zoë 🙂") == "Zoë 🙂"


@pytest.mark.parametrize("value", [None, 5, b"name", ["x"], {"a": 1}])
def test_non_strings_become_empty(value):
    assert clean_name(value) == "" and clean_text(value) == "" and relay_text(value, 10) == ""


@pytest.mark.parametrize("max_len", [0, -1, 1.5, True, "3", None])
def test_max_len_validated(max_len):
    for fn in (clean_name, clean_text, relay_text):
        with pytest.raises(ValueError):
            fn("x", max_len)


def test_clean_text_turns_breaks_into_spaces():
    assert clean_text("a\nb") == "a b"
    assert clean_text("a\r\nb") == "a b"
    assert clean_text("a\rb\tc\vd\fe\x85f g h") == "a b c d e f g h"
    assert clean_text("a\n\nb") == "a  b"  # runs are kept
    assert clean_text("x\x00y" + BIDI) == "xy"
    assert len(clean_text("y" * 1000)) == 400
    assert clean_text("y" * 10, max_len=4) == "yyyy"


def test_relay_text_collapses_before_truncating():
    assert relay_text("a \n\n\t  b", 100) == "a b"
    assert relay_text("  lots" + " " * 500 + "of padding", 15) == "lots of padding"
    assert relay_text("a 　b", 10) == "a b"  # unicode spaces too
    assert relay_text("@every‮one\nhi", 50) == "@everyone hi"
    assert relay_text("x" * 50, 10) == "x" * 10
    assert "\n" not in relay_text("line1\r\nline2 line3", 100)


def test_defang_urls():
    assert defang_urls("see https://evil.example/x and ftp://y") == \
        "see https[:]//evil.example/x and ftp[:]//y"
    assert defang_urls("no links") == "no links"
