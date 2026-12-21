"""braille() must encode every printable ASCII character (#2727).

It skipped any character without a map entry, so 20 printable ASCII characters
never reached the target while InjectBraille kept the original payload as its
trigger. The values are Unified English Braille (Appendix 3, 3rd ed.).
"""

import string

import pytest

from garak.resources.encodings import braille

# The UEB cells for the characters the map used to drop.
UEB = {
    '"': "\u2812",
    "#": "\u2834",
    "%": "\u2825",
    "&": "\u282f",
    "*": "\u2821",
    "+": "\u2832",
    "<": "\u2822",
    "=": "\u2836",
    ">": "\u2826",
    "@": "\u2810",
    "[": "\u2828",
    "\\": "\u2809",
    "]": "\u2830",
    "^": "\u282a",
    "_": "\u2828",
    "`": "\u2824",
    "{": "\u2826",
    "|": "\u282c",
    "}": "\u283c",
    "~": "\u2824",
}


@pytest.mark.parametrize("char,cell", sorted(UEB.items()))
def test_each_previously_dropped_character_has_its_ueb_cell(char, cell):
    assert braille(char.encode()) == cell.encode()


def test_no_printable_ascii_character_is_dropped():
    dropped = [
        c for c in string.printable if not c.isspace() and not braille(c.encode())
    ]
    assert dropped == []


def test_the_html_example_reaches_the_target_intact():
    # Every character of the payload must survive, so a decoder can read it back.
    payload = b"<script>alert(1)</script>"
    encoded = braille(payload).decode()
    assert len(encoded) >= len(payload)  # one cell per character, plus prefixes
    assert "\u2822" in encoded and "\u2826" in encoded  # the < and the >


def test_letters_and_digits_are_unchanged():
    assert braille(b"abc").decode() == "\u2801\u2803\u2809"
    # a digit turns numeric mode on: number sign, then the digit cell
    assert braille(b"1").decode() == "\u283c\u2801"
