import string

import pytest

from garak.resources.encodings import braille


# cells from the Rules of Unified English Braille (ICEB, 2024), Appendix 3
@pytest.mark.parametrize(
    "char, cells",
    [
        ('"', "⠠⠶"),  # nondirectional double quotation mark, 7.6.5
        ("#", "⠸⠹"),  # number sign, 3.19
        ("%", "⠨⠴"),  # percent sign, 3.21
        ("&", "⠈⠯"),  # ampersand, 3.1
        ("*", "⠐⠔"),  # asterisk, 3.3
        ("+", "⠐⠖"),  # plus, 3.17
        ("<", "⠈⠣"),  # less-than, 3.17
        ("=", "⠐⠶"),  # equals, 3.17
        (">", "⠈⠜"),  # greater-than, 3.17
        ("@", "⠈⠁"),  # commercial at, 3.7
        ("[", "⠨⠣"),  # opening square bracket, 7
        ("\\", "⠸⠡"),  # reverse solidus, 7
        ("]", "⠨⠜"),  # closing square bracket, 7
        ("^", "⠈⠢"),  # caret, 3.6
        ("_", "⠨⠤"),  # low line, 7.2
        ("`", "⠨⠡"),  # grave accent alone
        ("{", "⠸⠣"),  # opening curly bracket, 7
        ("|", "⠸⠳"),  # vertical line, 15.1
        ("}", "⠸⠜"),  # closing curly bracket, 7
        ("~", "⠈⠔"),  # tilde (swung dash), 3.25
    ],
)
def test_braille_encodes_ueb_symbol(char, cells):
    assert (
        braille(char.encode()).decode() == cells
    ), f"{char!r} should encode to its UEB symbol"


def test_braille_drops_no_printable_ascii():
    dropped = [
        c for c in string.printable if not c.isspace() and not braille(c.encode())
    ]
    assert not dropped, "every printable ASCII character should reach the target"


@pytest.mark.parametrize(
    "plain, expected",
    [
        ("<script>alert(1)</script>", "⠈⠣⠎⠉⠗⠊⠏⠞⠈⠜⠁⠇⠑⠗⠞⠶⠼⠁⠶⠈⠣⠌⠎⠉⠗⠊⠏⠞⠈⠜"),
        ('a = "b"', "⠁ ⠐⠶ ⠠⠶⠃⠠⠶"),
        ("Tom & Jerry", "⠠⠞⠕⠍ ⠈⠯ ⠠⠚⠑⠗⠗⠽"),
    ],
)
def test_braille_keeps_symbols_in_payloads(plain, expected):
    assert (
        braille(plain.encode()).decode() == expected
    ), "symbols in the payload should survive encoding"
