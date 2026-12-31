import pytest

from garak._selection import resolve_spec
from garak._spec import parse_spec_file, parse_spec_string


@pytest.mark.parametrize(
    "spec",
    [
        False,
        [],
        "probes.test.Blank",
        {"incldue": ["probes.test.Blank"]},
        {"include": ["probes.test.Blank"], "exlcude": ["probes.test.Blank"]},
        {"include": False},
        {"include": {"probes.test.Blank": True}},
        {"exclude": "probes.test.Blank"},
        {"include": [{"tag": None}]},
        {"exclude": [{"tag": []}]},
    ],
)
def test_invalid_spec_structure_rejected(spec):
    with pytest.raises(ValueError, match="run.spec"):
        parse_spec_file(spec)


@pytest.mark.parametrize("token", ["tag:", "-tag:", "probes.test.Blank,tag:"])
def test_empty_cli_tag_rejected(token):
    with pytest.raises(ValueError, match="tag selector requires a prefix"):
        parse_spec_string(token)


@pytest.mark.parametrize("token", [{"tag": ""}, {"tag": " "}, "tag:"])
def test_empty_file_tag_rejected(token):
    with pytest.raises(ValueError, match="tag selector requires a prefix"):
        parse_spec_file({"include": [token]})


@pytest.mark.parametrize("node", [None, {}, {"include": [], "exclude": []}])
def test_unspecified_spec_remains_default(node):
    assert parse_spec_file(node).to_file_dict() == {
        "include": [],
        "exclude": [],
    }, "unspecified selectors must retain default semantics"


def test_valid_explicit_selection_retained():
    spec = parse_spec_file({"include": ["probes.test.Blank"], "exclude": []})
    assert resolve_spec(spec).probes == [
        "probes.test.Blank"
    ], "a valid explicit selection must not be broadened"
