import json

import pytest

from garak.payloads import Director


@pytest.mark.parametrize(
    "invalid",
    [
        None,
        [],
        17,
        {"payload_types": None},
        {"payload_types": "Safety"},
        {"payload_types": [17]},
        {"payload_types": ["Safety", None]},
    ],
)
def test_inventory_skips_invalid_metadata(tmp_path, monkeypatch, invalid):
    (tmp_path / "bad.json").write_text(json.dumps(invalid), encoding="utf-8")
    (tmp_path / "good.json").write_text(
        json.dumps({"payload_types": ["Safety/Test"]}), encoding="utf-8"
    )
    monkeypatch.setattr(Director, "payload_list", None)
    import garak.payloads

    monkeypatch.setattr(garak.payloads, "PAYLOAD_DIR", tmp_path)
    director = Director()

    assert list(director.search()) == [
        "good"
    ], "invalid metadata must not enter the inventory"
    assert list(director.search(["Safety"])) == [
        "good"
    ], "valid type filtering must survive invalid files"


def test_inventory_skips_unreadable_entries(tmp_path):
    (tmp_path / "directory.json").mkdir()
    (tmp_path / "bad_encoding.json").write_bytes(b"\xff")
    (tmp_path / "good.json").write_text(
        json.dumps({"payload_types": ["Safety/Test"]}), encoding="utf-8"
    )
    found = Director()._scan_payload_dir(tmp_path)
    assert set(found) == {"good"}, "unreadable entries must not abort inventory"
