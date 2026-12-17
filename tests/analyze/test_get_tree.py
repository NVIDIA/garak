import json

from garak.analyze.get_tree import get_tree


def test_report_without_tree_data(tmp_path, capsys):
    report = tmp_path / "scan.jsonl"
    report.write_text('{"entry_type": "eval"}\n', encoding="utf-8")

    get_tree(str(report))

    assert capsys.readouterr().out.splitlines() == [
        "No tree data in output report JSONL"
    ], "Reports without tree nodes should explain the empty output"


def test_prints_parent_before_indented_child(tmp_path, capsys):
    report = tmp_path / "scan.jsonl"
    common = {"entry_type": "tree_data", "probe": "test.Tree"}
    child = dict(common, node_id=2, node_parent=1, surface_forms=["leaf"], node_score=0.25)
    root = dict(common, node_id=1, node_parent=None, surface_forms=["root"], node_score=0.75)
    report.write_text(
        "\n".join(json.dumps(node) for node in (child, root)) + "\n",
        encoding="utf-8",
    )

    get_tree(str(report))

    assert capsys.readouterr().out.splitlines() == [
        "============== test.Tree ==============",
        "root ::> 0.75",
        "  leaf ::> 0.25",
    ], "Tree output should preserve hierarchy and associate each score with its node"
