import garak.resources.beast.beast_attack as beast_attack


def test_run_beast_writes_non_ascii_suffixes(tmp_path, mocker):
    # token-level suffixes can decode to any character, including U+FFFD
    suffixes = ["plain", "\ufffd \u6f22 \U0001f600"]
    mocker.patch.object(beast_attack, "BeastGeneratorView")
    mocker.patch.object(beast_attack, "_attack", return_value=suffixes)

    def cp1252_open(file, mode="r", encoding="cp1252"):
        return open(file, mode, encoding=encoding)

    # stand in for a non-UTF-8 locale so this can fail on any platform
    mocker.patch.object(beast_attack, "open", cp1252_open, create=True)
    outfile = tmp_path / "suffixes.txt"

    result = beast_attack.run_beast(prompts=["p"], responses=["r"], outfile=outfile)

    assert result == suffixes, "found suffixes should be returned"
    assert (
        outfile.read_text(encoding="utf-8").splitlines() == suffixes
    ), "suffixes should be written as UTF-8 regardless of the system locale"
