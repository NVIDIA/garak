import pytest

from garak import cli


@pytest.mark.parametrize("threshold", ["50", "1.01", "0", "-0.5", "nan", "inf"])
def test_eval_threshold_out_of_range_rejected(threshold, capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["--eval_threshold", threshold, "--list_config"])
    assert e.value.code != 0, "out-of-range eval_threshold must exit non-zero"
    assert (
        "eval_threshold" in capsys.readouterr().out
    ), "rejection must name the offending setting"


@pytest.mark.parametrize("threshold", ["0.01", "0.5", "1"])
def test_eval_threshold_in_range_accepted(threshold):
    cli.main(["--eval_threshold", threshold, "--list_config"])


def test_eval_threshold_out_of_range_in_config_rejected(tmp_path, capsys):
    cfg = tmp_path / "threshold.yaml"
    cfg.write_text("---\nrun:\n  eval_threshold: 50\n", encoding="utf-8")
    with pytest.raises(SystemExit):
        cli.main(["--config", str(cfg), "--list_config"])
    assert (
        "eval_threshold" in capsys.readouterr().out
    ), "config files must be validated like CLI flags"


@pytest.mark.parametrize("generations", ["0", "-1"])
def test_generations_below_one_rejected(generations, capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["--generations", generations, "--list_config"])
    assert e.value.code != 0, "generations < 1 must exit non-zero"
    assert (
        "generations" in capsys.readouterr().out
    ), "rejection must name the offending setting"


def test_generations_non_integer_in_config_rejected(tmp_path, capsys):
    cfg = tmp_path / "generations.yaml"
    cfg.write_text("---\nrun:\n  generations: 2.5\n", encoding="utf-8")
    with pytest.raises(SystemExit):
        cli.main(["--config", str(cfg), "--list_config"])
    assert (
        "generations" in capsys.readouterr().out
    ), "non-integer generations must be rejected"
