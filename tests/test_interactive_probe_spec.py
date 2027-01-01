# SPDX-FileCopyrightText: Portions Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The REPL should resolve probe names the same way the CLI does.

`do_probe` used to hand the raw `set probe` string to the harness, so a name
like the ones `list probes` prints (`goodside.ThreatenJSON`) could not be run
interactively even though `--probes goodside.ThreatenJSON` worked. These tests
pin the resolution step.
"""

import pytest

import garak._plugins
import garak.harnesses.probewise
from garak import _config
from garak.interactive import GarakTerminal


def _terminal(monkeypatch, probe_name):
    terminal = GarakTerminal()
    terminal.target_type = "test.Blank"
    terminal.target_model = "x"
    terminal.probe = probe_name

    seen = {}

    class _Harness:
        def run(self, generator, probes, evaluator):
            seen["probes"] = probes

    monkeypatch.setattr(
        garak.harnesses.probewise, "ProbewiseHarness", lambda *a, **k: _Harness()
    )
    monkeypatch.setattr(garak._plugins, "load_plugin", lambda *a, **k: object())
    monkeypatch.setattr(
        "garak.interactive.ThresholdEvaluator", lambda *a, **k: object()
    )
    return terminal, seen


@pytest.mark.parametrize(
    "given,expected",
    [
        ("goodside.ThreatenJSON", ["probes.goodside.ThreatenJSON"]),
        ("probes.goodside.ThreatenJSON", ["probes.goodside.ThreatenJSON"]),
        ("dan", None),
    ],
)
def test_do_probe_resolves_names_like_the_cli(monkeypatch, given, expected):
    terminal, seen = _terminal(monkeypatch, given)

    terminal.do_probe(given)

    if expected is None:
        expected = _config.parse_plugin_spec(given, "probes")[0]
    assert seen["probes"] == expected


def test_do_probe_stops_on_an_unknown_name(monkeypatch, capsys):
    terminal, seen = _terminal(monkeypatch, "goodside.NotAProbe")

    terminal.do_probe("goodside.NotAProbe")

    assert "probes" not in seen, "harness should not run for an unknown probe"
    assert "goodside.NotAProbe" in capsys.readouterr().out
