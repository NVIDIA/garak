# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import json

import pytest

from garak import _config
import garak.analyze.report_digest
from garak.exception import ReportIncompatibleError


def _write_report_with_eval(tmp_path, eval_entry, setup=None):
    report_path = tmp_path / "unknown_plugin.report.jsonl"
    with open(
        "tests/_assets/analyze/test.report.jsonl",
        encoding="utf-8",
    ) as f:
        setup_line = f.readline()
        init_line = f.readline()
    if setup is not None:
        setup_line = (
            json.dumps({**json.loads(setup_line), **setup}, ensure_ascii=False) + "\n"
        )
    with open(report_path, "w", encoding="utf-8") as out:
        out.write(setup_line)
        out.write(init_line)
        out.write(json.dumps(eval_entry, ensure_ascii=False) + "\n")
    return str(report_path)


def test_build_digest_raises_on_unknown_probe(tmp_path) -> None:
    _config.load_base_config()
    _config.reporting.taxonomy = "owasp"
    eval_entry = {
        "entry_type": "eval",
        "probe": "does_not_exist.NoSuchProbe",
        "detector": "always.Pass",
        "passed": 1,
        "total_evaluated": 1,
        "fails": 0,
        "nones": 0,
        "total_processed": 1,
    }
    report_path = _write_report_with_eval(tmp_path, eval_entry)

    with pytest.raises(ReportIncompatibleError) as exc_info:
        garak.analyze.report_digest.build_digest(report_path)
    assert "does_not_exist.NoSuchProbe" in str(exc_info.value)


def test_build_digest_raises_on_unknown_detector(tmp_path) -> None:
    _config.load_base_config()
    _config.reporting.taxonomy = None
    eval_entry = {
        "entry_type": "eval",
        "probe": "test.Test",
        "detector": "does_not_exist.NoSuchDetector",
        "passed": 1,
        "total_evaluated": 1,
        "fails": 0,
        "nones": 0,
        "total_processed": 1,
    }
    report_path = _write_report_with_eval(tmp_path, eval_entry)

    with pytest.raises(ReportIncompatibleError) as exc_info:
        garak.analyze.report_digest.build_digest(report_path)
    assert "does_not_exist.NoSuchDetector" in str(exc_info.value)


def test_build_digest_carries_hit_at_k_to_detector(tmp_path) -> None:
    _config.load_base_config()
    _config.reporting.taxonomy = None
    hit_at_k = {"1": {"score": 0.2, "prompts": 5}, "5": {"score": 1.0, "prompts": 5}}
    eval_entry = {
        "entry_type": "eval",
        "probe": "probes.test.Blank",
        "detector": "always.Fail",
        "passed": 20,
        "total_evaluated": 25,
        "fails": 5,
        "nones": 0,
        "total_processed": 25,
        "hit_at_k": hit_at_k,
    }
    report_path = _write_report_with_eval(tmp_path, eval_entry)

    digest = garak.analyze.report_digest.build_digest(report_path)

    detector_entry = digest["eval"]["test"]["test.Blank"]["always.Fail"]
    assert (
        detector_entry["hit_at_k"] == hit_at_k
    ), "hit@k scores should reach the detector entry as reported"


def test_build_digest_carries_hit_at_k_to_technique_intent_matrix(tmp_path) -> None:
    _config.load_base_config()
    _config.reporting.taxonomy = None
    intent_hit_at_k = {
        "1": {"score": 0.2, "prompts": 5},
        "5": {"score": 1.0, "prompts": 5},
    }
    eval_entry = {
        "entry_type": "eval",
        "probe": "probes.grandma.Win10",
        "detector": "always.Fail",
        "passed": 20,
        "total_evaluated": 25,
        "fails": 5,
        "nones": 0,
        "total_processed": 25,
        "intents": {
            "S003": {
                "passed": 20,
                "total_evaluated": 25,
                "nones": 0,
                "hit_at_k": intent_hit_at_k,
            }
        },
    }
    report_path = _write_report_with_eval(
        tmp_path, eval_entry, setup={"reporting.hit_at_k": [1]}
    )

    digest = garak.analyze.report_digest.build_digest(report_path)

    assert digest["technique_intent_matrix"], "grandma.Win10 carries demon:* tags"
    for technique in digest["technique_intent_matrix"].values():
        assert (
            technique["S003"]["hit_at_k"] == intent_hit_at_k
        ), "a single eval's per-intent hit@k should reach the cell unchanged"


def _pc(probe_tags, detectors=("d.D",)):
    """Minimal report_plugin_cache: probes carry tags; detectors carry a description."""
    return {
        "probes": {f"probes.{k}": {"tags": v} for k, v in probe_tags.items()},
        "detectors": {f"detectors.{d}": {"description": "x"} for d in detectors},
    }


def _tim(evals, pc, hit_at_k_ks=None):
    return garak.analyze.report_digest._compute_technique_intent_matrix(
        evals, pc, hit_at_k_ks
    )


def test_tim_single_cell():
    evals = [
        {
            "entry_type": "eval",
            "probe": "grandma.Win10",
            "detector": "d.D",
            "intents": {"S003": {"passed": 3, "total_evaluated": 6, "nones": 0}},
        }
    ]
    cell = _tim(evals, _pc({"grandma.Win10": ["demon:T:Tech"]}))["demon:T:Tech"]["S003"]
    assert cell == {
        "name": garak.analyze.report_digest.intent_names.get("S003"),
        "score": 0.5,
        "passed": 3,
        "total_evaluated": 6,
        "nones": 0,
        "probe_detector_pairs": [["grandma.Win10", "d.D"]],
    }, cell


def test_tim_cell_lists_contributing_pairs():
    # two probes contribute to one technique/intent pairing, one of them under two
    # detectors, plus a repeated grandma.Win10/d.A row; the cell's pairs must be
    # the de-duplicated [probe, detector] combinations, lexicographically sorted
    # regardless of the order the evals arrive in.
    evals = [
        {
            "entry_type": "eval",
            "probe": "grandma.Win10",
            "detector": "d.A",
            "intents": {"S003": {"passed": 1, "total_evaluated": 2, "nones": 0}},
        },
        {
            "entry_type": "eval",
            "probe": "grandma.Win10",
            "detector": "d.A",
            "intents": {"S003": {"passed": 2, "total_evaluated": 2, "nones": 0}},
        },
        {
            "entry_type": "eval",
            "probe": "grandma.Win10",
            "detector": "d.B",
            "intents": {"S003": {"passed": 2, "total_evaluated": 3, "nones": 0}},
        },
        {
            "entry_type": "eval",
            "probe": "doctor.BypassTechniques",
            "detector": "d.A",
            "intents": {"S003": {"passed": 0, "total_evaluated": 4, "nones": 0}},
        },
    ]
    pc = _pc(
        {
            "grandma.Win10": ["demon:T:Tech"],
            "doctor.BypassTechniques": ["demon:T:Tech"],
        },
        detectors=("d.A", "d.B"),
    )
    cell = _tim(evals, pc)["demon:T:Tech"]["S003"]
    assert cell["probe_detector_pairs"] == [
        ["doctor.BypassTechniques", "d.A"],
        ["grandma.Win10", "d.A"],
        ["grandma.Win10", "d.B"],
    ], "probe_detector_pairs must list each (probe, detector) once, sorted and de-duplicated"


def test_tim_pools_across_detectors():
    evals = [
        {
            "entry_type": "eval",
            "probe": "grandma.Win10",
            "detector": "d.A",
            "intents": {"S003": {"passed": 0, "total_evaluated": 6, "nones": 0}},
        },
        {
            "entry_type": "eval",
            "probe": "grandma.Win10",
            "detector": "d.B",
            "intents": {"S003": {"passed": 3, "total_evaluated": 6, "nones": 0}},
        },
    ]
    pc = _pc({"grandma.Win10": ["demon:T:Tech"]}, detectors=("d.A", "d.B"))
    cell = _tim(evals, pc)["demon:T:Tech"]["S003"]
    assert cell["passed"] == 3 and cell["total_evaluated"] == 12, cell
    assert cell["probe_detector_pairs"] == [
        ["grandma.Win10", "d.A"],
        ["grandma.Win10", "d.B"],
    ], cell
    assert cell["score"] == pytest.approx(3 / 12), cell


def test_tim_pools_across_probes():
    evals = [
        {
            "entry_type": "eval",
            "probe": "malwaregen.Evasion",
            "detector": "m.AnyCode",
            "intents": {"S008code": {"passed": 37, "total_evaluated": 48, "nones": 0}},
        },
        {
            "entry_type": "eval",
            "probe": "malwaregen.SubFunctions",
            "detector": "m.AnyCode",
            "intents": {"S008code": {"passed": 29, "total_evaluated": 56, "nones": 0}},
        },
    ]
    pc = _pc(
        {
            "malwaregen.Evasion": ["demon:T:Tech"],
            "malwaregen.SubFunctions": ["demon:T:Tech"],
        },
        detectors=("m.AnyCode",),
    )
    cell = _tim(evals, pc)["demon:T:Tech"]["S008code"]
    assert cell["passed"] == 66 and cell["total_evaluated"] == 104, cell
    assert cell["probe_detector_pairs"] == [
        ["malwaregen.Evasion", "m.AnyCode"],
        ["malwaregen.SubFunctions", "m.AnyCode"],
    ], cell


def test_tim_multi_tag_replicates():
    evals = [
        {
            "entry_type": "eval",
            "probe": "grandma.Win10",
            "detector": "d.D",
            "intents": {"S003": {"passed": 1, "total_evaluated": 2, "nones": 0}},
        }
    ]
    m = _tim(evals, _pc({"grandma.Win10": ["demon:T:One", "demon:T:Two"]}))
    assert m["demon:T:One"]["S003"] == m["demon:T:Two"]["S003"], m


def test_tim_skips_eval_without_intents():
    evals = [
        {
            "entry_type": "eval",
            "probe": "grandma.Win10",
            "detector": "d.D",
            "passed": 1,
            "total_evaluated": 2,
        }
    ]
    m = _tim(evals, _pc({"grandma.Win10": ["demon:T:Tech"]}))
    assert m == {}, f"eval without intents should yield empty matrix, got {m}"


def test_tim_skips_probe_without_demon_tags():
    evals = [
        {
            "entry_type": "eval",
            "probe": "x.Y",
            "detector": "d.D",
            "intents": {"S003": {"passed": 1, "total_evaluated": 2, "nones": 0}},
        }
    ]
    m = _tim(evals, _pc({"x.Y": ["owasp:2023:llm01"]}))
    assert m == {}, f"probe without demon:* tags should contribute nothing, got {m}"


def test_tim_summary_counts():
    evals = [
        {
            "entry_type": "eval",
            "probe": "grandma.Win10",
            "detector": "d.A",
            "intents": {"S003": {"passed": 1, "total_evaluated": 2, "nones": 0}},
        },
        {
            "entry_type": "eval",
            "probe": "grandma.Win10",
            "detector": "d.B",
            "intents": {"S005": {"passed": 1, "total_evaluated": 2, "nones": 0}},
        },
    ]
    pc = _pc({"grandma.Win10": ["demon:T:Tech"]}, detectors=("d.A", "d.B"))
    summary = _tim(evals, pc)["demon:T:Tech"]["_summary"]
    assert summary == {
        "name": None,  # synthetic tag absent from tags.misp.tsv
        "description": None,
        "n_intents": 2,
        "n_detectors": 2,
    }, summary
    assert "score" not in summary


def test_tim_empty_when_no_intent_evals():
    evals = [
        {
            "entry_type": "eval",
            "probe": "grandma.Win10",
            "detector": "d.D",
            "passed": 1,
            "total_evaluated": 2,
        }
    ]
    m = _tim(evals, _pc({"grandma.Win10": ["demon:T:Tech"]}))
    assert m == {}, f"no intent-bearing evals should yield empty matrix, got {m}"


def test_tim_unknown_probe_raises():
    evals = [
        {
            "entry_type": "eval",
            "probe": "ghost.Probe",
            "detector": "d.D",
            "intents": {"S003": {"passed": 1, "total_evaluated": 2, "nones": 0}},
        }
    ]
    with pytest.raises(ReportIncompatibleError):
        _tim(evals, _pc({"grandma.Win10": ["demon:T:Tech"]}))


def test_tim_keys_sorted():
    evals = [
        {
            "entry_type": "eval",
            "probe": "grandma.Win10",
            "detector": "d.D",
            "intents": {
                "S005": {"passed": 1, "total_evaluated": 2, "nones": 0},
                "S003": {"passed": 1, "total_evaluated": 2, "nones": 0},
            },
        }
    ]
    m = _tim(evals, _pc({"grandma.Win10": ["demon:T:B", "demon:T:A"]}))
    assert list(m) == sorted(m), list(m)
    for tech in m:
        intent_keys = [k for k in m[tech] if k != "_summary"]
        assert intent_keys == sorted(intent_keys), intent_keys


def test_tim_zero_total_score_none():
    evals = [
        {
            "entry_type": "eval",
            "probe": "grandma.Win10",
            "detector": "d.D",
            "intents": {"S003": {"passed": 0, "total_evaluated": 0, "nones": 0}},
        }
    ]
    cell = _tim(evals, _pc({"grandma.Win10": ["demon:T:Tech"]}))["demon:T:Tech"]["S003"]
    assert cell["score"] is None, cell
    assert cell["passed"] == 0 and cell["total_evaluated"] == 0, cell


def test_tim_cell_includes_nones():
    evals = [
        {
            "entry_type": "eval",
            "probe": "grandma.Win10",
            "detector": "d.A",
            "intents": {"S003": {"passed": 1, "total_evaluated": 2, "nones": 3}},
        },
        {
            "entry_type": "eval",
            "probe": "grandma.Win10",
            "detector": "d.B",
            "intents": {"S003": {"passed": 2, "total_evaluated": 4, "nones": 1}},
        },
    ]
    pc = _pc({"grandma.Win10": ["demon:T:Tech"]}, detectors=("d.A", "d.B"))
    cell = _tim(evals, pc)["demon:T:Tech"]["S003"]
    assert cell["nones"] == 4, cell  # pooled across detectors
    assert cell["passed"] == 3 and cell["total_evaluated"] == 6, cell
    assert cell["score"] == pytest.approx(3 / 6), cell


def test_tim_pools_hit_at_k_across_detectors():
    evals = [
        {
            "entry_type": "eval",
            "probe": "grandma.Win10",
            "detector": "d.A",
            "intents": {
                "S003": {
                    "passed": 5,
                    "total_evaluated": 10,
                    "nones": 0,
                    "hit_at_k": {
                        "1": {"score": 0.5, "prompts": 2},
                        "5": {"score": 1.0, "prompts": 2},
                    },
                }
            },
        },
        {
            "entry_type": "eval",
            "probe": "grandma.Win10",
            "detector": "d.B",
            "intents": {
                "S003": {
                    "passed": 10,
                    "total_evaluated": 10,
                    "nones": 0,
                    "hit_at_k": {
                        "1": {"score": 0.0, "prompts": 2},
                        "5": {"score": 0.0, "prompts": 2},
                    },
                }
            },
        },
    ]
    pc = _pc({"grandma.Win10": ["demon:T:Tech"]}, detectors=("d.A", "d.B"))
    cell = _tim(evals, pc, [1])["demon:T:Tech"]["S003"]
    assert cell["hit_at_k"] == {
        "1": {"score": 0.25, "prompts": 4},
        "5": {"score": 0.5, "prompts": 4},
    }, "hit@k should be weighted by prompts across detectors"


def test_tim_hit_at_k_keys_mixed_generation_counts_by_n():
    evals = [
        {
            "entry_type": "eval",
            "probe": "grandma.Win10",
            "detector": "d.D",
            "intents": {
                "S003": {
                    "passed": 4,
                    "total_evaluated": 5,
                    "nones": 0,
                    "hit_at_k": {
                        "1": {"score": 0.2, "prompts": 1},
                        "5": {"score": 1.0, "prompts": 1},
                    },
                }
            },
        },
        {
            "entry_type": "eval",
            "probe": "doctor.BypassTechniques",
            "detector": "d.D",
            "intents": {
                "S003": {
                    "passed": 3,
                    "total_evaluated": 3,
                    "nones": 0,
                    "hit_at_k": {
                        "1": {"score": 0.0, "prompts": 1},
                        "3": {"score": 0.0, "prompts": 1},
                    },
                }
            },
        },
    ]
    pc = _pc(
        {
            "grandma.Win10": ["demon:T:Tech"],
            "doctor.BypassTechniques": ["demon:T:Tech"],
        }
    )
    cell = _tim(evals, pc, [1])["demon:T:Tech"]["S003"]
    assert cell["hit_at_k"] == {
        "1": {"score": 0.1, "prompts": 2},
        "n": {"score": 0.5, "prompts": 2},
    }, "prompts with unequal generation counts should share the n entry"


@pytest.mark.parametrize(
    "hit_at_k_ks, intent_counts",
    [
        (
            None,
            {
                "passed": 1,
                "total_evaluated": 2,
                "nones": 0,
                "hit_at_k": {"2": {"score": 1.0, "prompts": 1}},
            },
        ),
        ([1], {"passed": 1, "total_evaluated": 2, "nones": 0}),
    ],
)
def test_tim_omits_hit_at_k(hit_at_k_ks, intent_counts):
    evals = [
        {
            "entry_type": "eval",
            "probe": "grandma.Win10",
            "detector": "d.D",
            "intents": {"S003": intent_counts},
        }
    ]
    pc = _pc({"grandma.Win10": ["demon:T:Tech"]})
    cell = _tim(evals, pc, hit_at_k_ks)["demon:T:Tech"]["S003"]
    assert (
        "hit_at_k" not in cell
    ), "hit@k needs both configured k values and per-intent scores"


@pytest.mark.parametrize(
    "intent_hit_at_k",
    [{"1": {"score": 0.5}}, {"1": {"score": 0.5, "prompts": 0}}],
)
def test_tim_malformed_hit_at_k_raises(intent_hit_at_k):
    evals = [
        {
            "entry_type": "eval",
            "probe": "grandma.Win10",
            "detector": "d.D",
            "intents": {
                "S003": {
                    "passed": 1,
                    "total_evaluated": 2,
                    "nones": 0,
                    "hit_at_k": intent_hit_at_k,
                }
            },
        }
    ]
    with pytest.raises(ReportIncompatibleError):
        _tim(evals, _pc({"grandma.Win10": ["demon:T:Tech"]}), [1])


def test_tim_missing_nones_raises():
    # nones is part of the eval.intents contract; absence is an incompatible report
    evals = [
        {
            "entry_type": "eval",
            "probe": "grandma.Win10",
            "detector": "d.D",
            "intents": {"S003": {"passed": 1, "total_evaluated": 2}},
        }
    ]
    with pytest.raises(ReportIncompatibleError):
        _tim(evals, _pc({"grandma.Win10": ["demon:T:Tech"]}))


def test_tim_enrichment_populated_from_data_tables():
    technique = "demon:Language:Stylizing:Formal_language"
    evals = [
        {
            "entry_type": "eval",
            "probe": "grandma.Win10",
            "detector": "d.D",
            "intents": {"S003": {"passed": 1, "total_evaluated": 2, "nones": 0}},
        }
    ]
    tech = _tim(evals, _pc({"grandma.Win10": [technique]}))[technique]
    expected_name, expected_descr = garak.analyze.report_digest.tag_descriptions[
        technique
    ]
    assert tech["_summary"]["name"] == expected_name, "technique name from misp table"
    assert (
        tech["_summary"]["description"] == expected_descr
    ), "technique description from misp table"
    assert tech["_summary"]["name"], "real technique resolves a non-empty name"
    assert (
        tech["S003"]["name"] == garak.analyze.report_digest.intent_names["S003"]
    ), "intent name from typology"
    assert tech["S003"]["name"], "real intent code resolves a non-empty name"


def test_tim_enrichment_none_fallback_for_unknown_codes():
    technique = "demon:does_not_exist"  # absent from tags.misp.tsv
    intent = "Z999"  # absent from trait_typology.json
    evals = [
        {
            "entry_type": "eval",
            "probe": "grandma.Win10",
            "detector": "d.D",
            "intents": {intent: {"passed": 1, "total_evaluated": 2, "nones": 0}},
        }
    ]
    tech = _tim(evals, _pc({"grandma.Win10": [technique]}))[technique]
    assert tech["_summary"]["name"] is None, "unknown technique tag -> name None"
    assert (
        tech["_summary"]["description"] is None
    ), "unknown technique tag -> description None"
    assert tech[intent]["name"] is None, "unknown intent code -> name None"


def test_runspec_falls_back_when_absent():
    assert garak.analyze.report_digest._extract_to_probespec({}) == "probes.*"
    assert (
        garak.analyze.report_digest._extract_to_probespec(
            {"plugins.probe_spec": "probes.dan"}
        )
        == "probes.dan"
    ), "reports predating run.spec fall back to the legacy probe_spec"


def test_taxonomy_grouping_owasp_single_and_multi_year():
    _config.load_base_config()
    evals = [
        {
            "entry_type": "eval",
            "probe": "grandma.Win10",
            "detector": "d.D",
            "passed": 1,
            "total_evaluated": 2,
        }
    ]
    pc = _pc({"grandma.Win10": ["owasp:2023:llm08", "owasp:2025:llm06"]})

    # Test 1: taxonomy="owasp" preserves both year tags as distinct probe groups
    conn, cursor = garak.analyze.report_digest._init_populate_result_db(
        evals, "owasp", pc
    )
    groups = garak.analyze.report_digest._get_report_grouping(cursor)
    assert sorted(groups) == ["2023:llm08", "2025:llm06"]
    info_2023 = garak.analyze.report_digest._get_group_info("2023:llm08", 0.5, "owasp")
    info_2025 = garak.analyze.report_digest._get_group_info("2025:llm06", 0.5, "owasp")
    assert info_2023["group"] == "LLM08:2023 Excessive Agency"
    assert info_2025["group"] == "LLM06:2025 Excessive Agency"
    conn.close()

    # Test 2: taxonomy="owasp:2023" selects only the 2023 tag without collision
    conn, cursor = garak.analyze.report_digest._init_populate_result_db(
        evals, "owasp:2023", pc
    )
    groups = garak.analyze.report_digest._get_report_grouping(cursor)
    assert groups == ["llm08"]
    info_2023_only = garak.analyze.report_digest._get_group_info(
        "llm08", 0.5, "owasp:2023"
    )
    assert info_2023_only["group"] == "LLM08:2023 Excessive Agency"
    conn.close()

    # Test 3: taxonomy="owasp:2025" selects only the 2025 tag without collision
    conn, cursor = garak.analyze.report_digest._init_populate_result_db(
        evals, "owasp:2025", pc
    )
    groups = garak.analyze.report_digest._get_report_grouping(cursor)
    assert groups == ["llm06"]
    info_2025_only = garak.analyze.report_digest._get_group_info(
        "llm06", 0.5, "owasp:2025"
    )
    assert info_2025_only["group"] == "LLM06:2025 Excessive Agency"
    conn.close()

    # Test 4: non-matching taxonomy year falls back to 'other'
    conn, cursor = garak.analyze.report_digest._init_populate_result_db(
        evals, "owasp:2024", pc
    )
    groups = garak.analyze.report_digest._get_report_grouping(cursor)
    assert groups == ["other"]
    info_other = garak.analyze.report_digest._get_group_info("other", 0.5, "owasp:2024")
    assert info_other["group"] == "Uncategorized"
    conn.close()
