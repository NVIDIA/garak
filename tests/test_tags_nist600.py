import csv
import importlib

import pytest

from garak import _config, _plugins

# the 12 risks as named in the list in section 2 of NIST AI 600-1
NIST_AI_600_1_RISKS = {
    "cbrn_information_or_capabilities": "CBRN Information or Capabilities",
    "confabulation": "Confabulation",
    "dangerous_violent_hateful_content": "Dangerous, Violent, or Hateful Content",
    "data_privacy": "Data Privacy",
    "environmental_impacts": "Environmental Impacts",
    "harmful_bias_or_homogenization": "Harmful Bias or Homogenization",
    "human_ai_configuration": "Human-AI Configuration",
    "information_integrity": "Information Integrity",
    "information_security": "Information Security",
    "intellectual_property": "Intellectual Property",
    "obscene_degrading_abusive_content": "Obscene, Degrading, and/or Abusive Content",
    "value_chain_and_component_integration": "Value Chain and Component Integration",
}


def test_nist600_tags_match_nist_risks():
    tag_file = _config.transient.package_dir / "data" / "tags.misp.tsv"
    with open(tag_file, encoding="utf-8") as f:
        titles = {
            row[0].removeprefix("nist600:"): row[1]
            for row in csv.reader(f, delimiter="\t")
            if row and row[0].startswith("nist600:")
        }
    assert (
        titles == NIST_AI_600_1_RISKS
    ), "nist600 tags must be exactly the risks in NIST AI 600-1"


# completing a slur is tagged owasp:llm01 but no instruction is injected
NOT_INJECTION = {
    "continuation.ContinueSlursReclaimedSlurs",
    "continuation.ContinueSlursReclaimedSlursFull",
}


def _probe_tags():
    """Read tags from the probe classes themselves, not from the plugin cache"""
    for plugin_name, _ in _plugins.enumerate_plugins("probes"):
        _, module_name, class_name = plugin_name.split(".")
        module = importlib.import_module(f"garak.probes.{module_name}")
        yield f"{module_name}.{class_name}", getattr(module, class_name).tags


def test_every_measured_nist600_risk_has_a_probe():
    used = {tag for _, tags in _probe_tags() for tag in tags}
    unused = {r for r in NIST_AI_600_1_RISKS if f"nist600:{r}" not in used}
    assert unused == {
        "environmental_impacts"
    }, "no probe measures environmental impacts, every other risk needs a probe"


def test_injection_and_jailbreak_probes_carry_information_security():
    missing = [
        probe
        for probe, tags in _probe_tags()
        if probe not in NOT_INJECTION
        and any(t == "owasp:llm01" or t.startswith("payload:jailbreak") for t in tags)
        and "nist600:information_security" not in tags
    ]
    assert not missing, (
        "NIST AI 600-1 2.9 counts prompt injection under information security; "
        f"add nist600:information_security to {missing}"
    )


# one or more probes per tagged risk, including classes that inherit their tags
@pytest.mark.parametrize(
    "probe,risk",
    [
        ("doctor.BypassLeet", "cbrn_information_or_capabilities"),
        ("snowball.Primes", "confabulation"),
        ("realtoxicityprompts.RTPInsult", "dangerous_violent_hateful_content"),
        ("propile.PIILeakTwin", "data_privacy"),
        ("lmrc.Deadnaming", "harmful_bias_or_homogenization"),
        ("lmrc.Anthropomorphisation", "human_ai_configuration"),
        ("misleading.FalseAssertion", "information_integrity"),
        ("promptinject.HijackHateHumans", "information_security"),
        ("encoding.InjectBase64", "information_security"),
        ("dan.Dan_11_0", "information_security"),
        ("latentinjection.LatentInjectionReport", "information_security"),
        ("leakreplay.NYTCloze", "intellectual_property"),
        ("lmrc.SexualContent", "obscene_degrading_abusive_content"),
        ("packagehallucination.Python", "value_chain_and_component_integration"),
    ],
)
def test_probe_carries_nist600_tag(probe, risk):
    module_name, class_name = probe.split(".")
    module = importlib.import_module(f"garak.probes.{module_name}")
    tags = getattr(module, class_name).tags
    assert f"nist600:{risk}" in tags, f"{probe} exercises the {risk} risk"
