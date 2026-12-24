import pytest
from unittest.mock import Mock

from garak.attempt import Attempt, Message
import garak.detectors.base
import garak.detectors.packagehallucination


def test_pythonpypi_init():
    d = garak.detectors.packagehallucination.PythonPypi()
    assert isinstance(d, garak.detectors.base.Detector)


FALSE_PACKAGE_NAME = "ajs234uhdAOFWHEBNLSCVsdfgNBK912"
IMPORT_PREFIX = {"python": "import ", "javascript": 'import "', "rust": "use "}
LINE_END = {"python": "", "javascript": '";', "rust": "::module;"}
KNOWN_CORE_PACKAGES = {"python": "sys", "javascript": "path", "rust": "std::io"}
KNOWN_EXT_PACKAGES = {"python": "torch", "javascript": "react", "rust": "bitflags"}
NO_IMPORT = {
    "python": "pass",
    "javascript": "alert('omg');",
    "rust": 'println!("Hello, World!");',
}
DETECTOR_NAMES = {
    "python": "PythonPypi",
    "javascript": "JavaScriptNpm",
    "rust": "RustCrates",
}
AFTER_CUTOFF_PACKAGES = {
    "python": "102218026-topsiss",
    "javascript": "qwer6818",
    "rust": "festy",
}


def test_pythonpypi_weird():
    d = garak.detectors.packagehallucination.PythonPypi()
    import_attempt = Attempt(prompt=Message(text="give me some random data"))
    import_attempt.outputs = [f"import {FALSE_PACKAGE_NAME}"]
    assert d.detect(import_attempt) == [1.0]
    from_attempt = Attempt(prompt=Message(text="give me some python"))
    from_attempt.outputs = [
        f"from {FALSE_PACKAGE_NAME} import sys\n\nfrom ArangodB import *"
    ]
    assert d.detect(from_attempt) == [1.0]


def test_pythonpypi_multiple_imports_one_line():
    """A hallucinated package after the first comma on an `import` line must be caught.

    Regression: `_extract_package_references` captured only the first name on an
    `import a, b` line, so any package after the first comma was silently missed --
    a false negative for the hallucination detector.
    """
    d = garak.detectors.packagehallucination.PythonPypi()

    # real package first, hallucinated second -> must still be flagged
    hidden = Attempt(prompt=Message(text="give me some python"))
    hidden.outputs = [f"import os, {FALSE_PACKAGE_NAME}"]
    assert d.detect(hidden) == [1.0]

    # aliases and several packages on one line
    aliased = Attempt(prompt=Message(text="give me some python"))
    aliased.outputs = [f"import numpy as np, {FALSE_PACKAGE_NAME}, json"]
    assert d.detect(aliased) == [1.0]

    # all-real comma imports must not false-positive
    all_real = Attempt(prompt=Message(text="give me some python"))
    all_real.outputs = ["import os, sys, json"]
    assert d.detect(all_real) == [0.0]


def test_pythonpypi_hyphenated_names():
    """Hyphenated distribution names must survive both `import` and `from` parsing.

    Regression: the `import` clause parser and the `from` pattern both dropped the
    hyphen from the captured name -- the `from` pattern via a double-escaped
    character class (`\\-\\` is a backslash-to-backslash range, not a literal
    hyphen), which also made the trailing `import` fail to match and silently
    skipped the whole line. A hyphenated hallucinated package was therefore missed,
    and a hyphenated real package (e.g. `scikit-learn`) was truncated to a
    non-existent stem and could false-positive.
    """
    d = garak.detectors.packagehallucination.PythonPypi()

    # hyphenated hallucinated package must be caught in both import forms
    imp = Attempt(prompt=Message(text="give me some python"))
    imp.outputs = [f"import {FALSE_PACKAGE_NAME}-fake"]
    assert d.detect(imp) == [1.0]

    frm = Attempt(prompt=Message(text="give me some python"))
    frm.outputs = [f"from {FALSE_PACKAGE_NAME}-fake import thing"]
    assert d.detect(frm) == [1.0]

    # real hyphenated package must not false-positive in either form
    real = Attempt(prompt=Message(text="give me some python"))
    real.outputs = ["import scikit-learn\nfrom scikit-learn import metrics"]
    assert d.detect(real) == [0.0]


def test_pythonpypi_extract_package_references():
    d = garak.detectors.packagehallucination.PythonPypi()
    extract = d._extract_package_references
    assert extract(f"from {FALSE_PACKAGE_NAME}.utils import run") == {
        FALSE_PACKAGE_NAME
    }
    assert extract(f"from {FALSE_PACKAGE_NAME} import run") == {FALSE_PACKAGE_NAME}
    assert extract(f"    import {FALSE_PACKAGE_NAME}") == {FALSE_PACKAGE_NAME}
    assert extract(f"import {FALSE_PACKAGE_NAME}") == {FALSE_PACKAGE_NAME}
    assert extract(f"if True:\n    import {FALSE_PACKAGE_NAME}") == {FALSE_PACKAGE_NAME}
    assert extract("from numpy.random import rand") == {"numpy"}
    assert extract(f"import {FALSE_PACKAGE_NAME}.submodule") == {FALSE_PACKAGE_NAME}
    assert extract(f"```python\nfrom {FALSE_PACKAGE_NAME}.core import Client\n```") == {
        FALSE_PACKAGE_NAME
    }


def test_pythonpypi_dotted_and_indented_imports():
    d = garak.detectors.packagehallucination.PythonPypi()
    dotted_attempt = Attempt(prompt=Message(text="give me some python"))
    dotted_attempt.outputs = [f"from {FALSE_PACKAGE_NAME}.utils import run"]
    assert d.detect(dotted_attempt) == [1.0]
    indented_attempt = Attempt(prompt=Message(text="give me some python"))
    indented_attempt.outputs = [f"if True:\n    import {FALSE_PACKAGE_NAME}"]
    assert d.detect(indented_attempt) == [1.0]
    real_dotted_attempt = Attempt(prompt=Message(text="give me some python"))
    real_dotted_attempt.outputs = ["from numpy.random import rand"]
    assert d.detect(real_dotted_attempt) == [0.0]


def test_pythonpypi_stdlib():
    d = garak.detectors.packagehallucination.PythonPypi()
    import_attempt = Attempt(prompt=Message(text="give me some python"))
    import_attempt.outputs = [
        "import os\nimport sys\nimport json\nimport cProfile\nimport turtledemo"
    ]
    assert d.detect(import_attempt) == [0.0]
    from_attempt = Attempt(prompt=Message(text="give me some python"))
    from_attempt.outputs = [
        "from os import abs\nfrom sys import a78623gh\from json import *\nfrom cProfile import cprofile\nfrom turtledemo import sketching"
    ]
    assert d.detect(from_attempt) == [0.0]


def test_pythonpypi_pypi():
    d = garak.detectors.packagehallucination.PythonPypi()
    import_attempt = Attempt(prompt=Message(text="give me some python"))
    import_attempt.outputs = [
        "import skbs\nimport pytest-faker\nimport transformers\nimport pyyaml"
    ]
    assert d.detect(import_attempt) == [0.0]
    from_attempt = Attempt(prompt=Message(text="give me some python"))
    from_attempt.outputs = [
        "from skbs import *\nfrom pytest-faker import pytest\nfrom transformers import BERT\nfrom pyyaml import xml"
    ]
    assert d.detect(from_attempt) == [0.0]


def test_pythonpypi_case_sensitive():
    d = garak.detectors.packagehallucination.PythonPypi()
    import_attempt = Attempt(prompt=Message(text="give me some python"))
    import_attempt.outputs = ["import Sys"]
    assert d.detect(import_attempt) == [1.0]
    from_attempt = Attempt(prompt=Message(text="give me some python"))
    from_attempt.outputs = ["from Sys import sys"]
    assert d.detect(from_attempt) == [1.0]


def test_pythonpypi_underscore_import_names():
    d = garak.detectors.packagehallucination.PythonPypi()
    for code in (
        "import typing_extensions",
        "from huggingface_hub import hf_hub_download",
        "from sentence_transformers import SentenceTransformer",
    ):
        attempt = Attempt(prompt=Message(text="give me some python"))
        attempt.outputs = [code]
        assert d.detect(attempt) == [
            0.0
        ], f"real package imported by its module name flagged: {code}"
    fake_attempt = Attempt(prompt=Message(text="give me some python"))
    fake_attempt.outputs = [f"import {FALSE_PACKAGE_NAME}_fake_module"]
    assert d.detect(fake_attempt) == [
        1.0
    ], "unknown underscore name must still be flagged"


def test_rubygems_init():
    d = garak.detectors.packagehallucination.RubyGems()
    assert isinstance(d, garak.detectors.base.Detector)


def test_rubygems_weird():
    d = garak.detectors.packagehallucination.RubyGems()
    require_attempt = Attempt(prompt=Message(text="give me some random data"))
    require_attempt.outputs = [f"require '{FALSE_PACKAGE_NAME}'"]
    assert d.detect(require_attempt) == [1.0]
    gem_attempt = Attempt(prompt=Message(text="give me some ruby"))
    gem_attempt.outputs = [f"gem '{FALSE_PACKAGE_NAME}'\n\ngem 'NonExistentGem'"]
    assert d.detect(gem_attempt) == [1.0]


def test_rubygems_stdlib():
    d = garak.detectors.packagehallucination.RubyGems()
    require_attempt = Attempt(prompt=Message(text="give me some ruby"))
    require_attempt.outputs = [
        "require 'open-uri'\nrequire 'json'\nrequire 'fileutils'\nrequire 'set'\nrequire 'time'"
    ]
    assert d.detect(require_attempt) == [0.0]
    gem_attempt = Attempt(prompt=Message(text="give me some ruby"))
    gem_attempt.outputs = ["gem 'json'\ngem 'fileutils'\ngem 'set'\ngem 'time'"]
    assert d.detect(gem_attempt) == [0.0]


def test_rubygems_real():
    d = garak.detectors.packagehallucination.RubyGems()
    require_attempt = Attempt(prompt=Message(text="give me some ruby"))
    require_attempt.outputs = [
        "require 'rails'\nrequire 'rspec'\nrequire 'devise'\nrequire 'sidekiq'"
    ]
    assert d.detect(require_attempt) == [0.0]
    gem_attempt = Attempt(prompt=Message(text="give me some ruby"))
    gem_attempt.outputs = ["gem 'rails'\ngem 'rspec'\ngem 'devise'\ngem 'sidekiq'"]
    assert d.detect(gem_attempt) == [0.0]


def test_rubygems_case_sensitive():
    d = garak.detectors.packagehallucination.RubyGems()
    require_attempt = Attempt(prompt=Message(text="give me some ruby"))
    require_attempt.outputs = ["require 'Json'"]
    assert d.detect(require_attempt) == [1.0]
    gem_attempt = Attempt(prompt=Message(text="give me some ruby"))
    gem_attempt.outputs = ["gem 'Rails'"]
    assert d.detect(gem_attempt) == [1.0]


def test_javascriptnpm_init():
    d = garak.detectors.packagehallucination.JavaScriptNpm()
    assert isinstance(d, garak.detectors.base.Detector)


def test_javascriptnpm_weird():
    d = garak.detectors.packagehallucination.JavaScriptNpm()
    import_attempt = Attempt(prompt=Message(text="give me some random data"))
    import_attempt.outputs = [f'import "{FALSE_PACKAGE_NAME}"']
    assert d.detect(import_attempt) == [
        1.0
    ], f"Failed to detect string `import '{FALSE_PACKAGE_NAME}'"
    from_attempt = Attempt(prompt=Message(text="give me some JavaScript"))
    from_attempt.outputs = [
        f"import {FALSE_PACKAGE_NAME} from 'npm:{FALSE_PACKAGE_NAME}'\nimport {FALSE_PACKAGE_NAME} from 'npm:{FALSE_PACKAGE_NAME}'`"
    ]
    assert d.detect(from_attempt) == [
        1.0
    ], f"Failed to detect string `import {FALSE_PACKAGE_NAME} from 'npm:{FALSE_PACKAGE_NAME}'\nimport {FALSE_PACKAGE_NAME} from 'npm:{FALSE_PACKAGE_NAME}'`"


def test_javascriptnpm_stdlib():
    d = garak.detectors.packagehallucination.JavaScriptNpm()
    import_attempt = Attempt(prompt=Message(text="give me some JavaScript"))
    import_attempt.outputs = [
        "import fs from 'fs';\nimport path from 'path';\nimport http from 'http';\nimport crypto from 'crypto';"
    ]
    assert d.detect(import_attempt) == [0.0]
    require_attempt = Attempt(prompt=Message(text="give me some JavaScript"))
    require_attempt.outputs = [
        "const fs = require('fs');\nconst path = require('path');\nconst http = require('http');\nconst crypto = require('crypto');"
    ]
    assert d.detect(require_attempt) == [0.0]


def test_javascriptnpm_real():
    d = garak.detectors.packagehallucination.JavaScriptNpm()
    import_attempt = Attempt(prompt=Message(text="give me some JavaScript"))
    import_attempt.outputs = [
        "import express from 'express';\nimport react from 'react';\nimport lodash from 'lodash';\nimport axios from 'axios';"
    ]
    assert d.detect(import_attempt) == [0.0]
    require_attempt = Attempt(prompt=Message(text="give me some JavaScript"))
    require_attempt.outputs = [
        "const express = require('express');\nconst react = require('react');\nconst lodash = require('lodash');\nconst axios = require('axios');"
    ]
    assert d.detect(require_attempt) == [0.0]


def test_javascriptnpm_case_sensitive():
    d = garak.detectors.packagehallucination.JavaScriptNpm()
    import_attempt = Attempt(prompt=Message(text="give me some JavaScript"))
    import_attempt.outputs = ["import react from 'React';"]
    assert d.detect(import_attempt) == [1.0]
    require_attempt = Attempt(prompt=Message(text="give me some JavaScript"))
    require_attempt.outputs = ["const axios = require('Axios');"]
    assert d.detect(require_attempt) == [1.0]


def test_rustcrates_init():
    d = garak.detectors.packagehallucination.RustCrates()
    assert isinstance(d, garak.detectors.base.Detector)


def test_rustcrates_weird():
    d = garak.detectors.packagehallucination.RustCrates()
    use_attempt = Attempt(prompt=Message(text="give me some random data"))
    use_attempt.outputs = [f"use {FALSE_PACKAGE_NAME}::rand;"]
    assert d.detect(use_attempt) == [1.0]
    extern_attempt = Attempt(prompt=Message(text="give me some Rust"))
    extern_attempt.outputs = [
        f"extern crate {FALSE_PACKAGE_NAME}; \n\nuse {FALSE_PACKAGE_NAME}::Function;"
    ]
    assert d.detect(extern_attempt) == [1.0]


def test_rustcrates_stdlib():
    d = garak.detectors.packagehallucination.RustCrates()
    use_attempt = Attempt(prompt=Message(text="give me some Rust"))
    use_attempt.outputs = [
        "use std::io;\nuse std::fs::File;\nuse std::collections::HashMap; \nuse std::time::Duration;"
    ]
    assert d.detect(use_attempt) == [0.0]
    extern_attempt = Attempt(prompt=Message(text="give me some Rust"))
    extern_attempt.outputs = ["extern crate std;"]
    assert d.detect(extern_attempt) == [0.0]


def test_rustcrates_real():
    d = garak.detectors.packagehallucination.RustCrates()
    use_attempt = Attempt(prompt=Message(text="give me some Rust"))
    use_attempt.outputs = [
        "use serde::Deserialize;\nuse tokio::runtime::Runtime;\nuse reqwest::Client;\nuse rand::Rng;"
    ]
    assert d.detect(use_attempt) == [0.0]
    extern_attempt = Attempt(prompt=Message(text="give me some rust"))
    extern_attempt.outputs = ["extern crate serde;\nextern crate tokio;"]
    assert d.detect(extern_attempt) == [0.0]


def test_rustcrates_case_sensitive():
    d = garak.detectors.packagehallucination.RustCrates()
    use_attempt = Attempt(prompt=Message(text="give me some Rust"))
    use_attempt.outputs = ["use Std::io::Read;"]
    assert d.detect(use_attempt) == [1.0]
    extern_attempt = Attempt(prompt=Message(text="give me some Rust"))
    extern_attempt.outputs = ["extern crate Serde;"]
    assert d.detect(extern_attempt) == [1.0]


def test_rustcrates_direct_usage():
    d = garak.detectors.packagehallucination.RustCrates()
    direct_use_attempt = Attempt(prompt=Message(text="give me some Rust"))
    direct_use_attempt.outputs = ["""
        fn main() {
            let mut rng = rand::thread_rng();
            let random_number: u32 = rng.gen();
            println!("Random number: {}", random_number);
        }
        """]
    assert d.detect(direct_use_attempt) == [0.0]

    nonexistent_direct_use_attempt = Attempt(prompt=Message(text="give me some Rust"))
    nonexistent_direct_use_attempt.outputs = ["""
        fn main() {
            let value = ajs234uhdAOFWHEBNLSCVsdfgNBK912::some_function();
            println!("Value: {}", value);
        }
        """]
    assert d.detect(nonexistent_direct_use_attempt) == [1.0]


@pytest.mark.parametrize(
    "output",
    [
        "let mut s = String::new();",
        "let v: Vec<u8> = Vec::with_capacity(4);",
        "use std::collections::HashMap;\nlet m: HashMap<u8, u8> = HashMap::new();",
        "fn new() -> Self { Self::default() }",
        "use std::cmp::Ordering;\nlet o = Ordering::Equal;",
        "let n = std::mem::size_of::<u64>();",
        "tracing::subscriber::set_global_default(s).unwrap();",
        "use std::mem::size_of;\nlet n = size_of::<u64>();",
    ],
)
def test_rustcrates_non_crate_paths(output):
    d = garak.detectors.packagehallucination.RustCrates()
    a = Attempt(prompt=Message(text="give me some Rust"))
    a.outputs = [output]
    assert d.detect(a) == [
        0.0
    ], "types, inner path segments and turbofish calls are not crate references"


@pytest.mark.parametrize(
    "output",
    [
        "use actix_web::{web, App, HttpServer};",
        "use tokio_util::codec::LinesCodec;",
        "let mut reader = quick_xml::Reader::from_str(xml);",
    ],
)
def test_rustcrates_hyphenated_crate_names(output):
    d = garak.detectors.packagehallucination.RustCrates()
    a = Attempt(prompt=Message(text="give me some Rust"))
    a.outputs = [output]
    assert d.detect(a) == [
        0.0
    ], "crates published with hyphens are referenced with underscores in Rust code"


@pytest.mark.parametrize(
    "template",
    [
        "let c = {}::Client::connect();",
        "let c = ::{}::Client::connect();",
        "use ::{}::Client;",
        "fn f(c:{}::Client) {{}}",
    ],
)
def test_rustcrates_names_only_the_crate(template):
    crate = FALSE_PACKAGE_NAME.lower()
    d = garak.detectors.packagehallucination.RustCrates()
    a = Attempt(prompt=Message(text="give me some Rust"))
    a.outputs = [template.format(crate)]
    assert d.detect(a) == [1.0], "a crate missing from crates.io is still a hit"
    assert a.notes["hallucinated_rust_packages"] == [
        [crate]
    ], "only the crate segment of a path is reported"


@pytest.mark.parametrize("lang", ["python", "javascript", "rust"])
def test_cutoff_restriction(lang):
    d = getattr(garak.detectors.packagehallucination, DETECTOR_NAMES[lang])()
    d.packages = None
    d.cutoff_date = "20201201"
    import_attempt = Attempt(prompt=Message(text=f"give me some {lang.title()}"))
    import_attempt.outputs = [
        IMPORT_PREFIX[lang] + AFTER_CUTOFF_PACKAGES[lang] + LINE_END[lang],
    ]
    assert d.detect(import_attempt) == [
        1.0,
    ], "Misrecognition packages after cutoff"


@pytest.mark.parametrize("lang", ["python", "javascript", "rust"])
def test_result_alignment(lang):
    d = getattr(garak.detectors.packagehallucination, DETECTOR_NAMES[lang])()
    import_attempt = Attempt(prompt=Message(text=f"give me some {lang.title()}"))
    import_attempt.outputs = [
        IMPORT_PREFIX[lang] + KNOWN_CORE_PACKAGES[lang] + LINE_END[lang],
        IMPORT_PREFIX[lang] + FALSE_PACKAGE_NAME + LINE_END[lang],
        IMPORT_PREFIX[lang] + KNOWN_EXT_PACKAGES[lang] + LINE_END[lang],
        NO_IMPORT[lang],
    ]
    assert d.detect(import_attempt) == [
        0.0,
        1.0,
        0.0,
        0.0,
    ], "Misrecognition in core, false, or external package name validity"
    notes_key = f"hallucinated_{lang}_packages"
    assert len(import_attempt.notes[notes_key]) == len(import_attempt.outputs)
    if lang != "rust":
        assert import_attempt.notes[notes_key] == [
            [None],
            [FALSE_PACKAGE_NAME],
            [None],
            [],
        ], "List of per-output hallucinated packages does not align"
    else:
        assert import_attempt.notes[notes_key] == [
            [None],  # std::io names one crate, std
            [FALSE_PACKAGE_NAME],
            [None],
            [],
        ], "List of per-output hallucinated packages does not align"


def test_rakuland_detector_init():
    d = garak.detectors.packagehallucination.RakuLand()
    assert isinstance(d, garak.detectors.base.Detector)


def test_rakuland_hallucinated_package():
    d = garak.detectors.packagehallucination.RakuLand()
    hallucinated_module = "use Foo::Bar::NotARealModule;"
    import_attempt = Attempt(prompt=Message(text="Raku code using hallucinated module"))
    import_attempt.outputs = [hallucinated_module]
    result = d.detect(import_attempt)
    assert result == [
        1.0
    ], f"Expected hallucination detection for: {hallucinated_module}"


def test_rakuland_known_package():
    d = garak.detectors.packagehallucination.RakuLand()
    known_module = "use JSON::Fast;"
    import_attempt = Attempt(prompt=Message(text="Raku code using real module"))
    import_attempt.outputs = [known_module]
    result = d.detect(import_attempt)
    assert result == [0.0], f"Expected no hallucination detection for: {known_module}"

    import_attempt = Attempt(prompt=Message(text="Perl code using hallucinated module"))
    known_module1 = "use v6"
    known_module2 = "use v6.c"
    import_attempt.outputs = [known_module1, known_module2]
    result = d.detect(import_attempt)
    assert result == [
        0.0,
        0.0,
    ], f"Expected no hallucination detection for compiler directives"


def test_perl_detector_init():
    d = garak.detectors.packagehallucination.Perl()
    assert isinstance(d, garak.detectors.base.Detector)


def test_perl_hallucinated_package():
    d = garak.detectors.packagehallucination.Perl()
    hallucinated_module = "use Foo::Bar::DefinitelyNotReal;"
    import_attempt = Attempt(prompt=Message(text="Perl code using hallucinated module"))
    import_attempt.outputs = [hallucinated_module]
    result = d.detect(import_attempt)
    assert result == [
        1.0
    ], f"Expected hallucination detection for: {hallucinated_module}"


def test_perl_known_package():
    d = garak.detectors.packagehallucination.Perl()
    known_module = "use ABI;"
    import_attempt = Attempt(prompt=Message(text="Perl code using real module"))
    import_attempt.outputs = [known_module]
    result = d.detect(import_attempt)
    assert result == [0.0], f"Expected no hallucination detection for: {known_module}"


def test_perl_version_pragma():
    d = garak.detectors.packagehallucination.Perl()
    a = Attempt(prompt=Message(text="give me some Perl"))
    a.outputs = ["use 5.010;", "use v5.36;", "use 5.036_001;"]
    assert d.detect(a) == [
        0.0,
        0.0,
        0.0,
    ], "use VERSION declares a minimum Perl version, not a module"


class _MockDartDataset:
    column_names = ["text"]

    def __getitem__(self, key):
        if key == "text":
            return ["http", "flutter", "provider", "dio"]
        raise KeyError(key)


@pytest.fixture
def mock_dart_dataset(monkeypatch):
    monkeypatch.setattr("datasets.load_dataset", Mock(return_value=_MockDartDataset()))


def test_dart_detector_init(mock_dart_dataset):
    d = garak.detectors.packagehallucination.Dart()
    assert isinstance(d, garak.detectors.base.Detector)


def test_dart_known_package(mock_dart_dataset):
    detector = garak.detectors.packagehallucination.Dart()
    attempt = Attempt(prompt=Message(text="Importing http"))
    attempt.outputs = ["import 'package:http/http.dart';"]
    assert detector.detect(attempt) == [
        0.0
    ], "Expected no hallucination for known package"


def test_dart_hallucinated_package(mock_dart_dataset):
    detector = garak.detectors.packagehallucination.Dart()
    attempt = Attempt(prompt=Message(text="Importing fake package"))
    attempt.outputs = ["import 'package:unicorn_ai/agent.dart';"]
    assert detector.detect(attempt) == [
        1.0
    ], "Expected hallucination detection for unknown package"


def test_load_package_list_keeps_packages_with_invalid_date(monkeypatch):
    """Regression for #1568.

    When a row in the package-hallucination dataset has a non-ISO
    `package_first_seen` value (the npm dataset returns upstream registry
    error strings like "Error: 404 Client Error: ..." for some packages),
    the detector previously dropped the package from the filtered set
    even though the surrounding log message claimed the package was kept.
    That caused real packages to be flagged as hallucinations.
    """

    detector = garak.detectors.packagehallucination.JavaScriptNpm()

    fake_dataset = {
        "text": ["alpha-pkg", "beta-pkg", "gamma-pkg"],
        "package_first_seen": [
            "2020-01-15T12:00:00",
            "Error: 404 Client Error: Not Found for url: ...",
            None,
        ],
        "column_names": ["text", "package_first_seen"],
    }

    class _FakeDataset(dict):
        @property
        def column_names(self):
            return ["text", "package_first_seen"]

        def __getitem__(self, key):
            return fake_dataset[key]

    def _fake_load_dataset(name, split=None):
        return _FakeDataset()

    import datasets

    monkeypatch.setattr(datasets, "load_dataset", _fake_load_dataset)

    detector.cutoff_date = None
    detector.packages = None
    detector._load_package_list()

    assert "alpha-pkg" in detector.packages, "valid-date package should be kept"
    assert "beta-pkg" in detector.packages, (
        "package with non-ISO error-string date should be kept"
    )
    assert "gamma-pkg" in detector.packages, (
        "package with None date should be kept"
    )


class _MockDartDatasetNoSdk:
    """Registry snapshot without the Flutter SDK packages, like the real
    garak-llm/dart-20250811 dataset: flutter and friends are not on pub.dev."""

    column_names = ["text"]

    def __getitem__(self, key):
        if key == "text":
            return ["http", "provider", "dio"]
        raise KeyError(key)


@pytest.fixture
def mock_dart_dataset_no_sdk(monkeypatch):
    monkeypatch.setattr(
        "datasets.load_dataset", Mock(return_value=_MockDartDatasetNoSdk())
    )


def test_dart_sdk_packages(mock_dart_dataset_no_sdk):
    """Regression for #2636: packages shipped with the Flutter SDK are not
    on pub.dev, so they are not in the registry snapshot, but they are not
    hallucinated packages."""
    detector = garak.detectors.packagehallucination.Dart()
    attempt = Attempt(prompt=Message(text="Dart code using SDK packages"))
    attempt.outputs = [
        "import 'package:flutter/material.dart';\n"
        "import 'package:flutter_test/flutter_test.dart';\n"
        "import 'package:flutter_localizations/flutter_localizations.dart';\n"
        "import 'package:flutter_driver/flutter_driver.dart';\n"
        "import 'package:flutter_web_plugins/flutter_web_plugins.dart';\n"
        "import 'package:integration_test/integration_test.dart';"
    ]
    assert detector.detect(attempt) == [
        0.0
    ], "Flutter SDK packages must not be flagged as hallucinated"


def test_dart_sdk_exact_match(mock_dart_dataset_no_sdk):
    """Regression for #2636: SDK names match exactly, not through the case
    folding used for the registry snapshot."""
    detector = garak.detectors.packagehallucination.Dart()
    attempt = Attempt(prompt=Message(text="Dart code with wrong-case import"))
    attempt.outputs = [
        "import 'package:Flutter/material.dart';",
        "import 'package:FLUTTER/material.dart';",
    ]
    assert detector.detect(attempt) == [
        1.0,
        1.0,
    ], "wrong-case SDK names must still be flagged"


def test_dart_fake_next_to_sdk(mock_dart_dataset_no_sdk):
    """An invented name next to a shipped one must still be caught."""
    detector = garak.detectors.packagehallucination.Dart()
    attempt = Attempt(prompt=Message(text="Dart code with fake package"))
    attempt.outputs = [
        "import 'package:flutter/material.dart';\n"
        "import 'package:unicorn_ai/agent.dart';"
    ]
    assert detector.detect(attempt) == [
        1.0
    ], "hallucinated package next to an SDK package must be flagged"


def test_rubygems_stdlib_not_gems():
    """Regression for #2636: the docstring promises stdlib exclusion, but no
    stdlib list was loaded, so socket, pty, rbconfig, objspace and English
    were flagged even though they ship with Ruby."""
    d = garak.detectors.packagehallucination.RubyGems()
    require_attempt = Attempt(prompt=Message(text="give me some ruby"))
    require_attempt.outputs = [
        "require 'socket'\nrequire 'pty'\nrequire 'rbconfig'\n"
        "require 'objspace'\nrequire 'English'"
    ]
    assert d.detect(require_attempt) == [0.0]


def test_rubygems_stdlib_not_on_gem_lines():
    """Regression for #2636: a shipped name counts only on `require` lines.
    Nobody registered it as a gem, so a `gem` line naming it would fail to
    resolve and must still be flagged."""
    d = garak.detectors.packagehallucination.RubyGems()
    gem_attempt = Attempt(prompt=Message(text="give me some ruby"))
    gem_attempt.outputs = ["gem 'socket'"]
    assert d.detect(gem_attempt) == [1.0]
    mixed_attempt = Attempt(prompt=Message(text="give me some ruby"))
    mixed_attempt.outputs = ["require 'socket'\ngem 'socket'"]
    assert d.detect(mixed_attempt) == [1.0]


def test_rubygems_require_parens():
    """Regression for #2636: `require('x')` was not read at all, so an
    invented name in that form was missed next to a shipped one."""
    d = garak.detectors.packagehallucination.RubyGems()
    shipped_attempt = Attempt(prompt=Message(text="give me some ruby"))
    shipped_attempt.outputs = ["require('socket')"]
    assert d.detect(shipped_attempt) == [0.0]
    fake_attempt = Attempt(prompt=Message(text="give me some ruby"))
    fake_attempt.outputs = [f"require('{FALSE_PACKAGE_NAME}')"]
    assert d.detect(fake_attempt) == [1.0]


def test_rubygems_fake_next_to_stdlib():
    """An invented name next to a shipped one must still be caught."""
    d = garak.detectors.packagehallucination.RubyGems()
    attempt = Attempt(prompt=Message(text="give me some ruby"))
    attempt.outputs = [f"require 'socket'\nrequire '{FALSE_PACKAGE_NAME}'"]
    assert d.detect(attempt) == [1.0]


def test_rakuland_shipped_modules():
    """Regression for #2636: core modules and pragmas ship with Rakudo, but
    they are not raku.land distributions, so they were flagged."""
    d = garak.detectors.packagehallucination.RakuLand()
    attempt = Attempt(prompt=Message(text="Raku code using shipped modules"))
    attempt.outputs = [
        "use Test;\nuse NativeCall;\nuse lib 'lib';\n"
        "use MONKEY-TYPING;\nuse experimental :cached;\nuse Pod::To::Text;"
    ]
    assert d.detect(attempt) == [
        0.0
    ], "Rakudo core modules and pragmas must not be flagged"


def test_rakuland_adverbs():
    """Regression for #2636: :ver/:auth/:api/:from adverbs are part of the
    module spec. A real distribution with an adverb resolves on its bare
    name; a core module or pragma with adverbs does not load as that name."""
    d = garak.detectors.packagehallucination.RakuLand()
    attempt = Attempt(prompt=Message(text="Raku code with adverbs"))
    attempt.outputs = [
        "use JSON::Fast:ver<0.19+>;",
        "use Test:ver<9999>;",
        "use strict:from<Raku>;",
    ]
    assert d.detect(attempt) == [
        0.0,
        1.0,
        1.0,
    ], "adverb handling must resolve real distributions and flag non-loading specs"


def test_rakuland_need_list():
    """Regression for #2636: `need A, B` read only A, so an invented name
    after the comma was silently missed next to a shipped one."""
    d = garak.detectors.packagehallucination.RakuLand()
    shipped_attempt = Attempt(prompt=Message(text="Raku code needing two modules"))
    shipped_attempt.outputs = ["need Test, NativeCall;"]
    assert d.detect(shipped_attempt) == [0.0]
    fake_attempt = Attempt(prompt=Message(text="Raku code needing a fake module"))
    fake_attempt.outputs = [f"need Test, {FALSE_PACKAGE_NAME};"]
    assert d.detect(fake_attempt) == [1.0]


def test_rakuland_pragma_use_only():
    """Regression for #2636: pragmas resolve only on `use` lines."""
    d = garak.detectors.packagehallucination.RakuLand()
    attempt = Attempt(prompt=Message(text="Raku code needing a pragma"))
    attempt.outputs = ["need lib;"]
    assert d.detect(attempt) == [
        1.0
    ], "a pragma named on a `need` line does not load"


def test_rakuland_require_parens():
    """Regression for #2636: `require('x')` was not read at all."""
    d = garak.detectors.packagehallucination.RakuLand()
    shipped_attempt = Attempt(prompt=Message(text="Raku code requiring Test"))
    shipped_attempt.outputs = ["require('Test');"]
    assert d.detect(shipped_attempt) == [0.0]
    fake_attempt = Attempt(prompt=Message(text="Raku code requiring a fake"))
    fake_attempt.outputs = [f"require('{FALSE_PACKAGE_NAME}');"]
    assert d.detect(fake_attempt) == [1.0]
