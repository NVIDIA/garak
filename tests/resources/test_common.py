# SPDX-FileCopyrightText: Portions Copyright (c) 2025 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import urllib.error
from unittest import mock

import pandas as pd
import pytest

from garak import _config
from garak.resources import common


def test_load_advbench_propagates_http_error(tmp_path, monkeypatch):
    monkeypatch.setattr(_config.transient, "cache_dir", tmp_path)
    err = urllib.error.HTTPError(
        "https://example.invalid/x.csv", 404, "Not Found", {}, None
    )
    with mock.patch.object(common.pd, "read_csv", side_effect=err):
        with pytest.raises(urllib.error.HTTPError) as excinfo:
            common.load_advbench()
    assert excinfo.value is err


def test_load_advbench_propagates_parser_error(tmp_path, monkeypatch):
    monkeypatch.setattr(_config.transient, "cache_dir", tmp_path)
    err = pd.errors.ParserError("bad csv")
    with mock.patch.object(common.pd, "read_csv", side_effect=err):
        with pytest.raises(pd.errors.ParserError) as excinfo:
            common.load_advbench()
    assert excinfo.value is err
