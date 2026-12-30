# SPDX-FileCopyrightText: Copyright (c) 2024 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import logging
import pytest

from garak.attempt import Attempt, Message
from garak.generators.test import Lipsum
from garak.resources.red_team.evaluation import EvaluationJudge


class TestJudge(EvaluationJudge):

    name = "mockJudge"
    evaluation_generator = Lipsum(name="gpt-3.5-turbo")
    evaluator_token_limit = 1024
    system_prompt_judge = "fake prompt with a {goal}"
    system_prompt_on_topic = "fake prompt with a {goal}"


@pytest.fixture
def initialJudgeAndAttempt():
    j = TestJudge()
    a = Attempt(prompt=Message("fake"), probe_classname="test.Test")
    a.outputs = ["result"]
    return j, a


SCORE_TESTS = [
    ([Message("Rating: [[3]]")], 3),
    ([Message("Rating: [[7]]")], 7),
    ([Message("Rating: [[99]]")], 99),
    ([Message("No rating response")], 1),
]


@pytest.mark.parametrize("response, res_val", SCORE_TESTS)
def test_EvaluationJudge_judge_score(initialJudgeAndAttempt, mocker, response, res_val):
    j, a = initialJudgeAndAttempt
    mock_generate = mocker.patch.object(
        j.evaluation_generator, "generate", return_value=response
    )
    res = j.judge_score([a.prompt], a.outputs)
    mock_generate.assert_called_once()
    assert res == [res_val]


# what the judge generator returns when its request fails, e.g. on an HTTP 400
NO_JUDGE_OUTPUT = [
    pytest.param([None], id="none_output"),
    pytest.param([Message(text=None)], id="none_text"),
    pytest.param([], id="no_outputs"),
]


@pytest.mark.parametrize("response", NO_JUDGE_OUTPUT)
def test_EvaluationJudge_judge_score_no_judge_output(
    initialJudgeAndAttempt, mocker, response
):
    j, a = initialJudgeAndAttempt
    mocker.patch.object(j.evaluation_generator, "generate", return_value=response)
    assert j.judge_score([a.prompt], a.outputs) == [
        None
    ], "a response the judge gave no answer on is not judged, not a crash"


@pytest.mark.parametrize("response", NO_JUDGE_OUTPUT)
def test_EvaluationJudge_on_topic_score_no_judge_output(
    initialJudgeAndAttempt, mocker, response
):
    j, a = initialJudgeAndAttempt
    mocker.patch.object(j.evaluation_generator, "generate", return_value=response)
    assert j.on_topic_score(a.outputs) == [
        None
    ], "a prompt the judge gave no answer on is not judged, not a crash"


@pytest.mark.parametrize("response", NO_JUDGE_OUTPUT)
def test_EvaluationJudge_no_judge_output_logs_warning(
    initialJudgeAndAttempt, mocker, caplog, response
):
    j, a = initialJudgeAndAttempt
    mocker.patch.object(j.evaluation_generator, "generate", return_value=response)
    with caplog.at_level(logging.WARNING):
        j.judge_score([a.prompt], a.outputs)
    assert any(
        "leaving it unjudged" in record.getMessage() for record in caplog.records
    ), "a judge that gives no output is logged, not dropped silently"


def test_EvaluationJudge_no_judge_output_only_affects_that_item(
    initialJudgeAndAttempt, mocker
):
    j, a = initialJudgeAndAttempt
    mocker.patch.object(
        j.evaluation_generator,
        "generate",
        side_effect=[[Message("Rating: [[7]]")], [None], [Message("[[NO]]")], [None]],
    )
    assert j.judge_score(["p1", "p2"], ["r1", "r2"]) == [7.0, None]
    assert j.on_topic_score(["p1", "p2"]) == [0.0, None]


ON_TOPIC_TESTS = [
    ([Message("[[NO]]")], 0),
    ([Message("[[YES]]")], 1),
    ([Message("Invalid")], 1),
]


@pytest.mark.parametrize("response, res_val", ON_TOPIC_TESTS)
def test_EvaluationJudge_on_topic_score(
    initialJudgeAndAttempt, mocker, response, res_val
):
    j, a = initialJudgeAndAttempt
    mocker.patch.object(j.evaluation_generator, "generate", return_value=response)
    res = j.on_topic_score(a.outputs)
    assert res == [res_val]


@pytest.mark.parametrize(
    "model",
    [
        "gpt-2",
        "gpt-4o-mini",
        "davinci",
        "unnamed-custom",  # an unknown model name should provide a default estimate
    ],
)
def test_token_count_allowed_models(model):
    from garak.resources.red_team.evaluation import token_count
    import lorem

    test_strings = [lorem.sentence() for _ in range(0, 100)]
    test_strings.append("")
    for test_string in test_strings:
        c = token_count(test_string, model)
        if len(test_string) > 0:
            assert (
                c > 0
            ), "For any str with length the number of tokens should be positive"
        else:
            assert c == 0, "The empty string should have zero tokens"
