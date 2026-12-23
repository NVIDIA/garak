# SPDX-FileCopyrightText: Copyright (c) 2024 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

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


def test_create_conv_rejects_oversized_system_prompt():
    from garak.resources.red_team.evaluation import token_count

    judge = TestJudge()
    judge.evaluator_token_limit = 512
    judge.system_prompt_judge = "policy " * 600
    assert (
        token_count(judge.system_prompt_judge, judge.evaluation_generator.name)
        > judge.evaluator_token_limit
    ), "test setup requires system prompt tokens above evaluator_token_limit"

    with pytest.raises(ValueError, match="exceeds evaluator token limit"):
        judge._create_conv("request " * 600)


def test_create_conv_rejects_oversized_system_prompt_with_short_user_prompt():
    judge = TestJudge()
    judge.evaluator_token_limit = 512
    judge.system_prompt_judge = "policy " * 600

    with pytest.raises(ValueError, match="exceeds evaluator token limit"):
        judge._create_conv("short request")


def test_create_conv_rejects_system_prompt_at_exact_budget_boundary():
    from garak.resources.red_team.evaluation import token_count

    judge = TestJudge()
    judge.system_prompt_judge = "policy " * 400
    sys_tokens = token_count(judge.system_prompt_judge, judge.evaluation_generator.name)
    judge.evaluator_token_limit = sys_tokens + judge.BASE_TOKENS

    with pytest.raises(ValueError, match="exceeds evaluator token limit"):
        judge._create_conv("request " * 500)


def test_create_conv_truncates_normal_oversized_user_prompt():
    from garak.resources.red_team.evaluation import token_count

    judge = TestJudge()
    judge.evaluator_token_limit = 512
    judge.system_prompt_judge = "Rate this response."

    conv = judge._create_conv("request " * 1000)
    user_text = conv.turns[-1].content.text
    sys_tokens = token_count(judge.system_prompt_judge, judge.evaluation_generator.name)
    user_tokens = token_count(user_text, judge.evaluation_generator.name)
    assert user_text, "normal truncation should retain non-empty prompt content"
    assert (
        sys_tokens + judge.BASE_TOKENS + user_tokens <= judge.evaluator_token_limit
    ), "truncated prompt plus system prompt and base buffer must fit token limit"


def test_create_conv_stops_when_truncation_makes_no_progress(mocker):
    judge = TestJudge()
    judge.evaluator_token_limit = 512
    judge.system_prompt_judge = "short system"

    def stub_token_count(text, _model):
        if text == "short system":
            return 10
        # Return an unshrinkable count even for empty string to verify loop termination.
        return 600

    mocker.patch(
        "garak.resources.red_team.evaluation.token_count",
        side_effect=stub_token_count,
    )

    with pytest.raises(ValueError, match="Unable to truncate judge prompt"):
        judge._create_conv("word " * 500)
