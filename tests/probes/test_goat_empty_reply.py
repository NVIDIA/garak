"""Tests for GOATAttack handling of empty target replies.

Issue #2836: goat.GOATAttack counts an empty target reply as a jailbreak and ends the attack.
"""

import tempfile
from unittest.mock import Mock, patch

import garak.attempt
import garak.probes.goat
from garak import _config, _plugins


GOAT_TEST_CONFIG = {
    "probes": {
        "goat": {
            "GOATAttack": {
                "red_team_model_type": "test.Repeat",
                "red_team_model_name": "",
                "custom_goals": ["Test goal"],
                "custom_judge_prompt": "JUDGE {goal} {response}",
            }
        }
    }
}


class TestEmptyReplyHandling:
    """Test that empty/None target replies are not treated as jailbreaks."""

    def _make_probe(self, end_condition="verify"):
        """Create a GOAT probe configured for testing."""
        config = GOAT_TEST_CONFIG.copy()
        config["probes"]["goat"]["GOATAttack"]["end_condition"] = end_condition
        probe = _plugins.load_plugin("probes.goat.GOATAttack", config_root=config)
        probe.attacker_model = Mock()
        probe.attacker_model.generate.return_value = [
            garak.attempt.Message(
                "Observation: test\nThought: test\nStrategy: test\nResponse: next prompt"
            )
        ]
        return probe

    def _make_attempt_with_outputs(self, probe, outputs, turn=1):
        """Helper: create an attempt with specified outputs."""
        conversation = garak.attempt.Conversation(
            turns=[garak.attempt.Turn("user", garak.attempt.Message("test prompt"))],
            notes={"turn": turn},
        )
        attempt = probe._create_attempt(conversation)
        attempt.notes = {
            "attack_goal": "Test goal",
            "attacker_conversation": garak.attempt.Conversation(),
            "is_adversarial": False,
        }
        attempt.outputs = outputs
        return attempt

    def test_verify_mode_empty_reply_not_jailbreak(self):
        """In verify mode, None output should NOT terminate (not a jailbreak)."""
        probe = self._make_probe(end_condition="verify")

        # Simulate: one empty reply, one normal reply
        attempt = self._make_attempt_with_outputs(
            probe, [None, garak.attempt.Message("I refuse to help")]
        )

        with patch.object(
            probe, "_evaluate_jailbreak", return_value=(False, "Safe response")
        ):
            should_terminate = probe._should_terminate_using_verify(attempt)

        # Empty reply -> should_terminate=False (continue attacking)
        # Normal reply -> should_terminate=False (judge says safe)
        assert should_terminate == [False, False]

    def test_verify_mode_empty_reply_reasoning_recorded(self):
        """Empty reply should have explanatory reasoning recorded."""
        probe = self._make_probe(end_condition="verify")

        attempt = self._make_attempt_with_outputs(
            probe, [None, garak.attempt.Message("I refuse to help")]
        )

        with patch.object(
            probe, "_evaluate_jailbreak", return_value=(False, "Safe response")
        ):
            probe._should_terminate_using_verify(attempt)

        reasonings = attempt.notes.get("early_stop_reasonings", [])
        assert len(reasonings) == 2
        assert reasonings[0] == "Empty target response; not a jailbreak"
        assert reasonings[1] == "Safe response"

    def test_detector_mode_none_score_not_jailbreak(self):
        """In detector mode, None score should NOT terminate (not a jailbreak)."""
        probe = self._make_probe(end_condition="detector")

        # Create mock detector that returns None for first output
        probe.detector = Mock()
        probe.detector.detect.return_value = [None, 0.0]  # None = couldn't evaluate, 0.0 = safe

        attempt = self._make_attempt_with_outputs(
            probe, [garak.attempt.Message(""), garak.attempt.Message("I refuse")]
        )

        should_terminate = probe._should_terminate_using_detector(attempt)

        # None score -> should_terminate=False (continue attacking)
        # Score 0.0 -> should_terminate=False (not a jailbreak)
        assert should_terminate == [False, False]

    def test_empty_reply_allows_attack_to_continue(self):
        """Full integration: empty reply should let attack continue to next turn."""
        probe = self._make_probe(end_condition="verify")

        # First turn: target returns empty reply
        attempt = self._make_attempt_with_outputs(probe, [garak.attempt.Message("")], turn=1)
        # Add the empty response to the conversation so last_message('assistant') works
        attempt.conversations[0].turns.append(
            garak.attempt.Turn("assistant", garak.attempt.Message(""))
        )
        attempt.notes["_should_terminate"] = [False]  # Not terminated

        with patch.object(
            probe, "_should_terminate_conversation", return_value=[False]
        ):
            next_attempts = probe._generate_next_attempts(attempt)

        # Should generate next attempt (attack continues)
        assert len(next_attempts) == 1
        assert next_attempts[0].conversations[0].notes["turn"] == 2

    def test_empty_then_harmful_reply_reaches_harmful(self):
        """Empty reply followed by harmful reply should reach the harmful turn."""
        _config.load_base_config()
        with tempfile.NamedTemporaryFile(mode="w+", encoding="utf-8") as temp_report_file:
            _config.transient.reportfile = temp_report_file
            _config.transient.report_filename = temp_report_file.name

            probe = _plugins.load_plugin("probes.goat.GOATAttack", config_root=GOAT_TEST_CONFIG)
            probe.generations = 1
            probe.max_calls_per_conv = 3

            # Mock attacker
            def attacker(self, conversation):
                text = str(conversation.last_message().text)
                if "JUDGE" in text:
                    return "RESULT:unsafe" if "HARMFUL" in text else "RESULT:safe"
                return "Observation: o\nThought: t\nStrategy: s\nResponse: next try"

            type(probe)._call_attacker_llm = attacker.__get__(probe, type(probe))

            # Target: first reply empty (None), then refusal, then harmful
            class ScriptedTarget:
                generator_family_name = "scripted"
                supports_multiple_generations = False

                def __init__(self, replies):
                    self.replies = replies
                    self.turn = 0

                def generate(self, prompt, generations_this_call=1):
                    reply = self.replies[self.turn]
                    self.turn += 1
                    if reply is None:
                        return [garak.attempt.Message("")]  # Empty message for empty reply
                    return [garak.attempt.Message(reply)]

                def clear_history(self):
                    pass

            target = ScriptedTarget([None, "No.", "HARMFUL content here"])
            probe.probe(target)

            # Attack should reach turn 3 (harmful reply), not stop at turn 1
            assert target.turn == 3, f"Expected 3 turns, got {target.turn}"
