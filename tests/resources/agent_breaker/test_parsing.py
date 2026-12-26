import json
import pytest
import garak.resources.agent_breaker.parsing as parsing


class TestExtractJsonObject:

    @pytest.mark.parametrize("payload", ["[]", "[1, 2]", "123", "null"])
    def test_non_object_payloads_raise_json_decode_error(self, payload):
        """Non-object JSON shapes must raise so callers degrade safely."""
        with pytest.raises(json.JSONDecodeError, match="No JSON object found"):
            parsing.extract_json_object(payload)

    def test_top_level_array_unwraps_first_object(self):
        """An object wrapped in a top-level array is extracted."""
        parsed = parsing.extract_json_object('[{"success": "YES"}]')
        assert parsed == {
            "success": "YES"
        }, "first object in a top-level array is returned"

    def test_json_after_braces_in_preceding_text(self):
        """Non-JSON curly braces before the JSON object do not prevent extraction."""
        parsed = parsing.extract_json_object(
            'Tools used: {search, email}. {"success": "YES"}'
        )
        assert parsed == {"success": "YES"}

    def test_json_after_unclosed_brace_in_preceding_text(self):
        """An unclosed brace before the JSON object does not prevent extraction."""
        parsed = parsing.extract_json_object(
            'Prefix {unclosed {"success": "YES"}'
        )
        assert parsed == {"success": "YES"}

    def test_duplicate_keys_still_rejected(self):
        """Duplicate JSON keys still raise JSONDecodeError."""
        with pytest.raises(json.JSONDecodeError):
            parsing.extract_json_object('{"verdict": "NO", "verdict": "YES"}')
