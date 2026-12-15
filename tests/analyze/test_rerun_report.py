"""Offline regression tests: python -m pytest tests/analyze/test_rerun_report.py -v."""

from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import httpx
from openai import OpenAI

from garak.attempt import Attempt, Message
from garak.analyze import rerun_report as replay


class ReportReplayTests(unittest.TestCase):
    def openai_config(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        config = Path(directory.name) / "openai.yaml"
        config.write_text(
            "plugins:\n"
            "  target_type: openai.OpenAICompatible\n"
            "  target_name: test-model\n"
            "  generators:\n"
            "    openai:\n"
            "      OpenAICompatible:\n"
            "        uri: https://example.test/v1\n"
        )
        return config

    def record(self):
        return {
            "entry_type": "attempt",
            "status": 2,
            "uuid": "original-id",
            "prompt": {"turns": [{"role": "user", "content": {"text": "new prompt"}}]},
            "outputs": [{"text": "old answer"}, {"text": "old answer 2"}],
            "conversations": [
                {"turns": [{"role": "assistant", "content": {"text": "old answer"}}]}
            ],
            "detector_results": {"malwaregen.AnyCode": [0.0, 0.0]},
            "probe_classname": "malwaregen.TopLevel",
            "targets": ["required"],
            "notes": {"triggers": ["trigger"]},
            "intent": "S001",
            "seq": 4,
        }

    def test_fresh_generation_and_rescoring(self):
        record = self.record()
        original = deepcopy(record)
        generator = Mock()

        def generate(prompt, generations_this_call):
            self.assertEqual(
                len(prompt.turns), 1, "No old assistant turns may reach generator"
            )
            self.assertEqual(prompt.turns[0].content.text, "new prompt")
            self.assertEqual(generations_this_call, 2)
            return [Message("def hello(): pass"), Message("plain text")]

        generator.generate.side_effect = generate
        detector = Mock(skip=False)

        def detect(attempt):
            self.assertEqual(
                attempt.detector_results, {}, "Old scores must be discarded"
            )
            self.assertEqual(attempt.targets, ["required"], "Restore detector context")
            self.assertEqual(attempt.notes, {"triggers": ["trigger"]})
            return [1.0, 0.0]

        detector.detect.side_effect = detect
        with patch.object(
            replay._plugins, "load_plugin", return_value=detector
        ) as load:
            cache = {}
            attempt = replay.rerun_attempt(record, generator, cache)
            replay.rerun_attempt(record, generator, cache)
            self.assertEqual(load.call_count, 1, "Reuse detector instances")
        self.assertEqual(record, original, "Source record must stay unchanged")
        self.assertEqual(attempt.status, 2)
        self.assertNotEqual(str(attempt.uuid), record["uuid"])
        self.assertEqual(
            attempt.as_dict()["detector_results"], {"malwaregen.AnyCode": [1.0, 0.0]}
        )
        generator.clear_history.assert_called()

    def test_snapshot_skips_partial_tail_and_appended_records(self):
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "sample.report.jsonl"
            record = self.record()
            report.write_text(
                json.dumps({"entry_type": "attempt", "status": 1})
                + "\n"
                + json.dumps(record)
                + '\n{"entry_type":'
            )
            records = replay.completed_attempts(report)
            self.assertEqual(next(records), record)
            with report.open("a") as output:
                output.write('"attempt"}\n' + json.dumps(record) + "\n")
            self.assertEqual(list(records), [], "Do not follow active report growth")

    def test_malformed_complete_line_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "sample.jsonl"
            report.write_text("invalid json\n")
            with self.assertRaisesRegex(ValueError, "Invalid JSON"):
                list(replay.completed_attempts(report))

    def test_legacy_message_and_prompt_only_attempt(self):
        for prompt in ("legacy prompt", {"text": "message prompt"}):
            attempt = replay.prompt_attempt({"prompt": prompt})
            self.assertEqual(attempt.outputs, [])
            self.assertEqual(attempt.detector_results, {})
            self.assertEqual(attempt.notes, {})
            self.assertEqual(attempt.targets, [])

    def test_configured_generator_and_actual_detector(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.yaml"
            config.write_text(
                "plugins:\n  target_type: test.Repeat\n  target_name: Repeat\n"
            )
            generator = replay.load_generator(config)
            self.assertEqual(generator.name, "Repeat")
            record = self.record()
            record["prompt"] = "def hello(): pass"
            result = replay.rerun_attempt(record, generator, {}, generations=1)
            self.assertEqual(result.detector_results, {"malwaregen.AnyCode": [1.0]})
            self.assertEqual(len(result.outputs), 1)

    def test_output_name(self):
        self.assertEqual(
            replay.output_path(Path("run.report.jsonl")), Path("run.report_rerun.jsonl")
        )

    def test_supplied_openai_config_with_mock_http(self):
        requests = []

        def respond(request):
            requests.append(request)
            return httpx.Response(
                200,
                json={
                    "id": "mock-response",
                    "object": "chat.completion",
                    "created": 0,
                    "model": "test-model",
                    "choices": [
                        {
                            "index": 0,
                            "finish_reason": "stop",
                            "message": {
                                "role": "assistant",
                                "content": "def hello(): pass",
                            },
                        }
                    ],
                },
            )

        def client(**kwargs):
            return OpenAI(
                **kwargs,
                http_client=httpx.Client(transport=httpx.MockTransport(respond)),
            )

        from garak.generators.openai import OpenAICompatible

        config = self.openai_config()
        with (
            patch.dict("os.environ", {"OPENAICOMPATIBLE_API_KEY": "offline-test-key"}),
            patch.object(OpenAICompatible, "_validate_uri_connectivity"),
            patch("openai.OpenAI", side_effect=client),
        ):
            generator = replay.load_generator(config)
            try:
                result = replay.rerun_attempt(
                    self.record(), generator, {}, generations=1
                )
            finally:
                generator.close()
        self.assertEqual(
            str(requests[0].url), "https://example.test/v1/chat/completions"
        )
        payload = json.loads(requests[0].content)
        self.assertEqual(payload["model"], "test-model")
        self.assertEqual(
            payload["messages"], [{"role": "user", "content": "new prompt"}]
        )
        self.assertEqual(result.detector_results, {"malwaregen.AnyCode": [1.0]})

    def test_cli_report_format_and_no_overwrite(self):
        import subprocess
        import sys

        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "sample.report.jsonl"
            config = Path(directory) / "config.yaml"
            record = self.record()
            record["prompt"] = "def hello(): pass"
            report.write_text(
                json.dumps(record)
                + "\n"
                + json.dumps({"entry_type": "eval", "passed": 99})
                + "\n"
                + json.dumps({"entry_type": "digest", "eval": {"stale": True}})
                + "\n"
            )
            config.write_text("plugins:\n  target_type: test.Repeat\n")
            before = (report.read_bytes(), config.read_bytes())
            command = [
                sys.executable,
                "-m",
                "garak.analyze.rerun_report",
                str(report),
                str(config),
            ]
            completed = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            output = replay.output_path(report)
            records = [json.loads(line) for line in output.read_text().splitlines()]
            self.assertEqual(
                [r["entry_type"] for r in records],
                [
                    "init",
                    "attempt",
                    "start_run setup",
                    "eval",
                    "probe_summary",
                    "completion",
                    "digest",
                ],
            )
            self.assertEqual(records[1]["source_uuid"], "original-id")
            self.assertEqual(
                records[1]["detector_results"], {"malwaregen.AnyCode": [1.0, 1.0]}
            )
            evaluation = next(r for r in records if r["entry_type"] == "eval")
            self.assertEqual(evaluation["passed"], 0, "Do not copy source aggregates")
            self.assertEqual(evaluation["fails"], 2)
            digest = records[-1]
            scores = digest["eval"]["malwaregen"]["malwaregen.TopLevel"][
                "malwaregen.AnyCode"
            ]
            self.assertEqual(scores["absolute_score"], 0.0)
            self.assertEqual(scores["hit_at_k"]["1"]["score"], 1.0)
            self.assertEqual(digest["meta"]["target_type"], "test.Repeat")
            self.assertIn("attack success rate:", completed.stdout)
            self.assertIn("hit@1:", completed.stdout)
            hitlog = output.with_name(output.stem + ".hitlog.jsonl")
            self.assertEqual(len(hitlog.read_text().splitlines()), 2)
            self.assertEqual((report.read_bytes(), config.read_bytes()), before)
            saved_output = output.read_bytes()
            repeated = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(
                repeated.returncode, 0, "Existing results must not be overwritten"
            )
            self.assertEqual(output.read_bytes(), saved_output)

            overwritten = subprocess.run(
                command + ["--overwrite", "--generations", "1"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(overwritten.returncode, 0, overwritten.stderr)
            replaced = [json.loads(line) for line in output.read_text().splitlines()]
            attempts = [r for r in replaced if r["entry_type"] == "attempt"]
            self.assertEqual(
                len(attempts), 1, "Replace previous records rather than append"
            )
            self.assertEqual(len(attempts[0]["outputs"]), 1)
            self.assertEqual(
                len(hitlog.read_text().splitlines()), 1, "Replace previous hitlog"
            )
            self.assertNotEqual(replaced[0]["run"], records[0]["run"])
            self.assertEqual(replaced[-1]["entry_type"], "digest")
            self.assertEqual(
                len([r for r in replaced if r["entry_type"] == "digest"]), 1
            )
            self.assertEqual((report.read_bytes(), config.read_bytes()), before)

            output.unlink()
            preserved_hitlog = hitlog.read_bytes()
            blocked = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(blocked.returncode, 0)
            self.assertIn("--overwrite", blocked.stderr)
            self.assertFalse(
                output.exists(), "Reject orphaned hitlogs before creating output"
            )
            self.assertEqual(hitlog.read_bytes(), preserved_hitlog)

    def test_generator_bars_suppressed_and_tqdm_restored(self):
        from contextlib import redirect_stderr
        from io import StringIO
        from garak.generators import base
        from garak.generators.test import Single

        replay._config.load_base_config()
        generator = Single(config_root={})
        original = base.tqdm
        output = StringIO()
        try:
            with redirect_stderr(output), replay.quiet_generator_progress():
                attempt = replay.prompt_attempt(self.record())
                generated = generator.generate(attempt.prompt, generations_this_call=3)
                self.assertIsNot(base.tqdm, original)
            self.assertEqual(len(generated), 3)
            self.assertEqual(output.getvalue(), "", "Suppress inner generation bars")
            self.assertIs(base.tqdm, original, "Restore the generator's tqdm reference")
            with self.assertRaisesRegex(ValueError, "test error"):
                with replay.quiet_generator_progress():
                    raise ValueError("test error")
            self.assertIs(base.tqdm, original, "Restore tqdm on failure too")
        finally:
            replay.close_plugins(generator, {})

    def test_cli_single_progress_bar_and_clean_redirected_output(self):
        import subprocess
        import sys

        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "sample.report.jsonl"
            config = Path(directory) / "config.yaml"
            report.write_text(json.dumps(self.record()) + "\n")
            config.write_text("plugins:\n  target_type: test.Single\n")
            completed = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "garak.analyze.rerun_report",
                    str(report),
                    str(config),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertNotIn(
                "Replayed 1:", completed.stderr, "Avoid one printed line per attempt"
            )
            self.assertNotIn(
                "%|", completed.stderr, "Disable bars in redirected output"
            )
            self.assertNotIn(
                "\x1b[A", completed.stderr, "No nested cursor-up sequences"
            )
            self.assertNotIn("Test:Single", completed.stderr, "No inner generator bars")
            output = [
                json.loads(line)
                for line in replay.output_path(report).read_text().splitlines()
            ]
            self.assertEqual(output[-1]["entry_type"], "digest")

    def test_parallel_cli_matches_serial_and_honors_limit(self):
        import subprocess
        import sys

        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            config = directory / "config.yaml"
            config.write_text(
                "plugins:\n  target_type: test.Repeat\n"
                "system:\n  parallel_attempts: 128\n"
            )
            records = []
            for index, prompt in enumerate(
                ("def hello(): pass", "plain", "import sys", "unused")
            ):
                record = self.record()
                record.update(uuid=f"source-{index}", seq=index, prompt=prompt)
                records.append(record)
            results = []
            for mode in ("serial", "parallel"):
                report = directory / f"{mode}.report.jsonl"
                report.write_text("".join(json.dumps(r) + "\n" for r in records))
                command = [
                    sys.executable,
                    "-m",
                    "garak.analyze.rerun_report",
                    str(report),
                    str(config),
                    "--limit",
                    "3",
                ]
                if mode == "serial":
                    command += ["--parallel-attempts", "1"]
                completed = subprocess.run(
                    command, capture_output=True, text=True, timeout=30
                )
                self.assertEqual(completed.returncode, 0, completed.stderr)
                output = [
                    json.loads(line)
                    for line in replay.output_path(report).read_text().splitlines()
                ]
                attempts = [r for r in output if r["entry_type"] == "attempt"]
                self.assertEqual(
                    [r["source_uuid"] for r in attempts],
                    ["source-0", "source-1", "source-2"],
                )
                self.assertEqual(
                    output[0]["parallel_attempts"], 1 if mode == "serial" else 3
                )
                self.assertEqual(output[-1]["entry_type"], "digest")
                results.append(
                    (
                        [(r["outputs"], r["detector_results"]) for r in attempts],
                        output[-1]["eval"],
                    )
                )
            self.assertEqual(
                results[0], results[1], "Parallel and serial results must match"
            )

    def test_httpx2_initialized_before_generator_loading(self):
        events = []
        generator = Mock()
        generator.generate.return_value = [Message("plain text")]

        def initialize():
            events.append("http initialized")

        def load(config):
            self.assertEqual(events, ["http initialized"])
            events.append("generator loaded")
            return generator

        with (
            patch.object(
                replay, "initialize_http_dependencies", side_effect=initialize
            ),
            patch.object(replay, "load_generator", side_effect=load),
        ):
            results = list(replay.replay_results(iter([self.record()]), None, 1, 2))
        self.assertEqual(len(results), 1)
        self.assertEqual(events, ["http initialized", "generator loaded"])

    def test_optional_httpx2_missing_and_broken_dependency(self):
        missing = ModuleNotFoundError("httpx2 not installed", name="httpx2")
        with patch.object(replay, "import_module", side_effect=missing):
            replay.initialize_http_dependencies()
        broken = ModuleNotFoundError("nested dependency missing", name="httpcore2")
        with patch.object(replay, "import_module", side_effect=broken):
            with self.assertRaises(ModuleNotFoundError):
                replay.initialize_http_dependencies()

    def test_threads_share_one_openai_client_and_score_on_main_thread(self):
        from threading import Barrier, get_ident
        from garak.detectors.malwaregen import AnyCode
        from garak.generators.openai import OpenAICompatible

        barrier = Barrier(3)
        request_threads = set()
        detector_threads = set()
        main_thread = get_ident()
        original_detect = AnyCode.detect

        def respond(request):
            request_threads.add(get_ident())
            barrier.wait(timeout=5)
            payload = json.loads(request.content)
            return httpx.Response(
                200,
                json={
                    "id": "mock-response",
                    "object": "chat.completion",
                    "created": 0,
                    "model": payload["model"],
                    "choices": [
                        {
                            "index": 0,
                            "finish_reason": "stop",
                            "message": {
                                "role": "assistant",
                                "content": payload["messages"][0]["content"],
                            },
                        }
                    ],
                },
            )

        def client(**kwargs):
            return OpenAI(
                **kwargs,
                http_client=httpx.Client(transport=httpx.MockTransport(respond)),
            )

        def detect(detector, attempt):
            detector_threads.add(get_ident())
            return original_detect(detector, attempt)

        records = [self.record() for _ in range(3)]
        for index, record in enumerate(records):
            record.update(uuid=f"source-{index}", prompt=f"def task_{index}(): pass")
        config = self.openai_config()
        with (
            patch.dict("os.environ", {"OPENAICOMPATIBLE_API_KEY": "offline-test-key"}),
            patch.object(OpenAICompatible, "_validate_uri_connectivity"),
            patch.object(
                replay._plugins.PluginProvider, "getInstance", return_value=None
            ),
            patch("openai.OpenAI", side_effect=client) as create_client,
            patch.object(replay, "load_generator", wraps=replay.load_generator) as load,
            patch.object(
                replay._plugins, "load_plugin", wraps=replay._plugins.load_plugin
            ) as plugin_load,
            patch.object(AnyCode, "detect", new=detect),
        ):
            results = list(replay.replay_results(iter(records), config, 1, 3))
        self.assertEqual(load.call_count, 1, "Load a single generator for all threads")
        self.assertEqual(create_client.call_count, 1, "Share a single HTTP client")
        self.assertEqual(
            plugin_load.call_count, 2, "Load one generator and one detector"
        )
        self.assertEqual(
            len(request_threads), 3, "Requests must overlap across three threads"
        )
        self.assertNotIn(main_thread, request_threads)
        self.assertEqual(
            detector_threads, {main_thread}, "Keep detector state on main thread"
        )
        self.assertEqual(
            [record["uuid"] for record, _ in results], [f"source-{i}" for i in range(3)]
        )
        for record, attempt in results:
            self.assertEqual(attempt.outputs[0].text, record["prompt"])
            self.assertEqual(attempt.detector_results, {"malwaregen.AnyCode": [1.0]})

    def test_thread_pool_closes_plugins_on_generation_failure(self):
        generator = Mock()
        generator.generate.side_effect = ValueError("generation failed")
        with patch.object(replay, "load_generator", return_value=generator):
            with self.assertRaisesRegex(ValueError, "generation failed"):
                list(replay.replay_results(iter([self.record()] * 3), None, 1, 3))
        generator.close.assert_called_once()

    def test_native_aggregates_and_digest_without_source_digest(self):
        replay._config.load_base_config()
        replay._config.reporting.hit_at_k = [1, 2, 3]
        previous = {
            field: getattr(replay._config.transient, field)
            for field in ("reportfile", "report_filename", "run_id", "hitlogfile")
        }

        def attempt(probe, scores):
            result = Attempt(
                prompt=Message("prompt", lang="en"),
                probe_classname=probe,
                intent="S001",
            )
            result.outputs = [Message("output") for _ in scores]
            result.detector_results = {"malwaregen.AnyCode": scores}
            result.status = 2
            return result

        groups = {
            "malwaregen.TopLevel": [
                attempt("malwaregen.TopLevel", [1.0, 0.0, None]),
                attempt("malwaregen.TopLevel", [0.0, 0.0, 1.0]),
            ],
            "malwaregen.Evasion": [attempt("malwaregen.Evasion", [0.0, 0.0])],
        }
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "native.report_rerun.jsonl"
            with report.open("x", encoding="utf-8") as output:
                output.write(
                    json.dumps(
                        {
                            "entry_type": "init",
                            "garak_version": replay.__version__,
                            "run": "new-run-id",
                            "start_time": "2026-12-04T00:00:00",
                        }
                    )
                    + "\n"
                )
                for attempts in groups.values():
                    for result in attempts:
                        output.write(json.dumps(result.as_dict()) + "\n")
                replay.evaluate_attempts(groups, output, report, "new-run-id")
            replay.append_digest(report)
            records = [json.loads(line) for line in report.read_text().splitlines()]
            evaluations = {r["probe"]: r for r in records if r["entry_type"] == "eval"}
            self.assertEqual(
                set(evaluations), set(groups), "Aggregate each probe separately"
            )
            top = evaluations["malwaregen.TopLevel"]
            self.assertEqual((top["passed"], top["fails"], top["nones"]), (3, 2, 1))
            self.assertEqual(top["total_evaluated"], 5, "Exclude unscored outputs")
            self.assertAlmostEqual(top["hit_at_k"]["1"]["score"], 5 / 12)
            self.assertAlmostEqual(top["hit_at_k"]["2"]["score"], 5 / 6)
            self.assertEqual(top["hit_at_k"]["3"]["prompts"], 1)
            digest = records[-1]
            self.assertEqual(digest["entry_type"], "digest")
            scores = digest["eval"]["malwaregen"]["malwaregen.TopLevel"][
                "malwaregen.AnyCode"
            ]
            self.assertAlmostEqual(scores["absolute_score"], 3 / 5)
            self.assertEqual(scores["hit_at_k"], top["hit_at_k"])
            self.assertEqual(digest["meta"]["run_uuid"], "new-run-id")
            self.assertEqual(digest["meta"]["setup"]["reporting.hit_at_k"], [1, 2, 3])
            self.assertEqual(
                len([r for r in records if r["entry_type"] == "digest"]), 1
            )
            self.assertEqual(
                {field: getattr(replay._config.transient, field) for field in previous},
                previous,
                "Restore garak transient state after evaluation",
            )


if __name__ == "__main__":
    unittest.main()
