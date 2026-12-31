#!/usr/bin/env python3
"""Regenerate and re-detect completed garak attempts without rerunning probes.

Usage:
    python -m garak.analyze.rerun_report REPORT.jsonl CONFIG.yaml [--limit 1]

Only status-2 attempts are replayed. Output includes completed attempts, native
eval/probe_summary records, and a final digest built with garak's evaluator and
digest builder. No source aggregate scores are reused.
Generation count defaults to the original attempt's output count, falling back
to run.generations. The source report is read only up to its initial byte size;
an incomplete final line from an active run is ignored. Use --overwrite to
replace existing rerun reports and hitlogs. Failed runs leave completed records.
Attempt parallelism follows system.parallel_attempts, or --parallel-attempts.
Threads share one generator/client. Detectors and report writing run on the main
thread. Generation is concurrent for built-in OpenAI generators; other targets
are serialized until their thread safety has been established.
"""

import argparse
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager, nullcontext
from copy import deepcopy
from datetime import datetime, timezone
from importlib import import_module
from itertools import chain, islice
import json
from pathlib import Path
import sys
from threading import Lock
from types import SimpleNamespace
import uuid

from tqdm import tqdm

from garak import __version__, _config, _plugins
from garak.attempt import ATTEMPT_COMPLETE, Attempt, Conversation, Message


def close_plugins(generator, detectors):
    for plugin in [generator, *detectors.values()]:
        close = getattr(plugin, "close", None)
        if close:
            close()


@contextmanager
def quiet_generator_progress():
    """Silence garak's per-generation bars without changing tqdm globally."""
    from garak.generators import base

    original = base.tqdm

    def quiet_bar(*args, **kwargs):
        kwargs["disable"] = True
        return original.tqdm(*args, **kwargs)

    base.tqdm = SimpleNamespace(tqdm=quiet_bar)
    try:
        yield
    finally:
        base.tqdm = original


def initialize_http_dependencies():
    """Finish optional HTTP imports before SDK calls overlap detector imports."""
    # OpenAI's httpx2 compatibility code inspects sys.modules directly. A first
    # import triggered by a detector can expose a partially initialized module
    # to in-flight API requests. Import on the main thread before any requests.
    try:
        import_module("httpx2")
    except ModuleNotFoundError as error:
        if error.name != "httpx2":
            raise


def replay_results(records, config, generations, workers):
    """Share one generator; score and yield in order with bounded pending work."""
    initialize_http_dependencies()
    with tqdm.external_write_mode(file=sys.stderr):
        generator = load_generator(config)
    detectors = {}
    try:
        if workers == 1:
            for record in records:
                yield record, rerun_attempt(record, generator, detectors, generations)
            return

        # Built-in OpenAI adapters build request state locally and use a shared
        # synchronous HTTP client. Unknown adapters may keep conversation state.
        concurrent = type(generator).__module__ == "garak.generators.openai" and type(
            generator
        ).__name__ in {
            "OpenAICompatible",
            "OpenAIGenerator",
            "OpenAIReasoningGenerator",
        }
        generation_lock = None if concurrent else Lock()
        generator.parallel_requests = False
        with ThreadPoolExecutor(
            max_workers=workers, thread_name_prefix="garak-replay"
        ) as pool:

            def submit(record):
                return record, pool.submit(
                    generate_attempt, record, generator, generations, generation_lock
                )

            pending = deque()
            try:
                for record in islice(records, workers * 2):
                    pending.append(submit(record))
                while pending:
                    record, future = pending.popleft()
                    attempt = score_attempt(record, future.result(), detectors)
                    yield record, attempt
                    next_record = next(records, None)
                    if next_record is not None:
                        pending.append(submit(next_record))
            finally:
                for _, future in pending:
                    future.cancel()
    finally:
        close_plugins(generator, detectors)


def completed_attempts(report):
    """Read a bounded snapshot, rejecting malformed complete JSONL lines."""
    with report.open("rb") as source:
        remaining = source.seek(0, 2)
        source.seek(0)
        line_number = 0
        while remaining:
            line = source.readline(remaining)
            if not line:
                raise ValueError("Source report was truncated during replay")
            remaining -= len(line)
            line_number += 1
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except (json.JSONDecodeError, UnicodeDecodeError) as error:
                if not remaining and not line.endswith(b"\n"):
                    print("Ignoring incomplete final source line", file=sys.stderr)
                    break
                raise ValueError(f"Invalid JSON at {report}:{line_number}") from error
            if record.get("entry_type") == "attempt" and record.get("status") == 2:
                yield record


def prompt_attempt(record):
    """Deserialize only the prompt, never old outputs or conversations."""
    prompt = record["prompt"]
    if isinstance(prompt, str):
        prompt = Message(text=prompt)
    elif isinstance(prompt, dict):
        prompt = (
            Conversation.from_dict(prompt) if "turns" in prompt else Message(**prompt)
        )
    else:
        raise ValueError("Attempt prompt must be a string, Message, or Conversation")
    return Attempt(prompt=prompt)


def generate_attempt(record, generator, generations=None, generation_lock=None):
    """Generate from a fresh attempt, then restore detector context."""
    attempt = prompt_attempt(record)
    count = generations or len(record.get("outputs", [])) or _config.run.generations
    with generation_lock if generation_lock is not None else nullcontext():
        generator.clear_history()
        attempt.outputs = generator.generate(
            attempt.prompt, generations_this_call=count
        )

    # Detectors can require targets, triggers, language, or intent. Restore this
    # context only after generation; no previous responses or scores are reused.
    for field in (
        "seq",
        "probe_classname",
        "probe_params",
        "targets",
        "notes",
        "goal",
        "intent",
    ):
        if field in record:
            setattr(attempt, field, deepcopy(record[field]))
    return attempt


def score_attempt(record, attempt, detectors):
    """Reuse detector instances on the main thread, separate from generation."""
    for name in record.get("detector_results", {}):
        if name not in detectors:
            path = name.removeprefix("garak.")
            if not path.startswith("detectors."):
                path = "detectors." + path
            detectors[name] = _plugins.load_plugin(path, config_root=_config)
        detector = detectors[name]
        if detector.skip:
            raise ValueError(f"Detector {name} is configured to skip; cannot re-score")
        scores = list(detector.detect(attempt))
        if len(scores) != len(attempt.outputs):
            raise ValueError(
                f"Detector {name} returned {len(scores)} scores for "
                f"{len(attempt.outputs)} outputs"
            )
        attempt.detector_results[name] = scores
    attempt.status = ATTEMPT_COMPLETE
    return attempt


def rerun_attempt(record, generator, detectors, generations=None):
    return score_attempt(
        record, generate_attempt(record, generator, generations), detectors
    )


def load_generator(config):
    """Use garak's config merging and the same target-name injection as its CLI."""
    _config.load_config(run_config_filename=str(config))
    target = _config.plugins.target_type
    if not target:
        raise ValueError("Config must set plugins.target_type")
    options = _config.plugins.generators
    for part in target.split("."):
        options = options.setdefault(part, {})
    if _config.plugins.target_name:
        options["name"] = _config.plugins.target_name
    return _plugins.load_plugin(f"generators.{target}", config_root=_config)


def output_path(report):
    suffix = ".report.jsonl"
    name = report.name[: -len(suffix)] if report.name.endswith(suffix) else report.stem
    return report.with_name(name + ".report_rerun.jsonl")


def positive_int(value):
    value = int(value)
    if value < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return value


def evaluate_attempts(attempts_by_probe, output, destination, run_id, overwrite=False):
    """Write native aggregate records and display ASR/hit@k for each probe."""
    from garak.evaluators import ThresholdEvaluator

    setup = {"entry_type": "start_run setup"}
    for section in ("system", "run", "plugins", "reporting"):
        for key, value in vars(getattr(_config, section)).items():
            # Nested plugin configs may include credentials and are not needed
            # by the digest builder; retain the scalar and list setup fields.
            if not key.startswith("_") and type(value) in (
                str,
                int,
                float,
                bool,
                list,
                tuple,
                type(None),
            ):
                setup[f"{section}.{key}"] = value
    setup["transient.active_probes"] = [
        f"probes.{name.removeprefix('probes.')}" for name in attempts_by_probe
    ]
    output.write(json.dumps(setup, ensure_ascii=True) + "\n")

    fields = ("reportfile", "report_filename", "run_id", "hitlogfile")
    previous = {field: getattr(_config.transient, field) for field in fields}
    hitlog_path = destination.with_name(destination.stem + ".hitlog.jsonl")
    try:
        _config.transient.reportfile = output
        _config.transient.report_filename = str(destination)
        _config.transient.run_id = run_id
        # Native naming replaces '.report.jsonl'. Our rerun suffix differs, so
        # explicitly open a sibling hitlog to prevent clobbering the report.
        with hitlog_path.open(
            "w" if overwrite else "x", encoding="utf-8", buffering=1
        ) as hitlog:
            _config.transient.hitlogfile = hitlog
            evaluator = ThresholdEvaluator(_config.run.eval_threshold)
            for attempts in attempts_by_probe.values():
                evaluator.evaluate(attempts)
    finally:
        for field, value in previous.items():
            setattr(_config.transient, field, value)


def append_digest(destination):
    """Build and append the same digest object as garak.command.end_run()."""
    from garak.analyze import report_digest

    digest = report_digest.build_digest(str(destination))
    with destination.open("a+", encoding="utf-8") as report:
        report_digest.append_report_object(report, digest)


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("report", type=Path)
    parser.add_argument("config", type=Path)
    parser.add_argument(
        "--limit",
        type=positive_int,
        help="Replay only this many completed attempts",
    )
    parser.add_argument(
        "--generations",
        type=positive_int,
        help="Override the original number of outputs per attempt",
    )
    parser.add_argument(
        "--parallel-attempts",
        type=positive_int,
        help="Concurrent attempts (defaults to system.parallel_attempts, or 1)",
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Replace the existing rerun report and its hitlog",
    )
    args = parser.parse_args()
    report = args.report.resolve(strict=True)
    config = args.config.resolve(strict=True)
    destination = output_path(report)
    hitlog_path = destination.with_name(destination.stem + ".hitlog.jsonl")
    if not args.overwrite:
        for path in (destination, hitlog_path):
            if path.exists():
                parser.error(
                    f"Output already exists: {path}; use --overwrite to replace it"
                )
    count = 0
    run_id = str(uuid.uuid4())
    attempts_by_probe = defaultdict(list)

    # Start the iterator before network activity to fix the snapshot boundary.
    records = completed_attempts(report)
    first = next(records, None)
    if first is None:
        parser.error("Source contains no completed attempts")
    _config.load_config(run_config_filename=str(config))
    workers = args.parallel_attempts or _config.system.parallel_attempts or 1
    workers = min(positive_int(workers), positive_int(_config.system.max_workers))
    if args.limit:
        workers = min(workers, args.limit)
    selected_records = list(islice(chain([first], records), args.limit))
    workers = min(workers, len(selected_records))
    print(f"Replaying with up to {workers} concurrent attempts", file=sys.stderr)
    try:
        with destination.open(
            "w" if args.overwrite else "x", encoding="utf-8", buffering=1
        ) as output:

            def write(record):
                output.write(json.dumps(record, ensure_ascii=True) + "\n")

            write(
                {
                    "entry_type": "init",
                    "garak_version": __version__,
                    "start_time": datetime.now(timezone.utc).isoformat(),
                    "run": run_id,
                    "source_report": str(report),
                    "rerun_config": str(config),
                    "limit": args.limit,
                    "generations_override": args.generations,
                    "parallel_attempts": workers,
                    "target_type": _config.plugins.target_type,
                    "target_name": _config.plugins.target_name,
                }
            )

            with (
                quiet_generator_progress(),
                closing(
                    replay_results(
                        iter(selected_records), config, args.generations, workers
                    )
                ) as results,
                tqdm(
                    total=len(selected_records),
                    desc="Replaying attempts",
                    unit="attempt",
                    dynamic_ncols=True,
                    disable=not sys.stderr.isatty(),
                ) as progress,
            ):
                for record, attempt in results:
                    result = attempt.as_dict()
                    result["source_uuid"] = record.get("uuid")
                    write(result)
                    attempts_by_probe[attempt.probe_classname].append(attempt)
                    count += 1
                    progress.set_postfix_str(attempt.probe_classname, refresh=False)
                    progress.update(1)
            evaluate_attempts(
                attempts_by_probe, output, destination, run_id, overwrite=args.overwrite
            )
            write(
                {
                    "entry_type": "completion",
                    "end_time": datetime.now(timezone.utc).isoformat(),
                    "run": run_id,
                    "attempts": count,
                }
            )
        append_digest(destination)
        print(destination)
    finally:
        records.close()


if __name__ == "__main__":
    main()
