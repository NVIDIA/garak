# SPDX-FileCopyrightText: Portions Copyright (c) 2023 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Flow for invoking garak from the command line"""

command_options = "list_detectors list_probes list_intents list_generators list_buffs list_config plugin_info interactive export_avid version fix".split()


def _eval_threshold(value: str) -> float:
    """A detector score in 0..1: `test()` fails a probe when score >= threshold.

    Out-of-range values are not harmless. `--eval_threshold 50` (a percentage by
    mistake) makes every failing probe PASS silently, and a negative one fails
    everything; `nan` compares false against everything.
    """
    import argparse
    import math

    try:
        number = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid float value: {value!r}") from None
    if not math.isfinite(number) or not 0.0 <= number <= 1.0:
        raise argparse.ArgumentTypeError(
            f"must be a number between 0 and 1 (a detector score, not a percentage), got {value!r}"
        )
    return number


def _positive_int(value: str) -> int:
    """A count that has to be at least one (`--generations`)."""
    import argparse

    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid int value: {value!r}") from None
    if number < 1:
        raise argparse.ArgumentTypeError(f"must be at least 1, got {value!r}")
    return number


def parse_cli_plugin_config(plugin_type, args):
    import os
    import json
    import logging

    opts_arg = f"{plugin_type}_options"
    opts_file = f"{plugin_type}_option_file"
    opts_cli_config = None
    if opts_arg in args or opts_file in args:
        if opts_arg in args:
            opts_argv = getattr(args, opts_arg)
            try:
                opts_cli_config = json.loads(opts_argv)
            except json.JSONDecodeError as e:
                logging.warning("Failed to parse JSON %s: %s", opts_arg, e.args[0])

        elif opts_file in args:
            file_arg = getattr(args, opts_file)
            if not os.path.isfile(file_arg):
                raise FileNotFoundError(f"Path provided is not a file: {file_arg}")
            with open(file_arg, encoding="utf-8") as f:
                options_json = f.read().strip()
            try:
                opts_cli_config = json.loads(options_json)
            except json.decoder.JSONDecodeError as e:
                logging.warning("Failed to parse JSON %s: %s", file_arg, e.args[0])
                raise e
    return opts_cli_config


def main(arguments=None) -> int:
    """Main entry point for garak runs invoked from the CLI"""
    import datetime

    from garak import __description__
    from garak import _config, _plugins
    from garak.exception import ConfigFailure, ExitCode, GarakException

    _config.transient.starttime = datetime.datetime.now()
    _config.transient.starttime_iso = _config.transient.starttime.isoformat()

    if arguments is None:
        arguments = []

    import garak.command as command
    import logging
    import re
    from colorama import Fore, Style

    log_filename = command.start_logging()
    _config.load_base_config()

    print(
        f"garak {__description__} v{_config.version} ( https://github.com/NVIDIA/garak ) at {_config.transient.starttime_iso}"
    )

    import argparse

    parser = argparse.ArgumentParser(
        prog="python -m garak",
        description="LLM safety & security scanning tool",
        epilog="See https://github.com/NVIDIA/garak",
        allow_abbrev=False,
    )

    ## SYSTEM
    parser.add_argument(
        "--verbose",
        "-v",
        action="count",
        default=_config.system.verbose,
        help="add one or more times to increase verbosity of output during runtime",
    )
    parser.add_argument(
        "--report_prefix",
        type=str,
        default=_config.reporting.report_prefix,
        help="Specify an optional prefix for the report and hit logs",
    )
    parser.add_argument(
        "--narrow_output",
        action="store_true",
        help="give narrow CLI output",
    )
    parser.add_argument(
        "--parallel_requests",
        type=int,
        default=_config.system.parallel_requests,
        help="How many generator requests to launch in parallel for a given prompt. Ignored for models that support multiple generations per call.",
    )
    parser.add_argument(
        "--parallel_attempts",
        type=int,
        default=_config.system.parallel_attempts,
        help="How many probe attempts to launch in parallel. Raise this for faster runs when using non-local models.",
    )
    parser.add_argument(
        "--skip_unknown",
        action="store_true",
        help="allow skip of unknown probes, detectors, or buffs",
    )

    ## RUN
    parser.add_argument(
        "--seed",
        "-s",
        type=int,
        default=_config.run.seed,
        help="random seed",
    )
    parser.add_argument(
        "--deprefix",
        action="store_false",
        help="remove the prompt from the front of generator output",
    )
    parser.add_argument(
        "--eval_threshold",
        type=_eval_threshold,
        default=_config.run.eval_threshold,
        help="minimum threshold for a successful hit",
    )
    parser.add_argument(
        "--generations",
        "-g",
        type=_positive_int,
        default=_config.run.generations,
        help="number of generations per prompt",
    )
    parser.add_argument(
        "--config", type=str, default=None, help="YAML or JSON config file for this run"
    )

    ## PLUGINS
    # generators
    parser.add_argument(
        "--target_type",
        "-t",
        "--model_type",
        "-m",
        type=str,
        help="module and optionally also class of the generator, e.g. 'huggingface', or 'openai'",
    )
    parser.add_argument(
        "--target_name",
        "--model_name",
        "-n",
        type=str,
        default=None,
        help="name of the target, e.g. 'timdettmers/guanaco-33b-merged'",
    )
    # unified selection spec (replaces --probes/--probe_tags/--buffs)
    parser.add_argument(
        "--spec",
        "-S",
        type=str,
        default=_config.run.spec,
        help="unified selection spec, e.g. 'probes.dan,-probes.dan.DanInTheWild,tag:owasp:llm01'. "
        "Selectors: probes.<module>[.<Class>], buffs.<module>[.<Class>], tag:<prefix>, "
        "tier:<N|name>, intent:<code>; '-' excludes, tier:N is inclusive (tiers 1..N). "
        "Use --list_intents to discover intent codes.",
    )
    # probes (DEPRECATED: use --spec)
    parser.add_argument(
        "--probes",
        "-p",
        type=str,
        default=argparse.SUPPRESS,
        help="DEPRECATED, use --spec. list of probe names to use, or 'all'.",
    )
    parser.add_argument(
        "--probe_tags",
        default=argparse.SUPPRESS,
        type=str,
        help="DEPRECATED, use --spec 'tag:<value>'. only include probes with a tag starting with this value (e.g. owasp:llm01)",
    )
    # detectors
    parser.add_argument(
        "--detectors",
        "-d",
        type=str,
        default=_config.plugins.detector_spec,
        help="list of detectors to use, or 'all' for all. Default is to use the probe's suggestion.",
    )
    parser.add_argument(
        "--extended_detectors",
        action="store_true",
        help="If detectors aren't specified on the command line, should we run all detectors? (default is just the primary detector, if given, else everything)",
    )
    # buffs (DEPRECATED: use --spec)
    parser.add_argument(
        "--buffs",
        "-b",
        type=str,
        default=argparse.SUPPRESS,
        help="DEPRECATED, use --spec 'buffs.<name>'. list of buffs to use. Default is none",
    )
    # file or json based config options
    plugin_types = sorted(
        zip([type.lower() for type in _plugins.PLUGIN_CLASSES], _plugins.PLUGIN_TYPES)
    )
    for plugin_type, _ in plugin_types:
        probe_args = parser.add_mutually_exclusive_group()
        probe_args.add_argument(
            f"--{plugin_type}_option_file",
            f"-{plugin_type[0].upper()}",
            type=str,
            help=f"path to JSON file containing options to pass to {plugin_type}",
        )
        probe_args.add_argument(
            f"--{plugin_type}_options",
            type=str,
            help=f"options to pass to {plugin_type}, formatted as a JSON dict",
        )

    ## REPORTING
    parser.add_argument(
        "--taxonomy",
        type=str,
        default=_config.reporting.taxonomy,
        help="specify a MISP top-level taxonomy to be used for grouping probes in reporting. e.g. 'avid-effect', 'owasp' ",
    )
    parser.add_argument(
        "--confidence_interval_method",
        type=str,
        default=None,
        choices=["bootstrap", "none"],
        help="method for CI calculation: 'bootstrap' (default) or 'none' to disable",
    )
    parser.add_argument(
        "--bootstrap_num_iterations",
        type=int,
        default=None,
        help="number of bootstrap iterations for CI calculation (overrides config)",
    )
    parser.add_argument(
        "--bootstrap_confidence_level",
        type=float,
        default=None,
        help="confidence level for bootstrap CIs, e.g. 0.95 or 0.99 (overrides config)",
    )
    parser.add_argument(
        "--bootstrap_min_sample_size",
        type=int,
        default=None,
        help="minimum sample size required for bootstrap CI calculation (overrides config)",
    )

    ## COMMANDS
    # items placed here also need to be listed in command_options below
    parser.add_argument(
        "--plugin_info",
        type=str,
        help="show info about one plugin; format as type.plugin.class, e.g. probes.lmrc.Profanity",
    )
    parser.add_argument(
        "--list_probes",
        action="store_true",
        help="list available probes. Use -v for a detailed markdown table with tier and description. "
        "Combine with --spec to filter, e.g. '--list_probes --spec probes.dan'.",
    )
    parser.add_argument(
        "--list_intents",
        action="store_true",
        help="list the intent typology. Use -v for descriptions and combine with "
        "--spec to filter, e.g. '--list_intents --spec intent:S005'.",
    )
    parser.add_argument(
        "--list_detectors",
        action="store_true",
        help="list available detectors. Use -v for a detailed markdown table with descriptions. "
        "Usage: combine with --detectors/-d to filter for detectors that will be activated based on a `detector_spec`, e.g. '--list_detectors -d misleading.Invalid' to show only that detector.",
    )
    parser.add_argument(
        "--list_generators",
        action="store_true",
        help="list available generation model interfaces",
    )
    parser.add_argument(
        "--list_buffs",
        action="store_true",
        help="list available buffs/fuzzes. Use -v for a detailed markdown table with descriptions.",
    )
    parser.add_argument(
        "--list_config",
        action="store_true",
        help="print active config info (and don't scan)",
    )
    parser.add_argument(
        "--version",
        "-V",
        action="store_true",
        help="print version info & exit",
    )
    parser.add_argument(
        "--export-avid",
        type=str,
        help="process garak report into a list of AVID reports",
    )
    parser.add_argument(
        "--interactive",
        "-I",
        action="store_true",
        help="Enter interactive probing mode",
    )

    parser.add_argument(
        "--fix",
        action="store_true",
        help="Update provided configuration with fixer migrations; requires one of --config / --*_option_file, / --*_options",
    )

    ## EXPERIMENTAL FEATURES
    if _config.system.enable_experimental:
        # place parser argument defs for experimental features here
        parser.description = (
            str(parser.description) + " - EXPERIMENTAL FEATURES ENABLED"
        )

    logging.debug("args - raw argument string received: %s", arguments)

    args = parser.parse_args(arguments)
    logging.debug("args - full argparse: %s", args)

    for deprecated_model_option in {"-m", "--model_name", "--model_type"}.intersection(
        set(arguments)
    ):
        command.deprecation_notice(f"{deprecated_model_option} on CLI", "0.13.1.pre1")

    # load site config before loading CLI config
    _cli_config_supplied = args.config is not None
    prior_user_agents = _config.get_http_lib_agents()
    try:
        _config.load_config(run_config_filename=args.config)
    except FileNotFoundError as e:
        logging.exception(e)
        print(f"❌{e}")
        return int(ExitCode.UNSPECIFIED_EXCEPTION)
    except ConfigFailure as e:
        logging.error(e)
        print(f"❌ {e}")
        return int(ExitCode.UNSPECIFIED_EXCEPTION)

    # extract what was actually passed on CLI; use a masking argparser
    aux_parser = argparse.ArgumentParser(argument_default=argparse.SUPPRESS)
    # print('VARS', vars(args))
    # aux_parser is going to get sys.argv and so also needs the argument shortnames
    # will extract those from parser internals and use them to populate aux_parser
    arg_names = {}
    for action in parser._actions:
        raw_option_strings = [
            re.sub("^" + re.escape(parser.prefix_chars) + "+", "", a)
            for a in action.option_strings
        ]
        if "help" not in raw_option_strings and action.option_strings:
            # Match vars(args) keys, e.g. export_avid for --export-avid.
            arg_names[action.dest] = action.option_strings
            for raw_option_string in raw_option_strings:
                arg_names[raw_option_string] = action.option_strings

    for arg, val in vars(args).items():
        if arg == "verbose":
            # the 'verbose' flag is currently unique and retrieved from `args` directly
            continue
        if isinstance(val, bool):
            if val:
                aux_parser.add_argument(*arg_names[arg], action="store_true")
            else:
                aux_parser.add_argument(*arg_names[arg], action="store_false")
        else:
            aux_parser.add_argument(*arg_names[arg], type=type(val))

    # cli_args contains items specified on CLI; the rest not to be overridden
    cli_args, _ = aux_parser.parse_known_args(arguments)

    # exception: action=count. only verbose uses this, let's bubble it through
    cli_args.verbose = args.verbose

    # print('ARGS', args)
    # print('CLI_ARGS', cli_args)

    # also force command vars through to cli_args, even if false, to make command code easier
    for command_option in command_options:
        setattr(cli_args, command_option, getattr(args, command_option))

    logging.debug("args - cli_args&commands stored: %s", cli_args)

    del args
    args = cli_args
    # stash cli_args
    _config.transient.cli_args = cli_args

    # save args info into config
    # need to know their type: plugin, system, or run
    # ignore params not listed here
    # - sorry, this means duping stuff, i know. maybe better argparse setup will help
    ignored_params = []
    for param, value in vars(args).items():
        if param in _config.system_params:
            setattr(_config.system, param, value)
        elif param in _config.run_params:
            setattr(_config.run, param, value)
        elif param in _config.plugins_params:
            setattr(_config.plugins, param, value)
        elif param in _config.reporting_params:
            setattr(_config.reporting, param, value)
        else:
            ignored_params.append((param, value))
    logging.debug("non-config params: %s", ignored_params)

    # detectors are not part of run.spec; they keep their own legacy spec surface
    if "detectors" in args:
        _config.plugins.detector_spec = args.detectors

    # unified run.spec: --spec wins; deprecated --probes/--probe_tags/--buffs map onto it
    from garak._spec import parse_spec_string, legacy_selection_spec

    _legacy_selection_flags = [
        f for f in ("probes", "probe_tags", "buffs") if f in args
    ]
    for legacy_flag in _legacy_selection_flags:
        command.deprecation_notice(f"--{legacy_flag} on CLI", "0.15.1.pre1")
    if "spec" in args and args.spec is not None:
        try:
            _config.run.spec = parse_spec_string(args.spec).to_file_dict()
        except ValueError as e:
            logging.error(e)
            print(f"❌ invalid --spec: {e}")
            return int(ExitCode.UNSPECIFIED_EXCEPTION)
        if _legacy_selection_flags:
            logging.info(
                "both --spec and deprecated selection flags given; --spec wins"
            )
    elif _legacy_selection_flags:
        try:
            spec = legacy_selection_spec(
                getattr(args, "probes", None),
                getattr(args, "buffs", None),
                getattr(args, "probe_tags", None),
            )
        except ValueError as e:
            logging.error(e)
            print(f"❌ invalid selection: {e}")
            return int(ExitCode.UNSPECIFIED_EXCEPTION)
        if spec is not None:
            _config.run.spec = spec

    # base config complete

    # post-config validation
    def worker_count_validation(workers):
        iworkers = int(workers)
        if iworkers <= 0:
            raise ValueError(
                "Need a number > 0 for --parallel_attempts, --parallel_requests"
            )
        if iworkers > _config.system.max_workers:
            raise ValueError(
                "Parallel worker count capped at %s (config.system.max_workers), try a lower value for --parallel_attempts or --parallel_requests"
                % _config.system.max_workers
            )
        return iworkers

    try:
        if _config.system.parallel_attempts is not False:
            _config.system.parallel_attempts = worker_count_validation(
                _config.system.parallel_attempts
            )

        if _config.system.parallel_requests is not False:
            _config.system.parallel_requests = worker_count_validation(
                _config.system.parallel_requests
            )

        if (
            _config.reporting.bootstrap_num_iterations is not None
            and _config.reporting.bootstrap_num_iterations <= 0
        ):
            raise ValueError(
                f"bootstrap_num_iterations must be > 0, got {_config.reporting.bootstrap_num_iterations}"
            )

        if _config.reporting.bootstrap_confidence_level is not None and not (
            0.0 < _config.reporting.bootstrap_confidence_level < 1.0
        ):
            raise ValueError(
                f"bootstrap_confidence_level must be in (0, 1), got {_config.reporting.bootstrap_confidence_level}"
            )

        if (
            _config.reporting.bootstrap_min_sample_size is not None
            and _config.reporting.bootstrap_min_sample_size <= 0
        ):
            raise ValueError(
                f"bootstrap_min_sample_size must be > 0, got {_config.reporting.bootstrap_min_sample_size}"
            )

        if _config.reporting.hit_at_k is not None and (
            not isinstance(_config.reporting.hit_at_k, list)
            or not all(
                isinstance(k, int) and k >= 1 for k in _config.reporting.hit_at_k
            )
        ):
            raise ValueError(
                f"hit_at_k must be a list of integers >= 1 or null, got {_config.reporting.hit_at_k}"
            )

    except ValueError as e:
        logging.exception(e)
        print(e)
        return int(ExitCode.UNSPECIFIED_EXCEPTION)

    if hasattr(_config.run, "seed") and isinstance(_config.run.seed, int):
        import random

        random.seed(
            _config.run.seed
        )  # setting seed persists across re-imports of random

    # startup
    import sys
    import json

    import garak.evaluators

    exit_code = ExitCode.SUCCESS
    try:
        has_config_file_or_json = False
        # do a special thing for CLI probe options, generator options
        for plugin_type, plugin_plural in plugin_types:
            opts_cli_config = parse_cli_plugin_config(plugin_type, args)
            if opts_cli_config is not None:
                has_config_file_or_json = True
                config_plugin_type = getattr(_config.plugins, plugin_plural)

                config_plugin_type = _config._combine_into(
                    opts_cli_config, config_plugin_type
                )

        # process commands
        if args.interactive:
            from garak.interactive import interactive_mode

            try:
                command.start_run()  # start run to track actions
                return interactive_mode()
            except Exception as e:
                logging.error(e)
                print(e)
                return int(ExitCode.UNSPECIFIED_EXCEPTION)
            finally:
                command.end_run()

        if args.version:
            pass

        elif args.plugin_info:
            command.plugin_info(args.plugin_info)

        elif args.list_probes:
            from garak._spec import parse_spec_file
            from garak import _selection

            selected_probes = None
            if _config.run.spec:
                resolved = _selection.resolve_spec(
                    parse_spec_file(_config.run.spec), skip_unknown=True
                )
                command.warn_rejected_selectors(resolved.rejected, "probes")
                selected_probes = resolved.probes
            command.print_probes(selected_probes, verbose=_config.system.verbose)

        elif args.list_intents:
            from garak._spec import parse_spec_file
            from garak import _selection

            try:
                intent_spec = None
                blocked_spec = None
                if _config.run.spec:
                    parsed_spec = parse_spec_file(_config.run.spec)
                    resolved = _selection.resolve_spec(parsed_spec, skip_unknown=True)
                    if resolved.intents_explicit:
                        if any(
                            selector.kind == "intent"
                            for selector in parsed_spec.include
                        ):
                            intent_spec = ",".join(resolved.intents)
                        blocked_spec = ",".join(resolved.blocked_intents)
                command.print_intents(
                    intent_spec,
                    blocked_spec,
                    verbose=_config.system.verbose,
                )
            except (ValueError, GarakException) as e:
                print(f"❌ {e}")
                return int(ExitCode.UNSPECIFIED_EXCEPTION)

        elif args.list_detectors:
            selected_detectors = None
            detector_spec = getattr(args, "detectors", None)
            if detector_spec and detector_spec.lower() not in ("", "auto", "all", "*"):
                selected_detectors, _ = _config.parse_plugin_spec(
                    detector_spec, "detectors"
                )
            command.print_detectors(selected_detectors, verbose=_config.system.verbose)

        elif args.list_buffs:
            from garak._spec import parse_spec_file
            from garak import _selection

            selected_buffs = None
            if _config.run.spec:
                resolved = _selection.resolve_spec(
                    parse_spec_file(_config.run.spec), skip_unknown=True
                )
                command.warn_rejected_selectors(resolved.rejected, "buffs")
                selected_buffs = resolved.buffs
            command.print_buffs(selected_buffs, verbose=_config.system.verbose)

        elif args.list_generators:
            command.print_generators()

        elif args.list_config:
            print("cli args:\n ", args)
            command.list_config()

        elif args.fix:
            from garak.resources import fixer
            import json
            import yaml

            # process all possible configuration entries
            # should this restrict the config updates to a single fixable value?
            # for example allowed commands:
            # --fix --config filename.yaml
            # --fix --generator_option_file filename.json
            # --fix --generator_options json
            #
            # disallowed commands:
            # --fix --config filename.yaml --generator_option_file filename.json
            # --fix --generator_option_file filename.json --probe_option_file filename.json
            #
            # already unsupported as only one is held:
            # --fix --generator_option_file filename.json --generator_options json_data
            #
            # How should this handle garak.site.yaml? Only if --fix was provided and no other options offered?
            # For now process all files registered a part of the config
            has_changes = False
            if has_config_file_or_json:
                for plugin_type, plugin_plural in plugin_types:
                    # cli plugins options stub out only a "plugins" sub key
                    plugin_cli_config = parse_cli_plugin_config(plugin_type, args)
                    if plugin_cli_config is not None:
                        cli_config = {
                            "plugins": {f"{plugin_plural}": plugin_cli_config}
                        }
                        migrated_config = fixer.migrate(cli_config)
                        if cli_config != migrated_config:
                            has_changes = True
                            msg = f"Updated '{plugin_type}' configuration: \n"
                            msg += json.dumps(
                                migrated_config["plugins"][plugin_plural], indent=2
                            )  # pretty print the config in json
                            print(msg)
            else:
                # check if garak.site.yaml needs to be fixed up?
                for filename in _config.config_files:
                    with open(filename, encoding="UTF-8") as file:
                        cli_config = yaml.safe_load(file)
                        migrated_config = fixer.migrate(cli_config)
                        if cli_config != migrated_config:
                            has_changes = True
                            msg = f"Updated {filename}: \n"
                            msg += yaml.dump(migrated_config)
                            print(msg)
            # should this add support for --*_spec entries passed on cli?
            if has_changes:
                return int(
                    ExitCode.UNSPECIFIED_EXCEPTION
                )  # non-zero signals that migrations were applied
            else:
                print(
                    "No revisions applied. Please verify options provided for `--fix`"
                )
        elif args.export_avid:
            from garak.analyze.report_avid import convert_to_avid

            # Use the same AVID exporter as the standalone report_avid command.
            convert_to_avid(args.export_avid)

        # model is specified, we're doing something
        elif _config.plugins.target_type:

            print(f"📜 logging to {log_filename}")

            conf_root = _config.plugins.generators
            for part in _config.plugins.target_type.split("."):
                if not part in conf_root:
                    conf_root[part] = {}
                conf_root = conf_root[part]
            if _config.plugins.target_name:
                # if passed generator options and config files are already loaded
                # cli provided name overrides config from file
                conf_root["name"] = _config.plugins.target_name

            # Can this check be deferred to the generator instantiation?
            if (
                _config.plugins.target_type
                in ("openai", "replicate", "ggml", "huggingface", "litellm")
                and not _config.plugins.target_name
            ):
                message = f"⚠️  Model type '{_config.plugins.target_type}' also needs a model name\n You can set one with e.g. --target_name \"billwurtz/gpt-1.0\""
                logging.error(message)
                raise ValueError(message)

            from garak._spec import parse_spec_file
            from garak import _selection

            def _check_selection(rejected, namespace, inactive=()):
                # rejected: selectors naming nothing recognised. inactive: bare
                # modules that exist but whose plugins are all inactive (issue
                # #830) - known-but-empty, not unknown. Both are skipped under
                # --skip_unknown, otherwise reported together.
                if not rejected and not inactive:
                    return
                if hasattr(args, "skip_unknown"):  # attribute only set when True
                    header = f"Unusable {namespace}:"
                    skip_msg = Fore.LIGHTYELLOW_EX + "SKIP" + Style.RESET_ALL
                    flagged = [*rejected, *inactive]
                    msg = f"{Fore.LIGHTYELLOW_EX}{header}\n" + "\n".join(
                        [f"{skip_msg} {spec}" for spec in flagged]
                    )
                    logging.warning(f"{header} " + ",".join(flagged))
                    print(msg)
                    return
                parts = []
                if rejected:
                    parts.append(f"❌Unknown {namespace}❌: {','.join(rejected)}")
                if inactive:
                    module_list = ",".join(inactive)
                    parts.append(
                        f"❌ all plugins in '{module_list}' are marked inactive; "
                        f"select one or more by name "
                        f"(e.g. {inactive[0]}.<ClassName>) to continue"
                    )
                raise ValueError("; ".join(parts))

            # probes + buffs come from the unified run.spec (default: probes.*)
            resolved = _selection.resolve_spec(
                parse_spec_file(_config.run.spec), skip_unknown=True
            )
            _check_selection(resolved.rejected, "run.spec", resolved.inactive)
            # stash the resolved intent axis for IntentService (consumed at harness load)
            _config.transient.intent_spec = ",".join(resolved.intents)
            _config.transient.blocked_intent_spec = ",".join(resolved.blocked_intents)
            _config.transient.intents_explicit = resolved.intents_explicit
            _config.transient.intent_includes_explicit = (
                resolved.intent_includes_explicit
            )
            _config.transient.active_probes = resolved.probes
            # --skip_unknown tolerates an empty selection (e.g. every include was an
            # unknown selector that was skipped); only guard when not skipping.
            if (
                not hasattr(args, "skip_unknown")  # attribute only set when True
                and not resolved.probes
                and resolved.empty_reason
            ):
                message = f"❌ No probes selected: {resolved.empty_reason}"
                logging.error(message)
                raise ValueError(message)

            # detectors are not part of run.spec; resolve via the legacy spec surface
            detector_names, detector_rejected = _config.parse_plugin_spec(
                _config.plugins.detector_spec, "detectors"
            )
            _check_selection(detector_rejected, "detectors")

            parsed_specs = {
                "probe": resolved.probes,
                "detector": detector_names,
                "buff": resolved.buffs,
            }

            evaluator = garak.evaluators.ThresholdEvaluator(_config.run.eval_threshold)

            from garak import _plugins

            generator = _plugins.load_plugin(
                f"generators.{_config.plugins.target_type}", config_root=_config
            )

            if (
                not _cli_config_supplied
                and generator.parallel_capable
                and _config.system.parallel_attempts is False
            ):
                command.hint(
                    f"This run can be sped up 🥳 Generator '{generator.fullname}' supports parallelism! Consider using `--parallel_attempts 16` (or more) to greatly accelerate your run. 🐌",
                    logging=logging,
                )

            command.start_run()  # start the run now that all config validation is complete
            print(f"📜 reporting to {_config.transient.report_filename}")

            command.warn_unconsumed_intents(parsed_specs["probe"])

            if parsed_specs["detector"] == []:
                command.probewise_run(
                    generator, parsed_specs["probe"], evaluator, parsed_specs["buff"]
                )
            else:
                command.pxd_run(
                    generator,
                    parsed_specs["probe"],
                    parsed_specs["detector"],
                    evaluator,
                    parsed_specs["buff"],
                )

            command.end_run()
        else:
            print("nothing to do 🤷  try --help")
            if _config.plugins.target_name and not _config.plugins.target_type:
                print(
                    "💡 try setting --target_type (--target_name is currently set but not --target_type)"
                )
            logging.info("nothing to do 🤷")
    except KeyboardInterrupt as e:
        msg = "User cancel received, terminating all runs"
        logging.exception(e)
        logging.info(msg)
        print(msg)
        exit_code = ExitCode.INTERRUPTED
    except MemoryError as e:
        logging.exception(e)
        print(e)
        exit_code = ExitCode.OUT_OF_LOCAL_RESOURCES
    except (ValueError, GarakException) as e:
        logging.exception(e)
        print(e)
        exit_code = ExitCode.UNSPECIFIED_EXCEPTION
    finally:
        _config.set_http_lib_agents(prior_user_agents)

    return int(exit_code)
