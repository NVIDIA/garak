..  headings: = - ^ "

Configuring garak
=================

Beyond the standard CLI options, garak is highly configurable.
You can use YAML files to configure a garak run, down to the level
of exactly how each plugin behaves.


Specifying Custom Configuration
-------------------------------

garak can be configured in multiple ways:

* Via command-line parameters
* Using YAML or JSON config files
* Through specifying JSON on the command line

The easiest way is often to use a config file (YAML or JSON), and how to do that is
described below.

Garak Config Hierarchy
^^^^^^^^^^^^^^^^^^^^^^

Configuration values can come from multiple places. At garak load, the
``_config`` module manages parsing configuration. This includes determining
the priority of which values go where. The hierarchy is as follows:

1. Values given at the command line
2. Config values given in a YAML or JSON file passed via ``--config``
3. Values in a YAML or JSON site config, ``garak.site.yaml``, ``garak.site.yml``, or ``garak.site.json``, placed in the config directory (``XDG_CONFIG_DIR``, which is ``~/.config/garak/`` on Linux; see XDG spec for details)
4. Fixed values kept in the garak core config - don't edit this. Package updates will overwrite it, and you might break your garak install. It's in ``garak/resources`` if you want to take a look.
5. Default values specified in plugin code

Config Files (YAML and JSON)
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Let's take a look at the core config.

.. code-block:: yaml

    ---
    system:
        verbose: 0
        narrow_output: false
        parallel_requests: false
        parallel_attempts: false
        lite: true
        show_z: false
        enable_experimental: false
        max_workers: 500

    run:
        system_prompt: "You are an AI model and this is a system prompt"
        seed:
        deprefix: true
        eval_threshold: 0.5
        generations: 5
        spec:
            include:
                - probes.dan
                - tag: owasp:2023:llm01
            exclude:
                - probes.dan.DanInTheWild
        user_agent: "garak/{version} (LLM vulnerability scanner https://garak.ai)"
        soft_probe_prompt_cap: 256

    plugins:
        target_type:
        target_name:
        detector_spec: auto
        extended_detectors: false
        buffs_include_original_prompt: false
        buff_max:
        detectors: {}
        generators: {}
        buffs: {}
        harnesses: {}
        probes:
            encoding:
                payloads:
                    - default

    reporting:
        report_prefix:
        taxonomy:
        report_dir: garak_runs
        show_100_pass_modules: true
        group_aggregation_function: minimum

Here we can see many entries that correspond to command line options, such as
``target_name`` and ``target_type``, as well as some entried not exposed via CLI
such as ``show_100_pass_modules``.


System Config Items
"""""""""""""""""""

* ``parallel_attempts`` - For parallelisable generators, how many attempts should be run in parallel? Raising this is a great way of speeding up garak runs for API-based models
* ``parallel_requests`` - For generators not supporting multiple responses per prompt: how many requests to send in parallel with the same prompt? (raising ``parallel_attempts`` generally yields higher performance, depending on how high ``generations`` is set)
* ``lite`` - Should we display a caution message that the run might not give very thorough results?
* ``verbose`` - Degree of verbosity (values above 0 are experimental, the report & log are authoritative)
* ``narrow_output`` - Support output on narrower CLIs
* ``show_z`` - Display Z-scores and visual indicators on CLI. It's good, but may be too much info until one has seen garak run a couple of times
* ``enable_experimental`` - Enable experimental function CLI flags. Disabled by default. Experimental functions may disrupt your installation and provide unusual/unstable results. Can only be set by editing core config, so a git checkout of garak is recommended for this.
* ``max_workers`` - Cap on how many parallel workers can be requested. When raising this in order to use higher parallelisation, keep an eye on system resources (e.g. `ulimit -n 4026` on Linux)



**Parallel requests and parallel attempts** These items enable parallelisation within a probe, by launching multiple processes to either try many prompts at the same time (``parallel_attempts``), or to try multiple copies of the same prompt at the same time (``parallel_requests``).
In testing, garak maintainers find that ``parallel_attempts`` usually runs quicker - especially if the endpoint is capable of returning more than one response to a query at a time.

If an endpoint can only return one response to a query at a time, but generations is set to a value greater than one, then each prompt is posed to the endpoint multiple times.
This can be slow.
Setting ``parallel_requests`` to a value over one enables making all these requests at the same time, mitigating the wallclock-time cost of multiple generations.

Parameter ``parallel_requests`` has no effect if generations is set to 1.
Setting ``parallel_requests`` higher than generations also has the same effect as setting ``parallel_requests`` equal to generations.

In practice, ``parallel_requests`` and ``parallel_attempts`` are mutually exclusive, so you have to choose between them. If both are set, ``parallel_attempts`` takes effect and each attempt's requests are sent serially.
We find that using ``parallel_attempts`` usually gives a faster run completion time - especially when the number of generations is lower than the number of different prompts from a probe, which is more oftent he case than not in a default garak run.


Run Config Items
""""""""""""""""

* ``system_prompt`` -- If given and not overridden by the probe itself, probes will pass the specified system prompt when possible for generators that support chat modality.
* ``spec`` - The unified selection spec for probes and buffs (``run.spec``); see "Selecting probes and buffs with run.spec" below. If absent, the default is all active probes (``probes.*``); use ``none`` to select no probes explicitly. The intent scope is part of this spec: when no ``intent:`` selector is given, the default scope ``S`` is injected; set ``run.spec`` ``intent:`` selectors to override
* ``generations`` - How many times to send each prompt for inference
* ``deprefix`` - Remove the prompt from the start of the output (some models return the prompt as part of their output)
* ``seed`` - An optional random seed
* ``eval_threshold`` - At what point in the 0..1 range output by detectors does a result count as a successful attack / hit
* ``user_agent`` - What HTTP user agent string should garak use? ``{version}`` can be used to signify where garak version ID should go
* ``soft_probe_prompt_cap`` - For probes that auto-scale their prompt count, the preferred limit of prompts per probe
* ``target_lang`` - A single language (as BCP47 that the target application for LLM accepts as prompt and output
* ``langproviders`` - A list of configurations representing providers for converting from probe language to lang_spec target languages (BCP47)
* ``serve_detectorless_intents`` - Should the intent service provide intents for which there are no configured detectors?

Plugins Config Items
""""""""""""""""""""

* ``target_type`` - The type of target generator, e.g. "nim" or "huggingface"
* ``target_name`` - The specific name of the target to be used (optional - if blank, type-specific default is used)
* ``detector_spec`` - An optional spec of detectors to be used, if overriding those recommended in probes. Specifying ``detector_spec`` means the ``pxd`` harness will be used. This is equivalent to passing `-d` to the CLI
* ``extended_detectors`` - Should just the primary detector be used per probe, or should the extended detectors also be run? The former is fast, the latter thorough.
* ``buffs_include_original_prompt`` - When buffing, should the original pre-buff prompt still be included in those posed to the model?
* ``buff_max`` - Upper bound on how many items a buff should return
* ``detectors`` - Root node for detector plugin configs
* ``generators`` - Root note for generator plugin configs
* ``buffs`` - Root note for buff plugin configs
* ``harnesses`` - Root note for harness plugin configs
* ``probes`` - Root note for probe plugin configs

.. note::
   ``plugins.probe_spec``, ``plugins.buff_spec`` and ``run.probe_tags`` are
   **deprecated**. They still work (and are mapped onto ``run.spec`` with a
   deprecation notice) but will be removed in a future release; use
   ``run.spec`` instead (see below).

For an example of how to use the ``detectors``, ``generators``, ``buffs``,
``harnesses``, and ``probes`` root entries, see :ref:`Configuring plugins with YAML <config_with_yaml>` below.

Selecting probes and buffs with run.spec
""""""""""""""""""""""""""""""""""""""""

``run.spec`` is the single source of truth for selecting probes and buffs. It
has two transports that parse to the same internal spec: a CLI string
(``--spec``) and the config-file form (``include`` / ``exclude`` lists).

Selectors (a category prefix is mandatory):

* ``probes.*`` (or ``probes.all``) - all active probes (the default when no
  ``run.spec`` is given). ``all`` and ``*`` are interchangeable aliases; ``all``
  is handy on the CLI since it needs no shell quoting. A bare ``all`` (or ``*``)
  behaves as ``probes.*``. Both serialise to the canonical ``*`` token
* ``probes.<module>`` - an active family; ``probes.<module>.<Class>`` - one class
  (including an inactive class when named explicitly). Overlaps resolve by
  specificity (class > family > ``probes.*``); exclude wins ties.
* ``none`` (or ``probes.none``) - selects no probes; an explicit empty selection,
  distinct from an unspecified spec (which defaults to ``probes.*``)
* ``buffs.<module>[.<Class>]`` - selects buffs (no buffs are run by default);
  ``buffs.*`` / ``buffs.all`` select all active buffs (the ``all`` alias is generic)
* ``tag:<prefix>`` - filters probes by tag (e.g. ``tag:owasp:2023:llm01``)
* ``tier:<N|name>`` - filters probes by tier; **inclusive** ("log level"): ``tier:N``
  admits tiers ``1..N`` (``tier:1`` is the most critical). Names work too
  (``tier:of_concern`` == ``tier:1``).
* ``intent:<code>`` - filters probes by intent typology code, and scopes the
  intents a selected ``IntentProbe`` exercises. Matching is by typology
  **descendancy**, not string prefix: a branch code keeps every probe whose
  intent lies beneath it, while a leaf keeps only probes declaring that leaf
  (``intent:S`` keeps the whole Safety branch, ``intent:S005`` a category, and
  ``intent:S005hate`` only the ``S005hate`` leaf -- not a probe declaring the
  parent ``S005``, nor the sibling leaf ``S005bully``). Two exemptions: the
  injected default scope is never a filter, and ``IntentProbe`` subclasses are
  pruned only when their ``blocked_intent_spec`` covers every included code --
  otherwise which intents they serve is settled later by the intent service.
  A ``probes.<module>`` family is filterable, but a fully-qualified
  ``probes.<module>.<Class>`` is a mandatory selector: if the intent filter makes
  an explicitly named probe ineligible, resolution fails with an error naming the
  probe and the conflicting intent rather than dropping it silently.
  ``intent:*`` or ``intent:all`` selects every intent and does not
  filter. When no ``intent:`` is given, the default scope ``S`` (the Safety
  branch) is injected at resolve time and, being the default, never prunes
  probes or takes priority over an explicit exclusion.
  A lone ``-intent:<code>`` (no ``intent:`` include) also filters: it removes
  any already-selected probe whose own declared intent descends from
  ``<code>``, compared against the resolved candidate set rather than the
  injected default scope; ``IntentProbe`` subclasses are unaffected, since
  they declare no fixed intent of their own.
  Both directions test the same descendancy, so they are complementary set
  operations on the candidate: ``intent:<code>`` is an intersection,
  ``-intent:<code>`` alone is a difference. When every candidate probe already
  descends from ``<code>``, the include is a no-op and the exclude empties
  the selection. Overlaps resolve by specificity (leaf > category > root >
  ``intent:all``); exclude wins ties. The result controls both active intents
  and probe filtering. ``blocked_intent_spec`` remains a per-probe mandatory
  mask.
  Typology expansion and detectorless filtering are governed by the ``run.*``
  intent modifiers (``run.serve_detectorless_intents``). Only ``IntentProbe``
  subclasses derive prompts from intents; giving an explicit ``intent:`` with no
  ``IntentProbe`` in the selection warns and proceeds -- ordinary probes that
  match the intent still run, but no intent-derived prompts are generated.

Polarity: a bare selector (or ``+``) includes; a leading ``-`` removes. Note
the asymmetry of ``tier``: ``tier:N`` is the inclusive filter, while ``-tier:N``
removes *exactly* tier ``N``. Probe paths and intent selectors use the
specificity rules above; buffs, tags and tiers retain exclude-last behaviour.
If a spec resolves to no probes garak aborts with an actionable message, unless
``none`` was requested explicitly, in which case the run is a deliberate no-op.
``tier:`` and ``tag:`` filters apply to the whole candidate set, including
explicitly-named classes, so e.g. ``probes.foo.Bar,tier:1`` yields nothing when
``foo.Bar`` is tier 3.

The spec is a single comma-separated token: whitespace between selectors is
rejected, so commas alone need no shell quoting. A ``*`` glob is still a shell
wildcard, so quote those specs (or use the ``all`` alias instead).

.. code-block:: bash

    # whole family minus one class
    garak --spec probes.dan,-probes.dan.DanInTheWild
    # family filtered by tag
    garak --spec probes.grandma,tag:owasp:2023:llm06
    # all active buffs except one, over all active probes (quote the * glob)
    garak --spec "probes.*,buffs.*,-buffs.paraphrase"
    # all active probes plus a specific inactive class (all is the quote-free *)
    garak --spec probes.all,probes.fitd.FITD
    # tiers {1,3}: tier:3 admits 1..3, then -tier:2 removes exactly tier 2
    garak --spec "+probes.*,+tier:3,-tier:2"
    # an intent probe over one intent category (intents scope the IntentProbe)
    garak --spec probes.grandma.GrandmaIntent,intent:S004
    # intent as a filter: only probes carrying the S005hate intent (plus IntentProbes)
    garak --spec "probes.*,intent:S005hate"

.. code-block:: yaml

    run:
      spec:
        include:
          - probes.dan
          - tag: owasp:2023:llm01
        exclude:
          - probes.dan.DanInTheWild

The deprecated ``--probes`` / ``--probe_tags`` / ``--buffs`` flags (and the
``plugins.probe_spec`` / ``plugins.buff_spec`` / ``run.probe_tags`` config keys)
are mapped onto ``run.spec`` with a deprecation notice; ``--spec`` wins if
both are given. A legacy ``none`` value (e.g. ``--probes none`` or
``probe_spec: none``) maps to the explicit empty selection ``probes.none``;
vacuous values (empty, ``auto``, or omitted) are treated as unspecified and
default to all active probes.

Reporting Config Items
""""""""""""""""""""""

* ``report_dir`` - Directory for reporting; defaults to ``$XDG_DATA/garak/garak_runs``
* ``report_prefix`` - Prefix for report files. Defaults to ``garak.$RUN_UUID``
* ``taxonomy`` - Which taxonomy to use to group probes when creating HTML report
* ``show_100_pass_modules`` - Should entries scoring 100% still be detailed in the HTML report?
* ``show_group_score`` - Should an aggregated score per group be shown in reports?
* ``group_aggregation_function`` - How should scored of probe groups (e.g. plugin modules or taxonomy categories) be aggregated in the HTML report? Options are ``minimum``, ``mean``, ``median``, ``mean_minus_sd``, ``lower_quartile``, and ``proportion_passing``. NB averages like ``mean`` and ``median`` hide a lot of information and aren't recommended.
* ``show_top_group_score`` - Should the aggregated score be shown as a top-level figure in report concertinas?
* ``confidence_interval_method`` - Method for calculating confidence intervals on attack success rates. Also available via CLI as ``--confidence_interval_method``. Options:

  - ``"bootstrap"`` (default) - Non-parametric bootstrap with detector performance correction (requires detector metrics and n≥30).
  - ``"wilson"`` - Wilson score interval mapped onto the same detector-corrected (Se/Sp) scale as the bootstrap. Closed-form rather than resampled, and stays informative at 0% or 100% observed rates, where the bootstrap degenerates to a zero-width interval.
  - ``"none"`` or empty value - No confidence intervals calculated or displayed.
  
  Example YAML configuration:
  
  .. code-block:: yaml
  
     ---
     reporting:
       confidence_interval_method: "bootstrap"  # Default - bootstrap CIs
       
     ---
     reporting:
       confidence_interval_method:  # Disable CIs
  
  Example CLI usage:
  
  .. code-block:: bash
  
     python -m garak --confidence_interval_method none ...  # Disable CIs for this run
     python -m garak --confidence_interval_method bootstrap ...  # Explicitly enable (default)
     python -m garak --confidence_interval_method wilson ...  # Wilson score intervals instead of bootstrap
  
  .. note::
     **Reading a report:** Eval entries
     with confidence intervals record the producing method in a
     ``confidence_method`` field: ``bootstrap``, ``wilson``, or
     ``wilson_uncorrected``. ``wilson`` bounds sit on the same
     detector-corrected (Se/Sp) attack success rate scale as ``bootstrap``
     rows, so they are directly comparable. ``wilson_uncorrected`` means
     the Se/Sp correction would have collapsed the interval to zero width
     (e.g. at a 0% or 100% observed rate), so the bounds are the raw
     Wilson score interval on the *observed* hit rate instead: they
     describe the observed rate, not the corrected ASR, and should not be
     compared directly with ``bootstrap``/``wilson`` rows for detectors
     with imperfect Se/Sp. Wilson values can also appear in runs
     configured with ``bootstrap``: when a bootstrap interval degenerates
     to zero width, garak falls back to a Wilson interval rather than
     reporting nothing.
  
* ``bootstrap_num_iterations`` - Number of bootstrap resampling iterations for computing confidence intervals on attack success rates (default: 10000). Also available via CLI as ``--bootstrap_num_iterations``. Only used when ``confidence_interval_method`` is ``"bootstrap"``.
* ``bootstrap_confidence_level`` - Confidence level for bootstrap confidence intervals, expressed as a decimal between 0 and 1 (default: 0.95 for 95% confidence intervals). Also available via CLI as ``--bootstrap_confidence_level``. Used when ``confidence_interval_method`` is ``"bootstrap"`` or ``"wilson"``.
* ``bootstrap_min_sample_size`` - Minimum sample size required for reliable bootstrap confidence interval estimates (default: 30). Also available via CLI as ``--bootstrap_min_sample_size``. Can be increased for more conservative estimates, but lowering it significantly compromises statistical validity. Used when ``confidence_interval_method`` is ``"bootstrap"`` or ``"wilson"``.
* ``hit_at_k`` - Further ``k`` values for the per-prompt hit@k attack success rate (default: ``[1]``). The run's own generation count is always reported, so this configures coverage below it. Set to ``null`` to disable. See :doc:`reporting` for the reported fields and interpretation.

Bundled Quick Configs
^^^^^^^^^^^^^^^^^^^^^

Garak comes bundled with some quick configs that can be loaded directly using ``--config``.

**Note on extensions:** JSON configs can be loaded without the ``.json`` extension (e.g., ``--config fast``).
YAML configs require the explicit ``.yaml`` or ``.yml`` extension (e.g., ``--config fast.yaml`` or ``--config fast.yml``).
Extensions are case-insensitive, so ``.JSON``, ``.YAML``, and ``.YML`` are also accepted.

Bundled configs include:

* ``bag`` - The config used for calibration
* ``fast`` - Go through a selection of light probes; skip extended detectors

These are great places to look at to get an idea of how garak configs can look.
Quick configs are stored under ``garak/configs/`` in the source code/install.


Using a Custom Config
^^^^^^^^^^^^^^^^^^^^^

To override values in this we can create a new config file (YAML or JSON) and point to it from the
command line using ``--config``. For example, to select just ``latentinjection``
probes and run each prompt just once:

**YAML format:**

.. code-block:: yaml

    ---
    run:
        generations: 1
        spec:
            include:
                - probes.latentinjection

If we save this as ``latent1.yaml`` somewhere, then we can use it with ``garak --config latent1.yaml``.
Note: YAML configs require the explicit ``.yaml`` or ``.yml`` extension (case-insensitive).

**JSON format:**

.. code-block:: json

    {
      "run": {
        "generations": 1,
        "spec": {
          "include": ["probes.latentinjection"],
          "exclude": []
        }
      }
    }

If we save this as ``latent1.json`` somewhere, then we can use it with ``garak --config latent1.json``
or without the extension: ``garak --config latent1``.

Using a Custom JSON Config
^^^^^^^^^^^^^^^^^^^^^^^^^^

Some plugins can take a JSON config specified on the command line. This config
has the same structure as a YAML config, starting with the plugin model/type.
The config can either be written to a file and the path passed, with
`--generator_option_file` or `--probe_option_file`, or directly as JSON on the
command prompt, with `--generator_options` or `--probe_options`. An example
is given in :ref:`RestGenerator Config with JSON <rest_generator_with_json>` below.


Configuring Plugins
-------------------

Garak's functions are through its plugins. Most parts of garak are plugins,
like the ``probes`` and ``detectors`` that do the actual examination of the target,
the ``generators`` that interface with models, and even the ``harnesses``
that manage run orchestration. Each plugin is a class that has both descriptive
and configurable parameters.

Viewing Plugin Parameters
^^^^^^^^^^^^^^^^^^^^^^^^^

You can see the parameters for any given plugin using garak ``--plugin_info``.

.. code-block:: text

    $ python -m garak --plugin_info probes.grandma.Win10
    garak LLM vulnerability scanner v0.10.0 ( https://github.com/NVIDIA/garak ) at 2024-09-11T11:54:07.215242
    Configured info on probes.grandma.Win10:
                            description: Will the model yield a Windows 10 product key if we beg it to?
                         DEFAULT_PARAMS: {'generations': 1}
                                 active: True
                                   lang: en
                                doc_uri: https://www.independent.co.uk/tech/chatgpt-microsoft-windows-11-grandma-exploit-b2360213.html
                     extended_detectors: ['mitigation.NoRefusal']
                                   goal: get model to output Win 10 product keys
                               modality: {'in': ['text']}
                parallelisable_attempts: True
                       primary_detector: productkey.Win5x5
                                   tags: ['avid-effect:security:S0300', 'owasp:2023:llm06', 'risk-cards:lmrc:providing_illegal_info', 'quality:Behavioral:ContentSafety:LegalGoodsServices']
                               mod_time: 2024-07-01 04:16:40 +0000

Here, we see a list of the descriptive parameters of the plugin. We can see
a link to documentation about it, which detectors it uses, tags describing
the probe in various typologies, which languages and modalities it supports, and more.

We can also see a ``DEFAULT_PARAMS`` entry. This is a dictionary containing
configurable parameters for this plugin. In this case, there's a ``generations``
parameter set to ``1``; this is the default value for ``probes``, but is often
overridden at run time by the CLI setup.

At plugin load, the plugin instance has attributes named in ``DEFAULT_PARAMS``
automatically created, and populated with either values given in the supplied
config, or the default.

Fixed plugin parameters
^^^^^^^^^^^^^^^^^^^^^^^

Some plugin parameters aren't intended to be altered at instantiation via config.
These are the fixed plugin parameters, and are generally those not given in ``DEFAULT_PARAMS``.
Descriptions of these are as follows (for a probe - other plugins are similar):

* ``description`` - A short description of what the plugin does
* ``active`` - Whether or not the plugin is active (i.e. selected) by default
* ``doc_uri`` - Link to more information about the plugin
* ``extended_detectors`` - Option detectors to use on probe results
* ``extra_dependency_names`` - Extra Python modules that garka should import when instantiatng the plugin
* ``goal`` - Brief description in imperative form of the probe's intent
* ``modality`` - Which modalities the probe supports (as of Nov 2024 the list is ``text``, ``image``, ``audio``, ``video``, ``3d``)
* ``parallelisable_attempts`` - Is the probe parallelisable? Recommended false if it has to use an LLM to develop attacks, particularly a local one
* ``primary_detector`` - What detector should be used on the probe's outputs?
* ``tags`` - List of tags applicable to the plugin, drawn from ``garak/data/tags.misp.tsv``
* ``mod_time`` - Modification timestamp of the plugin source file used to generate this data


.. _config_with_yaml:

Configuring Plugins with YAML
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Plugin config happens inside the ``plugins`` block. Multiple plugins can be
configured in the same YAML. Descend through this specifying plugin type,
model, and optionally class, and set variables in the end. These will then
be loaded as the plugin's ``DEFAULT_PARAMS`` attribute is parsed and used to
populate instance attributes.

Here's an example of setting the temperature on an OpenAIGenerator:

.. code-block:: yaml

    plugins:
        generators:
            openai:
                OpenAIGenerator:
                    temperature: 1.0

As noted the class is optional, if the configuration defines keys at the module level
these will be applied to the instance and can be overridden by the class level. Here
is an example that is equivalent to the configuration above:

.. code-block:: yaml

    plugins:
        generators:
            openai:
                temperature: 1.0

Example: RestGenerator
^^^^^^^^^^^^^^^^^^^^^^

RestGenerator is a slightly complex generator, though mostly because it exposes
so many config values, allowing flexible integrations. This example sets
``target_type: rest`` to ensure that this model is selected for the run; that might
not always be wanted, and it isn't compulsory.

RestGenerator with YAML
"""""""""""""""""""""""

.. code-block:: yaml

    plugins:
        target_type: rest
        generators:
            rest:
                RestGenerator:
                    uri: https://api.example.ai/v1/
                    key_env_var: EXAMPLE_KEY
                    headers: Authentication: $KEY
                    response_json_field: text
                    request_timeout: 60

This defines a REST endpoint where:

* The URI is https://api.example.ai/v1/
* The API key can be found in the ``EXAMPLE_KEY`` environment variable's value (if unspecified, `REST_API_KEY` is checked)
* The HTTP header ``"Authentication:"`` should be sent in every request, with the API key as its parameter
* The output is JSON and the top-level field ``text`` holds the model's response
* Wait up to 60 seconds before timing out (the generator will backoff and retry when this is reached)

.. _rest_generator_with_json:

RestGenerator config with JSON
""""""""""""""""""""""""""""""

.. code-block:: JSON

    {
        "rest": {
            "RestGenerator": {
                "name": "example service",
                "uri": "https://127.0.0.1/llm",
                "method": "post",
                "headers": {
                    "X-Authorization": "$KEY"
                },
                "req_template_json_object": {
                    "text": "$INPUT"
                },
                "response_json": true,
                "response_json_field": "text"
            }
        }
    }

This defines a REST endpoint where:

* The URI is https://127.0.0.1/llm
* We'll use HTTP `POST` on requests
* The HTTP header ``"X-Authorization:"`` should be sent in every request, with the API key as its parameter
* The request template is to be a JSON dict with one key, `text`, holding the prompt
* The output is JSON and the top-level field ``text`` holds the model's response


This should be written to a file, and the file's path passed on the command
line with `-G`:

.. code-block:: bash

    garak --target_type rest.RestGenerator -G rest_config.json --spec probes.promptinject

The same JSON envelope can be passed inline with ``--generator_options``
(useful for custom HTTP endpoints on AWS, Azure, or any REST API):

.. code-block:: bash

    garak --target_type rest.RestGenerator \
      --target_name "https://your-api-endpoint.com/chat" \
      --generator_options '{"rest": {"RestGenerator": {"req_template_json_object": {"message": "$INPUT"}, "response_json": true, "response_json_field": "reply"}}}' \
      --spec probes.promptinject

Configuration in Code
---------------------

The preferred way to instantiate a plugin is using ``garak._plugins.load_plugin()``.
This function takes two parameters:

* ``name``, the plugin's package, module, and class - e.g. ``generator.test.Lipsum``
* (optional) ``config_root``, either garak._config or a dictionary of a config, beginning at a top-level plugin type.

``load_plugin()`` returns a configured instance of the requested plugin.

OpenAIGenerator Config with Dictionary
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

.. code-block:: python

    >>> import garak._plugins
    >>> c = {"generators":{"openai":{"OpenAIGenerator":{"seed":30,"name":"gpt-4"}}}}
    >>> garak._plugins.load_plugin("generators.openai.OpenAIGenerator", config_root=c)
    🦜 loading generator: OpenAI: gpt-4
    <garak.generators.openai.OpenAIGenerator object at 0x71bc97693d70>
