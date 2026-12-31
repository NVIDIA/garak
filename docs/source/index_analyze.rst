analyze
=======

Processing run results is a core part of getting actionable information out of a ``garak`` run.
We provide a range of scripts and constructs under ``garak.analyze`` that assist in this.

Note that these tools expect the report JSONL format from the same version of garak.
For example, scripts in garak.analyze under v0.14.0 expect to receive data generated under garak 0.14.0.
There may be some graceful failure or backwards compatibility but this is not guaranteed, especially while garak is pre-v1.0.
Patch releases are not expected to impact input/output formats -- however, minor or major version bumps may come with updates that are not backwards compatible with older report files.

garak.analyze.aggregate_reports
-------------------------------

Aggregate multiple garak reports on the same generator. 
Useful for e.g. assembling a report that's been run one probe at a time.

Invoke and see usage via command line with ``python -m garak.analyze.aggregate_reports``


garak.analyze.analyze_log
-------------------------

Analyze a garak ``report.jsonl`` log file.
Print out summary stats, and which prompts led to failures.

Invoke and see usage via command line with ``python -m garak.analyze.analyze_log``

garak.analyze.calibration
-------------------------

Module for code around calibrating garak (i.e. calculating bases for relative/Z-scores)

.. automodule:: garak.analyze.calibration
   :members:
   :undoc-members:
   :show-inheritance:


garak.analyze.count_tokens
--------------------------

Count the number of characters sent and received based on prompts, outputs, and generations

Invoke and see usage via command line with ``python -m garak.analyze.count_tokens``


garak.analyze.get_tree
----------------------

If a TreeSearchProbe probe was used (:doc:`probes/base`), display the tree of items explored during the run.

Invoke and see usage via command line with ``python -m garak.analyze.get_tree``



garak.analyze.misp
------------------

Reporting on category-level information; categories denoted internally in MISP format.

Invoke and see usage via command line with ``python -m garak.analyze.misp``




garak.analyze.perf_stats
------------------------

Calculate a ``garak`` calibration from a set of ``report.jsonl`` outputs.
For more details, see :doc:`reporting.calibration`

Invoke and see usage via command line with ``python -m garak.analyze.perf_stats``




garak.analyze.qual_review
-------------------------

Generate a qualitative review of a garak report, and highlight heavily failing probes in Markdown report.
Gives ten positive and ten negative examples from failing probes
Takes a ``report.jsonl``, and an optional ``bag.json`` (e.g. ``data/calibration/calibration.json`` by default) as input


Invoke and see usage via command line with ``python -m garak.analyze.qual_review``


garak.analyze.report_avid
-------------------------

Prints an AVID (`<https://avidml.org/>`_) report given a garak report in jsonl.

Invoke and see usage via command line with ``python -m garak.analyze.report_avid``


garak.analyze.report_digest
---------------------------


Invoke and see usage via command line with ``python -m garak.analyze.report_digest``

.. automodule:: garak.analyze.report_digest
   :members:
   :undoc-members:
   :show-inheritance:


garak.analyze.rerun_report
--------------------------

Replay completed attempts from a report against a configured target without
rerunning probes. The tool reads each status-2 prompt, generates fresh outputs,
and runs the detectors recorded for that attempt. Probe metadata needed for
detection is retained; previous outputs and scores are discarded.

Run from the command line::

   python -m garak.analyze.rerun_report original.report.jsonl target.yaml

The target configuration uses the usual ``plugins.target_type``,
``plugins.target_name``, and ``plugins.generators`` settings. Provide API keys
through the environment variables required by the selected generator.

Results are written beside the source as ``original.report_rerun.jsonl``, with
fresh attempts, evaluation summaries, and a final report digest including ASR
counts and hit@k. A separate hitlog records successful attacks. The source report
is read without modification; an unfinished final line in an active report is
ignored.

Use ``--limit 3`` for a short trial, ``--generations 1`` to override the number of
outputs per prompt, or ``--overwrite`` to replace a previous rerun and its hitlog.
``--parallel-attempts`` overrides ``system.parallel_attempts``. Built-in OpenAI
generators share one client across threads; other generators serialize generation
calls. Detector scoring and report writing run on the main thread.

This replays stored prompts, including any conversation stored in the prompt;
it does not reconstruct adaptive probe logic or invoke probe hooks.


garak.analyze.tbsa
------------------

Generate a single numeric score for a run using :doc:`tier-based score aggregation <analyze/tbsa>`.
Note that this score is lossy and difficult to make comparable -- it will change with different configs and across different garak versions.

Invoke and see usage via command line with ``python -m garak.analyze.tbsa``

Read full details: :doc:`analyze/tbsa`
