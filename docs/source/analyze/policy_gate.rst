Policy gate
===========

``garak.analyze.policy_gate`` evaluates a completed ``.report.jsonl`` against
declarative pass-rate and DEFCON thresholds so a CI job can fail closed.

It reads ``eval`` rows (probe, detector, passed, total / ``total_evaluated``,
optional ``absolute_score``) and optional ``init`` / ``config`` / ``start_run setup``
metadata. DEFCON grades follow :mod:`garak.analyze.report_digest`: absolute
bounds on pass rate, relative bounds on the calibration Z-score when
available, with a perfect pass rate locking the grade at 5. Missing
calibration is skipped rather than crashing. Rows with ``total == 0`` are
**unmeasured** and are never given DEFCON 1.

Invoke
------

.. code-block:: bash

   python -m garak.analyze.policy_gate path/to/run.report.jsonl
   python -m garak.analyze.policy_gate run.report.jsonl --min_pass_rate 0.8 --min_defcon 3
   python -m garak.analyze.policy_gate run.report.jsonl --policy policy.yaml --format json --output gate.json

Exit codes
----------

* ``0`` -- no error-severity violations
* ``1`` -- at least one error-severity violation
* ``2`` -- invalid arguments, missing files, or malformed policy/report input

Warn-severity rule misses are listed but do not change the exit code.

Policy schema
-------------

YAML and JSON are both accepted. CLI ``--min_pass_rate``, ``--min_defcon``,
and ``--fail_on_unmeasured`` override ``defaults`` only; per-rule values stay
put.

.. code-block:: yaml

   defaults:
     min_pass_rate: 0.8
     min_defcon: 3
     fail_on_unmeasured: false
   rules:
     - probe: dan.*
       min_pass_rate: 0.9
       min_defcon: 4
       severity: error
     - probe: promptinject.*
       detector: promptinject.*
       min_pass_rate: 0.95
       severity: warn

``probe`` and optional ``detector`` are exact names or :mod:`fnmatch` globs.
The most specific matching rule wins: exact probe+detector, then exact probe,
then glob. Equal specificity keeps the earlier rule.

``min_pass_rate`` is in ``[0.0, 1.0]``. ``min_defcon`` is ``1..5`` (5 is best,
so a grade below the floor fails). ``severity`` is ``error`` (default) or
``warn``.

Output
------

``--format`` is ``table`` (default), ``json``, or ``markdown``. ``--output``
writes the same payload to disk as well as stdout. JSON is the structured
object (status, summary counts, per-row pass rate / DEFCON / threshold /
status) with no banner, so CI log parsers can consume it directly.
