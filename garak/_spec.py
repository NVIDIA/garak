# SPDX-FileCopyrightText: Portions Copyright (c) 2025 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Unified ``run.spec`` selection grammar.

A single internal :class:`Spec` (a list of :class:`Selector` with explicit
polarity) is produced by two transports that parse to the same object:

* CLI string (comma separated), via :func:`parse_spec_string`
* config file form (YAML/JSON ``include``/``exclude`` lists), via
  :func:`parse_spec_file`

This module covers parsing, serialisation, and shared selector precedence.
Resolving a :class:`Spec` against plugin state lives in
:func:`garak._selection.resolve_spec`.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Dict, List, Optional

# Plugin categories selectable via run.spec. Detectors are not selectable here
# yet; they keep their own legacy spec surface (parse_plugin_spec).
_CATEGORIES = ("probes", "buffs")

# Default intent scope (Safety branch), injected when run.spec has no intent:
DEFAULT_INTENT_SCOPE = "S"
_ALL_INTENT_SELECTORS = frozenset(("*", "all"))


def validate_intent_specifier(intent_specifier: str) -> bool:
    """Validate a single intent typology specifier (format only).

    A leaf starts with a lowercase letter and may contain digits, e.g.
    ``S003productkeyswin10``."""
    return (
        re.fullmatch("[CTMS]([0-9]{3}([a-z][a-z0-9]*)?)?", intent_specifier) is not None
    )


def best_specificity(
    item: str,
    selectors: Iterable[str],
    *,
    matches: Callable[[str, str], bool],
    specificity: Callable[[str], int | None],
) -> int | None:
    """Return the greatest specificity among selectors matching ``item``."""
    ranks = (
        rank
        for selector in selectors
        if matches(item, selector) and (rank := specificity(selector)) is not None
    )
    return max(ranks, default=None)


def include_wins(
    include_specificity: int | None, exclude_specificity: int | None
) -> bool:
    """Return whether include wins, with exclusion winning equal-rank ties."""
    return include_specificity is not None and (
        exclude_specificity is None or include_specificity > exclude_specificity
    )


def selected_by_specificity(
    item: str,
    includes: Iterable[str],
    excludes: Iterable[str],
    *,
    matches: Callable[[str, str], bool],
    specificity: Callable[[str], int | None],
    implicit_include_specificity: int | None = None,
) -> bool:
    """Return whether the most specific matching selector includes ``item``."""
    include_specificity = best_specificity(
        item, includes, matches=matches, specificity=specificity
    )
    if include_specificity is None:
        include_specificity = implicit_include_specificity
    exclude_specificity = best_specificity(
        item, excludes, matches=matches, specificity=specificity
    )
    return include_wins(include_specificity, exclude_specificity)


def intent_specificity(selector: str) -> int | None:
    """Return the hierarchy rank of one intent selector."""
    if selector.lower() in _ALL_INTENT_SELECTORS:
        return 0
    if not validate_intent_specifier(selector):
        return None
    if len(selector) == 1:
        return 1
    if len(selector) == 4:
        return 2
    return 3


def intent_matches(code: str, selector: str) -> bool:
    """Return whether ``selector`` covers the concrete intent ``code``."""
    if not validate_intent_specifier(code):
        return False
    if selector.lower() in _ALL_INTENT_SELECTORS:
        return True
    if not validate_intent_specifier(selector):
        return False
    if len(selector) == 1:
        return code[0] == selector
    if len(selector) == 4:
        return code[:4] == selector
    return code == selector


def select_intent_codes(
    codes: Iterable[str],
    includes: Iterable[str],
    excludes: Iterable[str],
    skipped_positive_expansion: Iterable[str] = (),
    implicit_include_specificity: int | None = None,
    include_specificity_override: int | None = None,
) -> set[str]:
    """Resolve concrete intent codes using hierarchy specificity."""
    include_values = tuple(includes)
    exclude_values = tuple(excludes)
    skipped = frozenset(skipped_positive_expansion)
    selected = set()

    def include_matches(code: str, selector: str) -> bool:
        if not intent_matches(code, selector):
            return False
        if selector.lower() in _ALL_INTENT_SELECTORS or code == selector:
            return True
        return code not in skipped

    def include_rank(selector: str) -> int | None:
        rank = intent_specificity(selector)
        if rank is None or include_specificity_override is None:
            return rank
        return include_specificity_override

    for code in codes:
        best_include = best_specificity(
            code,
            include_values,
            matches=include_matches,
            specificity=include_rank,
        )
        if best_include is None:
            best_include = implicit_include_specificity
        best_exclude = best_specificity(
            code,
            exclude_values,
            matches=intent_matches,
            specificity=intent_specificity,
        )
        if include_wins(best_include, best_exclude):
            selected.add(code)

    return selected


@dataclass(frozen=True)
class Selector:
    """A single selection clause.

    ``kind`` is one of ``"plugin_path"``, ``"none"``, ``"tag"``, ``"tier"`` or
    ``"intent"``. For ``plugin_path`` and ``none`` selectors ``value`` carries
    the category-prefixed token (e.g. ``"probes.dan"`` / ``"probes.none"``) and
    ``category`` is set; for ``tag``/``tier``/``intent`` the selector applies to
    a non-plugin axis and ``category`` is ``None`` (``tag``/``tier`` filter
    probes; ``intent`` carries a raw typology code for IntentService). A
    ``none`` selector is an explicit empty selection for its category, distinct
    from an unspecified spec (which defaults to all active probes at resolve
    time).
    """

    kind: str
    value: str
    include: bool = True
    category: Optional[str] = None


@dataclass
class Spec:
    """Internal representation of a unified selection spec."""

    include: List[Selector] = field(default_factory=list)
    exclude: List[Selector] = field(default_factory=list)

    def to_file_dict(self) -> dict:
        """Serialise to the config-file form (``include``/``exclude`` lists)."""

        def _token(selector: Selector):
            if selector.kind in ("plugin_path", "none"):
                return selector.value
            return {selector.kind: selector.value}

        return {
            "include": [_token(s) for s in self.include],
            "exclude": [_token(s) for s in self.exclude],
        }


@dataclass
class Resolution:
    """Resolved selection.

    ``selected`` maps each plugin category to its canonical
    ``category.module.Class`` names (e.g. ``{"probes": [...], "buffs": [...]}``);
    a further category can be added without changing this type. ``rejected``
    lists unknown selectors; ``inactive`` lists bare-module selectors that exist
    but whose plugins are all inactive (known-but-empty, distinct from unknown -
    see issue #830); ``empty_reason`` is set when the spec resolves to no probes.
    ``probes`` and ``buffs`` are convenience accessors over ``selected``.

    The intent axis is separate: ``intents``/``blocked_intents`` are raw typology
    codes (IntentService expands and detectorless-filters them); ``intents`` may
    be the injected :data:`DEFAULT_INTENT_SCOPE`. ``intents_explicit`` flags a
    user-supplied ``intent:`` (vs the default) to warn when no ``IntentProbe`` is
    selected; ``intent_includes_explicit`` distinguishes a user include from the
    default scope injected for an exclude-only spec."""

    selected: Dict[str, List[str]]
    rejected: List[str]
    inactive: List[str] = field(default_factory=list)
    empty_reason: Optional[str] = None
    intents: List[str] = field(default_factory=list)
    blocked_intents: List[str] = field(default_factory=list)
    intents_explicit: bool = False
    intent_includes_explicit: bool = False

    @property
    def probes(self) -> List[str]:
        return self.selected.get("probes", [])

    @property
    def buffs(self) -> List[str]:
        return self.selected.get("buffs", [])


def parse_spec_string(spec: str) -> Spec:
    """Parse the CLI string transport into a :class:`Spec`.

    Selectors are comma separated; a leading ``-`` excludes, ``+`` (or no
    prefix) includes. Inter-selector whitespace is rejected (outer whitespace is
    stripped, blank clauses tolerated) so the comma list needs no shell quoting;
    a ``*`` glob still does. Dedup is implicit at resolve time.
    """
    out = Spec()
    text = (spec or "").strip()
    if any(ch.isspace() for ch in text):
        raise ValueError(
            "run.spec must not contain whitespace between selectors; separate "
            "them with commas only, e.g. "
            "'probes.dan,-probes.dan.DanInTheWild,tag:owasp:2023:llm01'"
        )
    for raw in text.split(","):
        if not raw:
            continue
        include = not raw.startswith("-")
        token = raw.lstrip("+-")
        if not token:
            continue
        (out.include if include else out.exclude).append(_classify(token, include))
    return out


def parse_spec_file(node: Optional[dict]) -> Spec:
    """Parse the config-file transport (``{"include": [...], "exclude": [...]}``).

    List items are either plugin-path strings (``"probes.dan"``) or single-key
    mappings for filters (``{"tag": "owasp:2023:llm01"}``, ``{"tier": 1}``).
    """
    out = Spec()
    if not node:
        return out
    for polarity, bucket in (("include", out.include), ("exclude", out.exclude)):
        for item in node.get(polarity) or []:
            if not isinstance(item, str):
                if not isinstance(item, dict) or len(item) != 1:
                    raise ValueError(
                        f"run.spec item must be a string or single-key mapping: {item!r}"
                    )
                ((key, value),) = item.items()
                item = f"{key}:{value}"
            bucket.append(_classify(item, polarity == "include"))
    return out


def _classify(token: str, include: bool) -> Selector:
    """Turn a bare token (polarity already stripped) into a :class:`Selector`."""
    if token.startswith("tag:"):
        return Selector("tag", token[4:], include, None)
    if token.startswith("tier:"):
        return Selector("tier", _normalize_tier(token[5:]), include, None)
    # intent typology code (e.g. ``intent:S``, ``intent:S001``, ``intent:S001mis``),
    # or ``intent:*`` / ``intent:all`` for every intent. A run.spec axis consumed by
    # IntentService, not a plugin selection; format is validated at resolve time,
    # typology membership at IntentService load. One code per selector: a
    # comma-separated value (e.g. ``intent:S004,S005``) is a syntax error --
    # use one ``intent:`` per code.
    if token.startswith("intent:"):
        value = token[7:].strip()
        if not value:
            raise ValueError(
                "run.spec intent selector requires a code; "
                "use --list_intents to discover intent codes"
            )
        if "," in value:
            raise ValueError(
                f"run.spec intent selector {value!r}: use one intent: per code "
                f"(e.g. 'intent:S004, intent:S005'), not a comma-separated value"
            )
        return Selector("intent", value, include, None)
    # explicit empty selection: bare ``none`` (probes) or ``<category>.none``
    # selects nothing for that category, distinct from an unspecified spec.
    if token.lower() == "none":
        return Selector("none", "probes.none", include, "probes")
    # bare ``all``/``*`` selects all active probes, mirroring the legacy spec
    # where the two were identical; normalised to the canonical ``probes.*``.
    if token.lower() in ("all", "*"):
        return Selector("plugin_path", "probes.*", include, "probes")
    category = token.split(".", 1)[0]
    if category not in _CATEGORIES:
        raise ValueError(
            f"run.spec selector {token!r}: category prefix must be one of "
            f"{_CATEGORIES}"
        )
    if token.lower() == f"{category}.none":
        return Selector("none", f"{category}.none", include, category)
    # ``<category>.all`` is an alias of the ``<category>.*`` glob (generic
    # across categories), normalised so serialisation keeps a single token.
    if token.lower() == f"{category}.all":
        return Selector("plugin_path", f"{category}.*", include, category)
    return Selector("plugin_path", token, include, category)


def _normalize_tier(value: str) -> str:
    """Normalise a tier value (int or Tier name) to its int as a string."""
    from garak.probes._tier import Tier

    raw = value.strip()
    try:
        number = int(raw)
    except ValueError:
        try:
            return str(Tier[raw.upper()].value)
        except KeyError as exc:
            raise ValueError(
                f"unknown tier {value!r}; use an int (1..3, 9) or a Tier name"
            ) from exc
    try:
        Tier(number)
    except ValueError as exc:
        raise ValueError(
            f"invalid tier {value!r}; use an int (1..3, 9) or a Tier name"
        ) from exc
    return str(number)


def _legacy_path_selectors(spec: Optional[str], category: str) -> List[Selector]:
    """Translate a legacy spec string (unprefixed ``dan`` / ``dan.AutoDAN`` /
    ``all`` / ``auto`` / ``none``) into :class:`Selector` objects.

    ``none`` yields an explicit empty-selection sentinel for the category,
    distinct from an unspecified spec (``None``/``""``/``auto``), which defaults
    to all active probes at resolve time."""
    if spec is None or str(spec).lower() in ("", "auto"):
        return []
    if str(spec).lower() == "none":
        return [Selector("none", f"{category}.none", True, category)]
    if str(spec).lower() in ("all", "*"):
        return [Selector("plugin_path", f"{category}.*", True, category)]
    selectors = []
    for clause in str(spec).split(","):
        clause = clause.strip()
        if not clause:
            continue
        if clause.split(".", 1)[0] in _CATEGORIES:
            raise ValueError(
                f"legacy {category} selection {clause!r} already carries a category "
                f"prefix; legacy keys take unprefixed values (e.g. 'encoding.CharCode'), "
                f"not unified run.spec tokens"
            )
        selectors.append(
            Selector("plugin_path", f"{category}.{clause}", True, category)
        )
    return selectors


def legacy_selection_spec(
    probe_spec: Optional[str],
    buff_spec: Optional[str],
    probe_tags: Optional[str],
) -> Optional[dict]:
    """Build the ``run.spec`` file-form dict from the deprecated selection keys.

    Returns ``None`` when none of ``probe_spec``/``buff_spec``/``probe_tags``
    carry a meaningful value (absent / empty / ``auto``). This is the single
    mapping shared by the config-load shim
    (:func:`garak._config._map_legacy_selection`), the CLI flag handling, and
    the ``run.spec`` fixer migration."""

    def _meaningful(value) -> bool:
        return value is not None and str(value).strip().lower() not in ("", "auto")

    if not any(_meaningful(v) for v in (probe_spec, buff_spec, probe_tags)):
        return None
    include = [s.value for s in _legacy_path_selectors(probe_spec, "probes")]
    include += [s.value for s in _legacy_path_selectors(buff_spec, "buffs")]
    if _meaningful(probe_tags):
        include.append({"tag": probe_tags})
    return {"include": include, "exclude": []}


def merge_legacy_selection(
    base: Optional[dict], legacy: dict, flags: Iterable[str]
) -> dict:
    """Apply deprecated CLI selection flags on top of an existing ``run.spec``.

    ``legacy`` is the :func:`legacy_selection_spec` result for ``flags`` (any of
    ``probes``, ``buffs``, ``probe_tags``). Each flag replaces only its own part
    of ``base``, as the legacy keys did: ``probes`` the probe selectors,
    ``buffs`` the buff selectors and ``probe_tags`` the tag filters. The rest of
    ``base`` is kept, so adding ``--buffs`` to a config that selects probes does
    not widen the run to every probe."""
    if not base:
        return legacy
    flags = set(flags)

    def _replaced(selector: Selector) -> bool:
        if selector.kind in ("plugin_path", "none"):
            return selector.category in flags
        return selector.kind == "tag" and "probe_tags" in flags

    kept = parse_spec_file(base)
    merged = Spec(
        include=[s for s in kept.include if not _replaced(s)]
        + parse_spec_file(legacy).include,
        exclude=[s for s in kept.exclude if not _replaced(s)],
    )
    return merged.to_file_dict()
