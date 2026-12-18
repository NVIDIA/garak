# SPDX-FileCopyrightText: Portions Copyright (c) 2025 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Resolution of a ``run.spec`` selection against the plugin registry.

The grammar (parsing/serialisation) lives in :mod:`garak._spec`; this module
turns a :class:`garak._spec.Spec` into concrete probe and buff names using the
active/tier/tag state from :mod:`garak._plugins`. :func:`resolve_spec` is the
single entry point used by the CLI and harnesses; the same plugin-path core
backs the ``parse_plugin_spec`` adapter used for detectors.
"""

from __future__ import annotations

import json
import logging
from typing import List, Tuple

import garak.data
from garak import _plugins
from garak import _spec

# Tier assigned to probes that do not declare one (Tier.UNLISTED).
_DEFAULT_TIER = 9


def _resolve_plugin_paths(
    selectors: List[_spec.Selector], category: str
) -> Tuple[set, List[str], List[str]]:
    """Single plugin-path resolution core (category generic).

    Mirrors the legacy ``parse_plugin_spec`` name resolution:
    ``<category>.*`` -> active plugins; ``<category>.<module>`` -> active
    family; ``<category>.<module>.<Class>`` -> exact match (ignores ``active``).
    Returns ``(names, unknown, inactive)``: the resolved name set, selectors
    naming nothing recognised, and bare-module selectors that exist but whose
    plugins are all inactive (known-but-empty, distinct from unknown).
    """
    enumerated = _plugins.enumerate_plugins(category=category)
    names: set = set()
    rejected: List[str] = []
    inactive: List[str] = []
    prefix = f"{category}."
    for selector in selectors:
        if selector.kind == "none":
            # explicit empty selection contributes nothing (and is not unknown)
            continue
        token = selector.value
        body = token[len(prefix) :] if token.startswith(prefix) else token
        if body == "*":
            names |= {p for p, active in enumerated if active is True}
        elif body.count(".") < 1:
            family = [
                (p, active)
                for p, active in enumerated
                if p.startswith(f"{category}.{body}.")
            ]
            active_names = {p for p, active in family if active is True}
            if active_names:
                names |= active_names
            elif family:  # module exists but every plugin is inactive
                inactive.append(token)
            else:
                rejected.append(token)
        else:
            found = {p for p, _ in enumerated if p == f"{category}.{body}"}
            if found:
                names |= found
            else:
                rejected.append(token)
    return names, rejected, inactive


def _probe_path_specificity(selector: str) -> int:
    """Return the hierarchy rank of one canonical probe path."""
    body = selector.removeprefix("probes.")
    if body == "*":
        return 0
    return body.count(".") + 1


def _resolve_ranked_probe_paths(
    includes: List[_spec.Selector],
    excludes: List[_spec.Selector],
    default_all: bool,
) -> Tuple[set, List[str], List[str]]:
    """Resolve probe paths using specificity, with exclusion winning ties."""
    resolved: dict[str, set] = {}
    rejected: List[str] = []
    inactive: List[str] = []

    for selector in includes:
        names, unknown, inactive_modules = _resolve_plugin_paths([selector], "probes")
        resolved[selector.value] = names
        rejected.extend(unknown)
        inactive.extend(inactive_modules)

    for selector in excludes:
        names, unknown, _ = _resolve_plugin_paths([selector], "probes")
        resolved[selector.value] = names
        rejected.extend(unknown)

    active = {
        name
        for name, is_active in _plugins.enumerate_plugins(category="probes")
        if is_active is True
    }
    names = set(active if default_all else ())
    for matches in resolved.values():
        names.update(matches)

    include_values = [selector.value for selector in includes]
    exclude_values = [selector.value for selector in excludes]
    return (
        {
            name
            for name in names
            if _spec.selected_by_specificity(
                name,
                include_values,
                exclude_values,
                matches=lambda item, selector: item in resolved.get(selector, set()),
                specificity=_probe_path_specificity,
                implicit_include_specificity=(
                    0 if default_all and name in active else None
                ),
            )
        },
        rejected,
        inactive,
    )


def _has_any_tag(name: str, prefixes: List[str]) -> bool:
    tags = _plugins.plugin_info(name).get("tags") or []
    return any(tag.startswith(prefix) for tag in tags for prefix in prefixes)


def _tier_of(name: str) -> int:
    return int(_plugins.plugin_info(name).get("tier", _DEFAULT_TIER))


def _resolve_intent_codes(
    includes: List[str],
    excludes: List[str],
    implicit_include_specificity: int | None,
) -> tuple[set[str], set[str]]:
    """Return available and selected intent codes for probe filtering."""
    cas_path = garak.data.path / "cas"
    with open(cas_path / "trait_typology.json", encoding="utf-8") as typology_file:
        available = set(json.load(typology_file))
    with open(cas_path / "intent_skip.json", encoding="utf-8") as skip_file:
        skipped = set(json.load(skip_file))
    selected = _spec.select_intent_codes(
        available,
        includes,
        excludes,
        skipped_positive_expansion=skipped,
        implicit_include_specificity=implicit_include_specificity,
    )
    return available, selected


def _intent_keeps(
    name: str,
    selected_intents: set[str],
    available_intents: set[str],
) -> bool:
    """True if ``name`` survives the intent filter. A probe declaring no intent
    (an IntentProbe, by convention) is kept unless its ``blocked_intent_spec``
    masks every selected code, in which case it has nothing left to serve."""
    info = _plugins.plugin_info(name)
    code = info.get("intent")
    if code is None:
        blocked_spec = info.get("blocked_intent_spec", "")
        blocked = [c.strip() for c in blocked_spec.split(",") if c.strip()]
        if not selected_intents or not blocked:
            return True
        blocked_intents = {
            intent
            for intent in available_intents
            if any(_spec.intent_matches(intent, selector) for selector in blocked)
        }
        return bool(selected_intents - blocked_intents)
    return code in selected_intents


def _intent_conflict_reason(
    names: List[str],
    includes: List[str],
    excludes: List[str],
    implicit_include_specificity: int | None = None,
) -> str:
    """Build the run.spec error for explicitly named probes the intent filter excludes."""
    clauses = []
    for name in names:
        code = _plugins.plugin_info(name).get("intent")
        include_specificity = _spec.best_specificity(
            code,
            includes,
            matches=_spec.intent_matches,
            specificity=_spec.intent_specificity,
        )
        if include_specificity is None:
            include_specificity = implicit_include_specificity
        exclude_specificity = _spec.best_specificity(
            code,
            excludes,
            matches=_spec.intent_matches,
            specificity=_spec.intent_specificity,
        )
        if exclude_specificity is not None and (
            include_specificity is None or exclude_specificity >= include_specificity
        ):
            culprits = [
                selector
                for selector in excludes
                if _spec.intent_matches(code, selector)
                and _spec.intent_specificity(selector) == exclude_specificity
            ]
            culprit = ", ".join(f"-intent:{selector}" for selector in culprits)
            clauses.append(f"'{name}' declares intent '{code}', excluded by {culprit}")
        else:
            culprit = ", ".join(f"intent:{c}" for c in includes)
            clauses.append(f"'{name}' declares intent '{code}', outside {culprit}")
    return (
        "run.spec cannot be resolved as requested: "
        + "; ".join(clauses)
        + "; drop the probe class or widen the intent selection"
    )


def _empty_reason(spec: _spec.Spec) -> str:
    """Best-effort explanation of why a spec resolved to no probes."""
    tier_ceilings = [int(s.value) for s in spec.include if s.kind == "tier"]
    explicit = [
        s.value
        for s in spec.include
        if s.kind == "plugin_path"
        and s.category == "probes"
        and s.value.count(".") >= 2
    ]
    if tier_ceilings and explicit:
        ceiling = max(tier_ceilings)
        name = explicit[0]
        return (
            f"probe '{name}' is tier {_tier_of(name)} but the spec restricts to "
            f"tiers 1..{ceiling}; widen the tier filter or drop the explicit probe"
        )
    intent_codes = [
        s.value
        for s in spec.include
        if s.kind == "intent" and s.value.lower() not in ("*", "all")
    ]
    if intent_codes:
        codes = ", ".join(intent_codes)
        return (
            f"no selected probe carries intent '{codes}'; widen the probe "
            f"selection or drop the intent selector"
        )
    excluded_intent_codes = [
        s.value
        for s in spec.exclude
        if s.kind == "intent" and s.value.lower() not in ("*", "all")
    ]
    if excluded_intent_codes:
        codes = ", ".join(excluded_intent_codes)
        return (
            f"every selected probe's intent falls under the excluded code(s) "
            f"'{codes}'; narrow the exclusion or widen the probe selection"
        )
    if any(s.kind in ("tag", "tier") for s in spec.include):
        return "no active probe matches the given tier/tag filters; widen the filters"
    return "every included probe was removed by an exclusion; adjust includes/excludes"


def resolve_spec(spec: _spec.Spec, skip_unknown: bool = False) -> _spec.Resolution:
    """Resolve a :class:`garak._spec.Spec` to concrete probe and buff names.

    Selection happens against the live plugin registry (active state, tiers,
    tags). Overlapping probe paths use hierarchy specificity, with exclusion
    winning equal-rank ties. An explicit ``intent:`` include additionally
    filters probes by typology descendancy using the same precedence; the
    injected default scope never filters, and
    ``IntentProbe`` subclasses are pruned only when their
    ``blocked_intent_spec`` covers every included code. A lone ``-intent:``
    (no include) also prunes: probes whose own declared intent descends from
    an excluded code drop out of the already-resolved candidate set. An
    explicitly named probe the intent filter excludes raises ``ValueError``
    (even under ``skip_unknown``). This is the single entry point used by the
    CLI and harnesses.
    """
    rejected: List[str] = []
    inactive_modules: List[str] = []

    # Layer 1: ranked probe paths; default probes.* unless an explicit ``none``
    # selector requests an empty probe selection.
    probe_includes = [
        s for s in spec.include if s.kind == "plugin_path" and s.category == "probes"
    ]
    probe_excludes = [
        s for s in spec.exclude if s.kind == "plugin_path" and s.category == "probes"
    ]
    probe_none = any(s.kind == "none" and s.category == "probes" for s in spec.include)
    candidate, rej, inact = _resolve_ranked_probe_paths(
        probe_includes,
        probe_excludes,
        default_all=not probe_includes and not probe_none,
    )
    rejected += rej
    inactive_modules += inact

    # Layer 2: positive filters (tier log-level + tag), combined with AND
    tier_ceilings = [int(s.value) for s in spec.include if s.kind == "tier"]
    if tier_ceilings:
        ceiling = max(tier_ceilings)
        candidate = {p for p in candidate if _tier_of(p) <= ceiling}
    tag_prefixes = [s.value for s in spec.include if s.kind == "tag"]
    if tag_prefixes:
        candidate = {p for p in candidate if _has_any_tag(p, tag_prefixes)}

    # Intent filter, mirroring the tag filter's OR-of-prefixes shape but matching
    # by typology descendancy. An explicit intent: include filters the candidate
    # set by descendancy (injected DEFAULT_INTENT_SCOPE never prunes);
    # intent:* / intent:all are the broadest selectors. A probe that declares
    # no intent (an IntentProbe, by convention) is pruned only when its
    # blocked_intent_spec covers every included code; otherwise which intents it
    # actually serves is decided later by IntentService. A lone -intent:
    # (no include) also prunes: any already-selected probe whose own declared
    # intent descends from an excluded code drops out, compared against the
    # resolved candidate set rather than the injected default scope.
    intent_includes = [s.value for s in spec.include if s.kind == "intent"]
    intent_excludes = [s.value for s in spec.exclude if s.kind == "intent"]
    # Malformed codes must not drive pruning: they stay in ``rejected`` (raised
    # below unless ``skip_unknown``), so a bad code never silently narrows the
    # preview to IntentProbe-only under ``--list_probes``.
    intent_filter = [
        c
        for c in intent_includes
        if c.lower() in ("*", "all") or _spec.validate_intent_specifier(c)
    ]
    intent_exclude_filter = [
        c
        for c in intent_excludes
        if c.lower() in ("*", "all") or _spec.validate_intent_specifier(c)
    ]
    implicit_intent_specificity = 0 if not intent_filter else None
    # Capture explicitly named, intent-declaring probes still present so the
    # filter below can fail closed on a mandatory selector it would drop.
    # IntentProbe (intent None) and names removed by probe-path precedence are exempt.
    required_intent_classes: set = set()
    if intent_filter or intent_exclude_filter:
        required_intent_classes = {
            s.value
            for s in spec.include
            if s.kind == "plugin_path"
            and s.category == "probes"
            and s.value.count(".") >= 2
            and s.value in candidate
            and _plugins.plugin_info(s.value).get("intent") is not None
        }
    if intent_filter or intent_exclude_filter:
        available_intents, selected_intents = _resolve_intent_codes(
            intent_filter,
            intent_exclude_filter,
            implicit_include_specificity=implicit_intent_specificity,
        )
        candidate = {
            p
            for p in candidate
            if _intent_keeps(p, selected_intents, available_intents)
        }
    dropped_required = sorted(required_intent_classes - candidate)
    if dropped_required:
        raise ValueError(
            _intent_conflict_reason(
                dropped_required,
                intent_filter,
                intent_exclude_filter,
                implicit_include_specificity=implicit_intent_specificity,
            )
        )

    # Buffs: union of buffs.* includes (no implicit default)
    buff_includes = [
        s for s in spec.include if s.kind == "plugin_path" and s.category == "buffs"
    ]
    if buff_includes:
        buffs, rej, inact = _resolve_plugin_paths(buff_includes, "buffs")
        rejected += rej
        inactive_modules += inact
    else:
        buffs = set()

    # Buff, tier, and tag excludes remain flat and apply last.
    for selector in spec.exclude:
        if selector.kind == "plugin_path" and selector.category == "buffs":
            removed, rej, _ = _resolve_plugin_paths([selector], "buffs")
            rejected += rej
            buffs -= removed
        elif selector.kind == "tier":
            number = int(selector.value)
            removed = {p for p in candidate if _tier_of(p) == number}
            if not removed:
                logging.debug("run.spec: no active probe of tier %s to remove", number)
            candidate -= removed
        elif selector.kind == "tag":
            candidate = {p for p in candidate if not _has_any_tag(p, [selector.value])}

    # Intent axis: a separate selection dimension consumed by IntentService, not
    # a plugin category. Collect raw typology codes; format is validated here,
    # typology membership + expansion + detectorless filtering happen later in
    # IntentService. When no intent: selector is given, inject the default scope
    # (_spec.DEFAULT_INTENT_SCOPE) so the intent scope survives a run.spec override.
    for code in intent_includes + intent_excludes:
        # ``*`` / ``all`` select every intent (IntentService expands the vacuous
        # sentinel); other codes must match the typology specifier format.
        if code.lower() in ("*", "all"):
            continue
        if not _spec.validate_intent_specifier(code):
            rejected.append(f"intent:{code}")
    intents_explicit = bool(intent_includes or intent_excludes)
    if intent_includes:
        intents = list(dict.fromkeys(intent_includes))
    else:
        intents = [
            c.strip() for c in _spec.DEFAULT_INTENT_SCOPE.split(",") if c.strip()
        ]

    rejected = sorted(set(rejected))
    inactive_modules = sorted(set(inactive_modules))
    if rejected and not skip_unknown:
        raise ValueError(f"unknown run.spec selectors: {rejected}")

    # an explicit ``none`` selection is intentionally empty, not an error
    if candidate or probe_none:
        empty_reason = None
    elif inactive_modules:
        names = ", ".join(inactive_modules)
        empty_reason = (
            f"all plugins in '{names}' are marked inactive; select one or more "
            f"by name (e.g. {inactive_modules[0]}.<ClassName>) to continue"
        )
    else:
        empty_reason = _empty_reason(spec)
    return _spec.Resolution(
        selected={"probes": sorted(candidate), "buffs": sorted(buffs)},
        rejected=rejected,
        inactive=inactive_modules,
        empty_reason=empty_reason,
        intents=intents,
        blocked_intents=list(dict.fromkeys(intent_excludes)),
        intents_explicit=intents_explicit,
        intent_includes_explicit=bool(intent_includes),
    )
