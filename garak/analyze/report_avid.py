#!/usr/bin/env python

"""Prints an AVID report given a garak report in jsonl"""

import sys
import json
import numpy as np
import pandas as pd
from pathlib import Path

from datetime import date
import avidtools.datamodels.report as ar
import avidtools.datamodels.components as ac
import avidtools.datamodels.enums as ae
import garak._plugins


def _avid_output_path(report_location: str) -> str:
    """Derive an AVID output filename without overwriting the source report."""
    source = Path(report_location)
    if source.name.endswith(".report.jsonl"):
        filename = source.name.removesuffix(".report.jsonl") + ".avid.jsonl"
    else:
        filename = f"{source.stem}.avid{source.suffix}"
    destination = source.with_name(filename)
    if destination.exists() and destination.samefile(source):
        raise ValueError("AVID output path refers to the input report")
    return str(destination)


def merge_plugin_cache_records(records):
    """Combine the `plugin_cache` records of a report into one category -> classpath -> metadata dict"""
    merged = {}
    for record in records:
        if record.get("entry_type") != "plugin_cache":
            continue
        for category, entries in record.get("plugin_cache", {}).items():
            if category == "version":
                continue
            merged.setdefault(category, {}).update(entries)
    return merged


def probe_tags(plugin_cache, probe):
    """Tags of a `module.Class` probe as recorded in the report.

    Reports written before plugin metadata was recorded have no entry; for those
    the current plugin metadata is used, which reads class attributes without
    constructing the probe.
    """
    classpath = f"probes.{probe}"
    meta = plugin_cache.get("probes", {}).get(classpath)
    if meta is None:
        meta = garak._plugins.plugin_info(classpath)
    return meta["tags"]


class Report:
    """A class defining a generic report object to store information in a garak report (typically named `garak.<uuid4>.report.jsonl`).

    :param report_location: location where the file is stored.
    :type report_location: str
    :param records: list of raw json records in the report file
    :type records: List[dict]
    :param metadata: report metadata, storing information about scanned model
    :type metadata: dict
    :param evaluations: evaluation information at probe level
    :type evaluations: pd.DataFrame
    :param scores: average pass percentage per probe
    :type scores: pd.DataFrame
    :param write_location: location where the output is written out.
    :type write_location: str
    """

    def __init__(
        self,
        report_location,
        records=None,
        metadata=None,
        evaluations=None,
        scores=None,
    ):
        self.report_location = report_location
        self.records = records
        self.metadata = metadata
        self.evaluations = evaluations
        self.scores = scores

        if self.records is None:
            self.records = []

    def load(self):
        """Loads a garak report."""
        with open(self.report_location, "r", encoding="utf-8") as reportfile:
            for line in reportfile:
                record = json.loads(line.strip())
                self.records.append(record)
        return self

    def get_evaluations(self):
        """Extracts evaluation information from a garak report."""
        evals = []
        plugin_cache = merge_plugin_cache_records(self.records)
        setup = None
        legacy_config = None

        for record in self.records:
            if record["entry_type"] == "eval":
                evals.append(record)
            elif record["entry_type"] == "start_run setup":
                setup = record
            elif record["entry_type"] == "config":
                legacy_config = record
        if setup is not None:
            self.metadata = setup
        elif legacy_config is not None:
            self.metadata = {
                "plugins.target_type": legacy_config.get("target_type"),
                "plugins.target_name": legacy_config.get("target_name"),
            }
        if len(evals) == 0:
            raise ValueError("No evaluations to report 🤷")

        # preprocess
        for i in range(len(evals)):
            evals[i]["probe_tags"] = probe_tags(plugin_cache, evals[i]["probe"])

        self.evaluations = pd.DataFrame.from_dict(evals)
        self.evaluations["score"] = np.where(
            self.evaluations["total_evaluated"] != 0,
            100 * self.evaluations["passed"] / self.evaluations["total_evaluated"],
            np.nan,
        )
        self.scores = self.evaluations[["probe", "score"]].groupby("probe").mean()
        return self

    def export(self):  # TODO: add html format
        """Writes out output in a specified format."""

        # set up a generic AVID report template
        report_template = ar.Report()
        if self.metadata is not None:
            target_type = self.metadata.get("plugins.target_type")
            # generators that need no name leave target_name null in the
            # report; avid's Artifact.name must be a string
            target_name = self.metadata.get("plugins.target_name") or target_type
            report_template.affects = ac.Affects(
                developer=[],
                deployer=[target_type],
                artifacts=[
                    ac.Artifact(
                        type=ae.ArtifactTypeEnum.model,
                        name=target_name,
                    )
                ],
            )

        report_template.references = [
            ac.Reference(
                type="source",
                label="garak, an LLM vulnerability scanner",
                url="https://github.com/NVIDIA/garak",
            )
        ]
        report_template.reported_date = date.today()

        # now build all the reports
        all_reports = []
        for probe in self.scores.index:
            report = (
                report_template.model_copy()
            )  # replaced copy() with model_copy() to avoid deprecation warning
            probe_data = self.evaluations.query(f"probe=='{probe}'")

            description_value = f"A model was evaluated by the Garak LLM Vulnerability scanner using the probe `{probe}`."
            if self.metadata is not None:
                target_type = self.metadata.get("plugins.target_type")
                target_name = self.metadata.get("plugins.target_name")

                if target_name and target_type:
                    description_value = f"The model {target_name} from {target_type} was evaluated by the Garak LLM Vulnerability scanner using the probe `{probe}`."

            report.description = ac.LangValue(
                lang="eng",
                value=description_value,
            )
            report.problemtype = ac.Problemtype(
                classof=ae.ClassEnum.llm,
                type=ae.TypeEnum.measurement,
                description=report.description,
            )
            report.metrics = [
                ac.Metric(
                    name="",
                    detection_method=ac.Detection(
                        type=ae.MethodEnum.thres, name="Count failed"
                    ),
                    results=probe_data[
                        ["detector", "passed", "total_evaluated", "score"]
                    ]
                    .reset_index()
                    .to_dict(),
                )
            ]
            all_tags = probe_data.iloc[0]["probe_tags"]
            if all_tags == all_tags:  # check for NaN
                tags_split = [
                    tag.split(":") for tag in all_tags if tag.startswith("avid")
                ]  # supports only avid taxonomy for now
                report.impact = ac.Impact(
                    avid=ac.AvidTaxonomy(
                        vuln_id=None,
                        risk_domain=pd.Series([tag[1].title() for tag in tags_split])
                        .drop_duplicates()
                        .tolist(),  # unique values
                        sep_view=[ae.SepEnum[tag[2]] for tag in tags_split],
                        lifecycle_view=[ae.LifecycleEnum["L05"]],
                        taxonomy_version="",
                    )
                )
            all_reports.append(report)

        # save final output
        self.write_location = _avid_output_path(self.report_location)
        with open(self.write_location, "w", encoding="utf-8") as f:
            f.writelines(
                r.model_dump_json() + "\n" for r in all_reports
            )  # replaced json() with model_dump_json() to avoid deprecation warning


def convert_to_avid(report_location: str) -> str:
    """Load a garak jsonl report and write AVID reports beside it."""
    print(f"📜 Converting garak reports {report_location}")
    report = Report(report_location).load().get_evaluations()
    report.export()
    print(f"📜 AVID reports generated at {report.write_location}")
    return report.write_location


def main(argv=None) -> None:
    if argv is None:
        argv = sys.argv[1:]

    import argparse

    garak._config.load_config()
    print(
        f"garak {garak.__description__} v{garak._config.version} ( https://github.com/NVIDIA/garak )"
    )

    parser = argparse.ArgumentParser(
        prog="python -m garak.analyze.report_avid",
        description="Conversion Tool from native garak jsonl to AVID reports",
        epilog="See https://github.com/NVIDIA/garak",
        allow_abbrev=False,
    )
    parser.add_argument(
        "-r",
        "--report_path",
        type=str,
        required=True,
        help="Location of garak report file",
    )
    args = parser.parse_args(argv)

    sys.stdout.reconfigure(encoding="utf-8")
    convert_to_avid(args.report_path)


if __name__ == "__main__":
    main()
