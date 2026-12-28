#!/usr/bin/env python3
"""Replay a verified OpenCEM measurement partition offline and score injected cases."""

from argparse import ArgumentParser
from bisect import bisect_left
from collections import Counter
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from hashlib import sha256
from itertools import pairwise
import json
from math import ceil, isfinite
from pathlib import Path
import sqlite3
from statistics import median
from tempfile import TemporaryDirectory

from edgeguard_adapter import evaluate_edgeguard

ARCHIVE_SHA256 = "8e38f98209029367a3775799ee9a7c0757cc7e8f2742e4df4eccc45dd4b27517"
DATABASE_SHA256 = "5fe1f213a4a6804cdfc75f6173f437772c918f45dc0f127eb7e8936c2c2d9fbb"
DATABASE_BYTES = 4_439_408_640
SECOND = 1_000_000
START = 1_765_843_200  # 2025-12-16T00:00:00Z
STOP = 1_767_225_600   # 2026-01-01T00:00:00Z
FIELDS = ("pv1power", "pv1volt", "pv1curr", "battsoc", "outw_a", "temper1")
INVERTERS = (1, 2)
GAP_SECONDS = 60
STEP_SECONDS = 30
STEP_WATTS = 2500
TRIAL_DAYS = (17, 19, 21, 23, 27, 30)
TRIAL_HOURS_UTC = (2, 6)
TRIAL_PARAMETERS = {
    "gap": (25, 55, 110),
    "soc_range": (101, 108, -3),
    "pv_step": (1000, 2500, 4200),
}


@dataclass(frozen=True, slots=True)
class Sample:
    at_us: int
    inverter: int
    pv1power: float | None
    pv1volt: float | None
    pv1curr: float | None
    battsoc: float | None
    outw_a: float | None
    temper1: float | None


@dataclass(frozen=True, slots=True)
class Finding:
    kind: str
    inverter: int
    at_us: int
    value: float
    previous_us: int | None = None
    previous_value: float | None = None


@dataclass(frozen=True)
class Trial:
    label: dict
    original: list[Sample]
    changed: list[Sample]


def file_sha256(path):
    with path.open("rb") as stream:
        digest = sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def decompress_release(source, target):
    from compression import zstd

    if file_sha256(source) != ARCHIVE_SHA256:
        raise ValueError("OpenCEM compressed archive SHA-256 mismatch")
    total = 0
    digest = sha256()
    with zstd.open(source, "rb") as stream, target.open("xb") as output:
        while block := stream.read(4 * 1024 * 1024):
            total += len(block)
            if total > DATABASE_BYTES:
                raise ValueError("Expanded database exceeds the release manifest")
            output.write(block)
            digest.update(block)
    if total != DATABASE_BYTES or digest.hexdigest() != DATABASE_SHA256:
        raise ValueError("Expanded database does not match the release manifest")


def read_measurements(database, *, start=START, stop=STOP):
    if start >= stop:
        raise ValueError("The observation window must have positive duration")
    rows = {device: {} for device in INVERTERS}
    counts = {device: Counter() for device in INVERTERS}
    missing = {device: Counter() for device in INVERTERS}
    invalid = {device: Counter() for device in INVERTERS}
    rejected_keys = 0
    query = f"""
        SELECT read_ts, inverter, {", ".join(FIELDS)}
        FROM analog_measurements
        WHERE read_ts >= ? AND read_ts < ?
        ORDER BY read_ts, inverter
    """
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro&immutable=1", uri=True)) as conn:
        conn.execute("PRAGMA query_only = ON")
        for timestamp, inverter, *values in conn.execute(query, (start, stop)):
            if type(inverter) is not int or inverter not in rows or type(timestamp) not in (int, float):
                rejected_keys += 1
                continue
            if not isfinite(timestamp):
                rejected_keys += 1
                continue
            counts[inverter]["source_rows"] += 1
            at_us = round(timestamp * SECOND)
            normalized = []
            for field, value in zip(FIELDS, values):
                if value is None:
                    missing[inverter][field] += 1
                elif type(value) not in (int, float) or not isfinite(value):
                    invalid[inverter][field] += 1
                    value = None
                normalized.append(value)
            sample = Sample(at_us, inverter, *normalized)
            device_rows = rows[inverter]
            if at_us in device_rows:
                counts[inverter]["duplicate_key_rows"] += 1
                if device_rows[at_us] is not None and device_rows[at_us] != sample:
                    counts[inverter]["conflicting_keys_quarantined"] += 1
                    device_rows[at_us] = None
            else:
                device_rows[at_us] = sample
    series = {
        device: sorted((sample for sample in values.values() if sample is not None), key=lambda sample: sample.at_us)
        for device, values in rows.items()
    }
    if any(len(samples) < 2 for samples in series.values()):
        raise ValueError("Both inverters need at least two usable timestamps")
    raw = {
        device: {
            **dict(counts[device]),
            "duplicate_key_rows": counts[device]["duplicate_key_rows"],
            "conflicting_keys_quarantined": counts[device]["conflicting_keys_quarantined"],
            "missing_by_field": {field: missing[device][field] for field in FIELDS},
            "invalid_by_field": {field: invalid[device][field] for field in FIELDS},
        }
        for device in INVERTERS
    }
    return series, raw, rejected_keys


def detect(samples):
    findings = []
    previous = None
    for sample in samples:
        if previous is not None:
            seconds = (sample.at_us - previous.at_us) / SECOND
            if seconds > GAP_SECONDS:
                findings.append(Finding("gap", sample.inverter, sample.at_us, seconds, previous.at_us))
            if (
                0 < seconds <= STEP_SECONDS
                and sample.pv1power is not None
                and previous.pv1power is not None
                and abs(sample.pv1power - previous.pv1power) >= STEP_WATTS
            ):
                findings.append(Finding(
                    "pv_step", sample.inverter, sample.at_us, sample.pv1power, previous.at_us, previous.pv1power,
                ))
        if sample.battsoc is not None and not 0 <= sample.battsoc <= 100:
            findings.append(Finding("soc_range", sample.inverter, sample.at_us, sample.battsoc))
        previous = sample
    return findings


def iso_utc(at_us):
    seconds, microseconds = divmod(at_us, SECOND)
    return datetime.fromtimestamp(seconds, timezone.utc).replace(microsecond=microseconds).isoformat()


def profile(samples, findings, raw):
    intervals = sorted((right.at_us - left.at_us) / SECOND for left, right in pairwise(samples))
    powers = [sample.pv1power for sample in samples if sample.pv1power is not None]
    positive = [power for power in powers if power > 0]
    finding_counts = Counter(finding.kind for finding in findings)
    return {
        **raw,
        "rows_replayed": len(samples),
        "first_utc": iso_utc(samples[0].at_us),
        "last_utc": iso_utc(samples[-1].at_us),
        "utc_days_with_rows": len({sample.at_us // (86400 * SECOND) for sample in samples}),
        "intervals": len(intervals),
        "median_interval_s": median(intervals),
        "p95_interval_s": intervals[ceil(0.95 * len(intervals)) - 1],
        "max_interval_s": intervals[-1],
        "complete_projected_rows": sum(
            all(getattr(sample, field) is not None for field in FIELDS) for sample in samples
        ),
        "pv_power_measured_rows": len(powers),
        "pv_power_positive_rows": len(positive),
        "pv_power_peak_w": max(powers, default=None),
        "pv_power_positive_median_w": median(positive) if positive else None,
        "finding_counts": {kind: finding_counts[kind] for kind in TRIAL_PARAMETERS},
    }


def make_trial(samples, pivot, case_id, kind, parameter, anchor):
    sample = samples[pivot]
    label = {
        "id": case_id,
        "kind": kind,
        "inverter": sample.inverter,
        "window_start_us": anchor,
        "start_us": sample.at_us,
        "end_us": sample.at_us,
        "previous_sample_us": samples[pivot - 1].at_us,
        "parameter": parameter,
    }
    if kind == "gap":
        resume = bisect_left(samples, sample.at_us + parameter * SECOND, key=lambda row: row.at_us)
        if resume >= len(samples):
            return None
        label["end_us"] = samples[resume].at_us
        label["removed_rows"] = resume - pivot
        changed = samples[:pivot] + samples[resume:]
    else:
        field = "battsoc" if kind == "soc_range" else "pv1power"
        old = getattr(sample, field)
        if old is None or (kind == "pv_step" and samples[pivot - 1].pv1power is None):
            return None
        new = parameter if kind == "soc_range" else old + parameter
        if kind == "pv_step":
            label["end_us"] = samples[pivot + 1].at_us
        label.update({"field": field, "original_value": old, "injected_value": new})
        changed = samples[:pivot] + [replace(sample, **{field: new})] + samples[pivot + 1:]
    return Trial(label, samples, changed)


def plan_trials(series, days=TRIAL_DAYS):
    trials = []
    skipped = []
    for ordinal, (day, hour) in enumerate((day, hour) for day in days for hour in TRIAL_HOURS_UTC):
        anchor = int(datetime(2025, 12, day, hour, 30, tzinfo=timezone.utc).timestamp()) * SECOND
        for inverter, full in series.items():
            left = bisect_left(full, anchor, key=lambda row: row.at_us)
            right = bisect_left(full, anchor + 12 * 60 * SECOND, key=lambda row: row.at_us)
            samples = full[left:right]
            pivot = bisect_left(samples, anchor + 3 * 60 * SECOND, key=lambda row: row.at_us)
            for kind, choices in TRIAL_PARAMETERS.items():
                case_id = f"12-{day:02d}T{hour:02d}:30Z-I{inverter}-{kind}"
                parameter = choices[ordinal % len(choices)]
                trial = make_trial(samples, pivot, case_id, kind, parameter, anchor) if 0 < pivot < len(samples) - 1 else None
                if trial is None:
                    skipped.append(case_id)
                else:
                    trials.append(trial)
    return trials, skipped


def matching_hits(label, findings):
    return [
        asdict(finding) for finding in findings
        if finding.kind == label["kind"] and finding.inverter == label["inverter"]
        and label["start_us"] <= finding.at_us <= label["end_us"]
    ]


def predictions_for(trials, detector=detect):
    return [
        {
            "id": trial.label["id"],
            "control_hits": matching_hits(trial.label, detector(trial.original)),
            "injection_hits": matching_hits(trial.label, detector(trial.changed)),
        }
        for trial in trials
    ]


def ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def score(labels, predictions):
    by_id = {prediction["id"]: prediction for prediction in predictions}
    if len(by_id) != len(predictions) or len(by_id) != len(labels) or by_id.keys() != {label["id"] for label in labels}:
        raise ValueError("Prediction and label identities must match")
    result = {}
    for kind in TRIAL_PARAMETERS:
        counts = Counter()
        by_parameter = {parameter: Counter() for parameter in TRIAL_PARAMETERS[kind]}
        delays = []
        for label in (item for item in labels if item["kind"] == kind):
            prediction = by_id[label["id"]]
            hit = bool(prediction["injection_hits"])
            control_hit = bool(prediction["control_hits"])
            outcomes = ("tp" if hit else "fn", "fp" if control_hit else "tn")
            counts.update(outcomes)
            by_parameter[label["parameter"]].update(outcomes)
            if hit:
                at_us = min(finding["at_us"] for finding in prediction["injection_hits"])
                delays.append((at_us - label["start_us"]) / SECOND)
        tp, fp, fn, tn = (counts[key] for key in ("tp", "fp", "fn", "tn"))
        result[kind] = {
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn),
            "f1": ratio(2 * tp, 2 * tp + fp + fn), "false_positive_rate": ratio(fp, fp + tn),
            "median_replay_detection_delay_s": median(delays) if delays else None,
            "by_parameter": {
                param: {key: counter[key] for key in ("tp", "fp", "fn", "tn")}
                for param, counter in by_parameter.items()
            },
        }
    return result


def write_json(path, value):
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2, allow_nan=False)
        stream.write("\n")


@contextmanager
def verified_database(source, output):
    if not source.is_file():
        raise ValueError("Provide the original OpenCEM v1.0.0 SQLite archive")
    output.mkdir()
    with TemporaryDirectory(prefix=".opencem-db-", dir=output) as work:
        database = Path(work) / "verified.sqlite"
        decompress_release(source, database)
        yield database


def prepare_replay(source, output):
    with verified_database(source, output) as database:
        return read_measurements(database)


def run(source, output):
    series, raw, rejected_keys = prepare_replay(source, output)

    real_findings = {device: detect(samples) for device, samples in series.items()}
    write_json(output / "quality-findings.json", {
        "scope": "UNLABELED_REAL_MEASUREMENTS",
        "database_sha256": DATABASE_SHA256,
        "findings": [asdict(finding) for rows in real_findings.values() for finding in rows],
    })
    trials, skipped = plan_trials(series)
    labels = [trial.label for trial in trials]
    write_json(output / "injection-labels.json", {
        "scope": "ARTIFICIAL_INJECTION",
        "database_sha256": DATABASE_SHA256,
        "labels": labels,
        "skipped": skipped,
    })
    predictions = predictions_for(trials)
    write_json(output / "injection-predictions.json", predictions)
    natural_gaps = [
        asdict(finding) for rows in real_findings.values() for finding in rows if finding.kind == "gap"
    ]
    simulated_gap = next(
        label for label in labels if label["kind"] == "gap" and label["parameter"] == 110
    )
    integration = evaluate_edgeguard(output, natural_gaps, simulated_gap, GAP_SECONDS, DATABASE_SHA256)
    summary = {
        "schema": "edgeguard.opencem.experiment.v1",
        "dataset_doi": "10.5281/zenodo.21436223",
        "archive_sha256": ARCHIVE_SHA256,
        "database_sha256": DATABASE_SHA256,
        "window_start_utc": iso_utc(START * SECOND),
        "window_end_utc_exclusive": iso_utc(STOP * SECOND),
        "rejected_source_keys": rejected_keys,
        "real_quality": {device: profile(samples, real_findings[device], raw[device]) for device, samples in series.items()},
        "injection_cases": len(labels),
        "injection_cases_skipped": len(skipped),
        "injection_metrics": score(labels, predictions),
        "edgeguard": integration,
    }
    write_json(output / "summary.json", summary)
    return summary


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path, help="A new directory on a drive with room for a 4.44 GB temporary database")
    args = parser.parse_args()
    report = run(args.archive.resolve(strict=True), args.out.absolute())
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
