#!/usr/bin/env python3
"""Validate the PV residual rule on a month excluded from earlier experiments."""

from argparse import ArgumentParser
from bisect import bisect_left
from collections import defaultdict
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from functools import partial
import json
from pathlib import Path
from statistics import median

from optimize import DAY_US, DEVICE_DAYS_PER_EXTRA_ALERT, Policy, dc_power_reference
from replay import (
    ARCHIVE_SHA256, DATABASE_SHA256, SECOND, STEP_SECONDS, Sample,
    iso_utc, matching_hits, read_measurements, verified_database, write_json,
)

JAN_START = int(datetime(2026, 1, 1, tzinfo=timezone.utc).timestamp())
FEB_START = int(datetime(2026, 2, 1, tzinfo=timezone.utc).timestamp())
PREVIOUS_MISS_US = 1_766_557_988_669_561
PREVIOUS_MISS_DEVICE = 2
PULSE_FLOOR_W = 800
INJECTION_W = 1000
RAMP_MIN_W = 400
SCHEDULED_UTC_HOURS = (0, 2, 4, 6)
STREAMS = ("unchanged", "power_only", "coherent")


@dataclass(frozen=True)
class Case:
    label: dict
    triplet: tuple[Sample, Sample, Sample]


def triplet_at(samples, pivot):
    if not 0 < pivot < len(samples) - 1:
        return None
    before, center, after = samples[pivot - 1:pivot + 2]
    if not (0 < center.at_us - before.at_us <= STEP_SECONDS * SECOND
            and 0 < after.at_us - center.at_us <= STEP_SECONDS * SECOND):
        return None
    if any(sample.pv1power is None or dc_power_reference(sample) is None for sample in (before, center, after)):
        return None
    if center.pv1volt <= 0:
        return None
    return before, center, after


def choose_ramp(samples, excluded_times):
    # Use only original electrical measurements, before either detector runs.
    day = samples[0].at_us // DAY_US * DAY_US
    end = bisect_left(samples, day + 8 * 3600 * SECOND, key=lambda sample: sample.at_us)
    best, largest = None, 0
    for pivot in range(1, end):
        rows = triplet_at(samples, pivot)
        if rows is None or any(row.at_us in excluded_times for row in rows):
            continue
        drift = abs(dc_power_reference(rows[2]) - dc_power_reference(rows[0]))
        if drift >= RAMP_MIN_W and drift > largest:
            best, largest = rows, drift
    return best


def make_case(rows, stratum):
    before, center, after = rows
    return Case({
        "id": f"{stratum}-I{center.inverter}-{center.at_us}",
        "kind": "pv_step",
        "stratum": stratum,
        "inverter": center.inverter,
        "start_us": center.at_us,
        "end_us": after.at_us,
        "delta_w": INJECTION_W,
        "reference_drift_w": abs(dc_power_reference(after) - dc_power_reference(before)),
        "source_triplet": [
            {"at_us": row.at_us, "power_w": row.pv1power, "voltage_v": row.pv1volt, "current_a": row.pv1curr}
            for row in rows
        ],
    }, rows)


def plan_cases(blocks):
    cases, skipped = [], []
    for (device, day), samples in sorted(blocks.items()):
        excluded_times = set()
        for hour in SCHEDULED_UTC_HOURS:
            target = day + (hour * 3600 + 33 * 60) * SECOND
            pivot = bisect_left(samples, target, key=lambda sample: sample.at_us)
            rows = triplet_at(samples, pivot)
            if rows is None or rows[1].at_us - target > STEP_SECONDS * SECOND:
                skipped.append({"inverter": device, "target_utc": iso_utc(target)})
                continue
            cases.append(make_case(rows, "scheduled"))
            excluded_times.update(row.at_us for row in rows)
        ramp = choose_ramp(samples, excluded_times)
        if ramp is not None:
            cases.append(make_case(ramp, "fast_ramp"))
    return cases, skipped


def variants(case):
    before, center, after = case.triplet
    bumped = center.pv1power + case.label["delta_w"]
    return {
        "unchanged": case.triplet,
        "power_only": (before, replace(center, pv1power=bumped), after),
        "coherent": (before, replace(center, pv1power=bumped,
                                    pv1curr=center.pv1curr + case.label["delta_w"] / center.pv1volt), after),
    }


def predict(case, baseline, candidate):
    inputs = variants(case)
    return {
        "id": case.label["id"],
        **{
            name: {variant: matching_hits(case.label, detector(rows)) for variant, rows in inputs.items()}
            for name, detector in (("baseline", baseline), ("candidate", candidate))
        },
    }


def compare_predictions(cases, predictions):
    by_id = {row["id"]: row for row in predictions}
    totals = {}
    regressions = {"lost_existing_hits": [], "new_unchanged_alerts": [], "new_coherent_alerts": []}
    newly_detected_delays = []
    for stratum in ("scheduled", "fast_ramp"):
        labels = [case.label for case in cases if case.label["stratum"] == stratum]
        results = {"cases": len(labels)}
        for mode in ("baseline", "candidate"):
            results[mode] = {
                stream: sum(bool(by_id[label["id"]][mode][stream]) for label in labels)
                for stream in STREAMS
            }
        totals[stratum] = results
        for label in labels:
            case_id = label["id"]
            row = by_id[case_id]
            before, after = row["baseline"], row["candidate"]
            if before["power_only"] and not after["power_only"]:
                regressions["lost_existing_hits"].append(case_id)
            if after["power_only"] and not before["power_only"]:
                at_us = min(hit["at_us"] for hit in after["power_only"])
                newly_detected_delays.append((at_us - label["start_us"]) / SECOND)
            for control in ("unchanged", "coherent"):
                if after[control] and not before[control]:
                    regressions[f"new_{control}_alerts"].append(case_id)
    return totals, regressions, newly_detected_delays


def measured_pv_alerts(blocks, detector):
    return [
        {"inverter": device, "day_utc": iso_utc(day)[:10], "rows": len(samples),
         "alerts": [asdict(finding) for finding in detector(samples) if finding.kind == "pv_step"]}
        for (device, day), samples in sorted(blocks.items())
    ]


def run(source, output):
    with verified_database(source, output) as database:
        january, raw, invalid_keys = read_measurements(database, start=JAN_START, stop=FEB_START)
        center_seconds = PREVIOUS_MISS_US // SECOND
        december, _, _ = read_measurements(database, start=center_seconds - 45, stop=center_seconds + 46)

    previous = december[PREVIOUS_MISS_DEVICE]
    pivot = bisect_left(previous, PREVIOUS_MISS_US, key=lambda sample: sample.at_us)
    prior_rows = triplet_at(previous, pivot)
    if prior_rows is None or prior_rows[1].at_us != PREVIOUS_MISS_US:
        raise ValueError("The previously missed triplet is absent from the pinned data")
    prior_case = make_case(prior_rows, "previous_miss")
    blocks = defaultdict(list)
    for device, samples in january.items():
        for sample in samples:
            blocks[device, sample.at_us // DAY_US * DAY_US].append(sample)
    cases, skipped = plan_cases(blocks)
    write_json(output / "labels.json", {
        "scope": "ARTIFICIAL_PV_CASES_ON_JANUARY_2026",
        "archive_sha256": ARCHIVE_SHA256,
        "database_sha256": DATABASE_SHA256,
        "holdout": [iso_utc(JAN_START * SECOND), iso_utc(FEB_START * SECOND)],
        "expected": {"unchanged": "control", "power_only": "positive", "coherent": "control"},
        "cases": [case.label for case in cases],
        "skipped_scheduled_windows": skipped,
        "previous_miss_excluded_from_holdout": prior_case.label,
    })

    policy = Policy(pulse_floor_w=PULSE_FLOOR_W)
    baseline = policy.detect
    candidate = partial(policy.detect, allow_residual_pulses=True)
    prior_result = predict(prior_case, baseline, candidate)
    predictions = [predict(case, baseline, candidate) for case in cases]
    write_json(output / "predictions.json", {
        "holdout": predictions, "previous_miss_excluded_from_holdout": prior_result,
    })

    measured = {
        "baseline": measured_pv_alerts(blocks, baseline),
        "candidate": measured_pv_alerts(blocks, candidate),
    }
    write_json(output / "measured-pv-candidates.json", {"scope": "UNLABELED_REAL_MEASUREMENTS", **measured})
    measured_counts = {mode: sum(len(day["alerts"]) for day in rows) for mode, rows in measured.items()}
    total, regressions, delays = compare_predictions(cases, predictions)
    extra_candidates = measured_counts["candidate"] - measured_counts["baseline"]
    extra_limit = len(blocks) // DEVICE_DAYS_PER_EXTRA_ALERT
    previous_miss_recovered = not prior_result["baseline"]["power_only"] and bool(prior_result["candidate"]["power_only"])
    passed = (
        previous_miss_recovered and bool(delays) and all(row["cases"] for row in total.values())
        and not any(regressions.values()) and extra_candidates <= extra_limit
    )
    summary = {
        "schema": "edgeguard.opencem.pv_residual_validation.v1",
        "archive_sha256": ARCHIVE_SHA256,
        "database_sha256": DATABASE_SHA256,
        "holdout": [iso_utc(JAN_START * SECOND), iso_utc(FEB_START * SECOND)],
        "rows_per_inverter": {device: len(rows) for device, rows in january.items()},
        "source_rows_per_inverter": {device: stats["source_rows"] for device, stats in raw.items()},
        "invalid_source_keys": invalid_keys,
        "device_days": len(blocks),
        "parameters": {"residual_floor_w": PULSE_FLOOR_W, "injected_change_w": INJECTION_W,
                       "ramp_reference_min_w": RAMP_MIN_W},
        "previous_miss_recovered": previous_miss_recovered,
        "holdout_results": total,
        "regressions": regressions,
        "new_hit_median_confirmation_s": median(delays) if delays else None,
        "measured_candidates": measured_counts,
        "extra_measured_candidate_limit": extra_limit,
        "offline_adoption_passed": passed,
    }
    write_json(output / "summary.json", summary)
    return summary


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path, help="A new directory with room for the temporary verified database")
    args = parser.parse_args()
    report = run(args.archive.resolve(strict=True), args.out.absolute())
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
