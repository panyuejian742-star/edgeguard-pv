#!/usr/bin/env python3
"""Compare opt-in OpenCEM replay rules on dates held out from calibration."""

from argparse import ArgumentParser
from bisect import bisect_left
from collections import Counter
from dataclasses import asdict, dataclass
from itertools import pairwise
import json
from math import isfinite
from pathlib import Path
from statistics import median

from edgeguard_adapter import evaluate_edgeguard
from replay import (
    ARCHIVE_SHA256, DATABASE_SHA256, GAP_SECONDS, SECOND, START, STEP_SECONDS, STEP_WATTS,
    TRIAL_DAYS, Finding, detect, plan_trials, predictions_for, prepare_replay, score, write_json,
)

HOLDOUT_DAYS = tuple(day for day in range(16, 32) if day not in TRIAL_DAYS)
GAP_MULTIPLIERS = (3.0, 2.75, 2.5)
PULSE_FLOORS_W = (1100, 950, 800, 650)
PULSE_DRIFT_FACTOR = 2
DEVICE_DAYS_PER_EXTRA_ALERT = 4
DAY_US = 86400 * SECOND


@dataclass(frozen=True, slots=True, kw_only=True)
class RefinedFinding(Finding):
    rule: str
    signal_at_us: int | None = None
    resumed_at_us: int | None = None
    confirmation_value: float | None = None
    voltage_current_products_w: tuple[float, float, float] | None = None


def deadline_findings(samples, timeout_us):
    # On the replay clock, a sample at the deadline cancels the pending timer.
    # The last sample has no observed follow-up, so its timer is censored.
    for previous, resumed in pairwise(samples):
        deadline = previous.at_us + timeout_us
        if deadline < resumed.at_us:
            yield RefinedFinding(
                "gap", resumed.inverter, deadline, (resumed.at_us - previous.at_us) / SECOND,
                previous.at_us, rule="cadence_deadline", resumed_at_us=resumed.at_us,
            )


def dc_power_reference(sample):
    voltage, current = sample.pv1volt, sample.pv1curr
    if voltage is None or current is None or voltage < 0 or current < 0:
        return None
    estimate = voltage * current
    return estimate if isfinite(estimate) else None


def pulse_findings(samples, floor_w, *, allow_residual_pulses=False):
    limit_us = STEP_SECONDS * SECOND
    for index in range(1, len(samples) - 1):
        left, middle, right = samples[index - 1:index + 2]
        a, b, c = left.pv1power, middle.pv1power, right.pv1power
        if a is None or b is None or c is None:
            continue
        if not (0 < middle.at_us - left.at_us <= limit_us and 0 < right.at_us - middle.at_us <= limit_us):
            continue
        rise, fall = b - a, b - c
        if max(abs(rise), abs(fall)) >= STEP_WATTS:
            continue  # A qualifying large step is already handled by the existing rule.
        power_shape = rise * fall > 0 and min(abs(rise), abs(fall)) >= max(floor_w, PULSE_DRIFT_FACTOR * abs(c - a))
        if not power_shape and not allow_residual_pulses:
            continue
        left_dc, middle_dc, right_dc = map(dc_power_reference, (left, middle, right))
        if left_dc is None or middle_dc is None or right_dc is None:
            continue
        residual_rise = (b - middle_dc) - (a - left_dc)
        residual_fall = (b - middle_dc) - (c - right_dc)
        residual_size = min(abs(residual_rise), abs(residual_fall))
        if power_shape and residual_rise * rise > 0 and residual_fall * fall > 0 and residual_size >= floor_w:
            rule = "isolated_pulse"
        elif (
            allow_residual_pulses and residual_rise * residual_fall > 0
            and residual_size >= max(floor_w, PULSE_DRIFT_FACTOR * abs((c - right_dc) - (a - left_dc)))
        ):
            rule = "power_residual_pulse"
        else:
            continue
        yield RefinedFinding(
            "pv_step", middle.inverter, right.at_us, b, left.at_us, a,
            rule=rule, signal_at_us=middle.at_us, confirmation_value=c,
            voltage_current_products_w=(left_dc, middle_dc, right_dc),
        )


@dataclass(frozen=True)
class Policy:
    timeout_us_by_device: dict | None = None
    pulse_floor_w: int | None = None

    def detect(self, samples, *, allow_residual_pulses=False):
        findings = detect(samples)
        if self.timeout_us_by_device is not None and samples:
            findings = [finding for finding in findings if finding.kind != "gap"]
            findings.extend(deadline_findings(samples, self.timeout_us_by_device[samples[0].inverter]))
        if self.pulse_floor_w is not None:
            findings.extend(pulse_findings(samples, self.pulse_floor_w, allow_residual_pulses=allow_residual_pulses))
        return sorted(findings, key=lambda finding: finding.at_us)


def day_blocks(series, days):
    blocks = {}
    for inverter, samples in series.items():
        for day in days:
            start = START * SECOND + (day - 16) * DAY_US
            end = start + DAY_US
            lo = bisect_left(samples, start, key=lambda sample: sample.at_us)
            hi = bisect_left(samples, end, key=lambda sample: sample.at_us)
            if hi - lo < 2:
                raise ValueError(f"Insufficient samples for inverter {inverter} on December {day}")
            blocks[inverter, day] = samples[lo:hi]
    return blocks


def cadence_for(blocks):
    gaps = {}
    for (inverter, _), samples in blocks.items():
        gaps.setdefault(inverter, []).extend(right.at_us - left.at_us for left, right in pairwise(samples))
    return {inverter: median(intervals) for inverter, intervals in gaps.items()}


def measured_alerts(blocks, detector):
    return [
        {
            "inverter": inverter,
            "utc_date": f"2025-12-{day:02d}",
            "measurement_rows": len(samples),
            "findings": [asdict(finding) for finding in detector(samples)],
        }
        for (inverter, day), samples in blocks.items()
    ]


def finding_counts(alerts):
    counts = Counter(finding["kind"] for block in alerts for finding in block["findings"])
    return {kind: counts[kind] for kind in ("gap", "soc_range", "pv_step")}


def compare_hits(labels, old_predictions, new_predictions, kind):
    old = {row["id"]: row for row in old_predictions}
    new = {row["id"]: row for row in new_predictions}
    lost, added_controls, common_before, common_after, new_hit_delays = [], [], [], [], []
    for label in labels:
        if label["kind"] != kind:
            continue
        case = label["id"]
        before, after = old[case], new[case]
        old_hits, new_hits = before["injection_hits"], after["injection_hits"]
        if old_hits and not new_hits:
            lost.append(case)
        if not before["control_hits"] and after["control_hits"]:
            added_controls.append(case)
        if new_hits:
            new_delay = (min(hit["at_us"] for hit in new_hits) - label["start_us"]) / SECOND
            if old_hits:
                common_before.append((min(hit["at_us"] for hit in old_hits) - label["start_us"]) / SECOND)
                common_after.append(new_delay)
            else:
                new_hit_delays.append(new_delay)
    return {
        "lost_baseline_cases": lost,
        "additional_control_alerts": added_controls,
        "matched_hit_cases": len(common_before),
        "matched_baseline_median_delay_s": median(common_before) if common_before else None,
        "matched_optimized_median_delay_s": median(common_after) if common_after else None,
        "new_hits": len(new_hit_delays),
        "new_hit_median_delay_s": median(new_hit_delays) if new_hit_delays else None,
    }


def check_rule(kind, blocks, labels, baseline, baseline_counts, predictions, new_counts):
    comparison = compare_hits(labels, baseline, predictions, kind)
    additional = new_counts[kind] - baseline_counts[kind]
    limit = len(blocks) // DEVICE_DAYS_PER_EXTRA_ALERT
    earlier = (
        comparison["matched_hit_cases"] > 0
        and comparison["matched_optimized_median_delay_s"] < comparison["matched_baseline_median_delay_s"]
    )
    accepted = (
        not comparison["lost_baseline_cases"] and not comparison["additional_control_alerts"]
        and additional <= limit and (comparison["new_hits"] > 0 or earlier)
    )
    return {
        **comparison,
        "measured_extra_candidates": additional,
        "measured_extra_candidate_limit": limit,
        "passed": accepted,
    }


def choose_rule(kind, choices, policy_for, blocks, trials, baseline_counts):
    matching_trials = [trial for trial in trials if trial.label["kind"] == kind]
    labels = [trial.label for trial in matching_trials]
    baseline = predictions_for(matching_trials)
    checks = []
    for parameter in choices:
        detector = policy_for(parameter).detect
        predictions = predictions_for(matching_trials, detector)
        natural_counts = finding_counts(measured_alerts(blocks, detector))
        checked = check_rule(kind, blocks, labels, baseline, baseline_counts, predictions, natural_counts)
        checks.append({"parameter": parameter, **checked})
    eligible = [checked for checked in checks if checked["passed"]]
    best = max(
        eligible,
        key=lambda row: (row["new_hits"], -row["measured_extra_candidates"], row["parameter"]),
        default=None,
    )
    return best["parameter"] if best is not None else None, checks


def integrate_holdout(output, measured, labels, policy):
    gaps = []
    for day in measured:
        for finding in day["findings"]:
            if finding["kind"] == "gap":
                gap = dict(finding)
                if finding.get("resumed_at_us") is not None:
                    gap["at_us"] = finding["resumed_at_us"]
                    gap["deadline_us"] = finding["at_us"]
                gaps.append(gap)
    simulation = next(dict(label) for label in labels if label["kind"] == "gap" and label["parameter"] == 110)
    if policy.timeout_us_by_device is not None:
        simulation["deadline_us"] = simulation["previous_sample_us"] + policy.timeout_us_by_device[simulation["inverter"]]
    return evaluate_edgeguard(output, gaps, simulation, GAP_SECONDS, DATABASE_SHA256)


def run(source, output):
    series, _, rejected_keys = prepare_replay(source, output)
    calibration = day_blocks(series, TRIAL_DAYS)
    cal_trials, cal_skipped = plan_trials(series)
    cal_baseline = finding_counts(measured_alerts(calibration, detect))
    cadence = cadence_for(calibration)

    def gap_policy(multiplier):
        return Policy({inverter: round(cadence_us * multiplier) for inverter, cadence_us in cadence.items()})

    gap_multiplier, gap_checks = choose_rule("gap", GAP_MULTIPLIERS, gap_policy, calibration, cal_trials, cal_baseline)
    pulse_floor, pulse_checks = choose_rule(
        "pv_step", PULSE_FLOORS_W, lambda watts: Policy(pulse_floor_w=watts), calibration, cal_trials, cal_baseline,
    )
    timeouts = gap_policy(gap_multiplier).timeout_us_by_device if gap_multiplier is not None else None
    policy = Policy(timeouts, pulse_floor)
    write_json(output / "calibration.json", {
        "utc_december_days": TRIAL_DAYS, "cadence_us": cadence,
        "baseline_measured_candidates": cal_baseline, "skipped_cases": cal_skipped,
        "gap_multipliers": gap_checks, "pulse_floors_w": pulse_checks,
        "chosen": {"gap_multiplier": gap_multiplier, **asdict(policy)},
    })

    holdout = day_blocks(series, HOLDOUT_DAYS)
    trials, skipped = plan_trials(series, HOLDOUT_DAYS)
    labels = [trial.label for trial in trials]
    write_json(output / "holdout-labels.json", {
        "scope": "ARTIFICIAL_INJECTION_ON_HELD_OUT_DATES", "database_sha256": DATABASE_SHA256,
        "utc_december_days": HOLDOUT_DAYS, "labels": labels, "skipped": skipped,
    })
    original = predictions_for(trials)
    optimized = predictions_for(trials, policy.detect)
    write_json(output / "holdout-predictions.json", {"baseline": original, "optimized": optimized})
    old_measured = measured_alerts(holdout, detect)
    new_measured = measured_alerts(holdout, policy.detect)
    old_counts, new_counts = finding_counts(old_measured), finding_counts(new_measured)
    write_json(output / "holdout-measured-candidates.json", {
        "scope": "UNLABELED_REAL_MEASUREMENTS", "baseline": old_measured, "optimized": new_measured,
    })
    checks = {
        kind: check_rule(kind, holdout, labels, original, old_counts, optimized, new_counts)
        for kind in ("gap", "pv_step")
    }
    # The D2/D3 integration only consumes gaps. A power-rule result cannot
    # approve or block that separate path.
    adopted = [kind for kind, check in checks.items() if check["passed"]]
    integration = integrate_holdout(output, new_measured, labels, policy) if "gap" in adopted else None
    result = {
        "schema": "edgeguard.opencem.rule_comparison.v1",
        "archive_sha256": ARCHIVE_SHA256, "database_sha256": DATABASE_SHA256,
        "rejected_source_keys": rejected_keys, "holdout_cases": len(labels), "skipped_cases": skipped,
        "policy": {"gap_multiplier": gap_multiplier, **asdict(policy)},
        "baseline": score(labels, original), "optimized": score(labels, optimized),
        "baseline_measured_candidates": old_counts, "optimized_measured_candidates": new_counts,
        "holdout_checks": checks, "offline_adopted_rules": adopted, "edgeguard": integration,
    }
    write_json(output / "summary.json", result)
    return result


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path, help="A new directory with room for a 4.44 GB temporary database")
    args = parser.parse_args()
    result = run(args.archive.resolve(strict=True), args.out.absolute())
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
