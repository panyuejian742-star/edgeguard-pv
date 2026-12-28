from contextlib import closing
from dataclasses import replace
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from edgeguard_adapter import evaluate_edgeguard, MEASURED, SIMULATED
from optimize import Policy, check_rule, deadline_findings
from replay import (
    FIELDS, SECOND, START, Sample, detect, make_trial, predictions_for, read_measurements, score,
)


def sample(second, inverter=1, power=100, soc=60):
    return Sample(second * SECOND, inverter, power, 230, 1, soc, 300, 25)


class OpenCEMReplayTest(unittest.TestCase):
    def test_loader_counts_missing_and_quarantines_conflicting_keys(self):
        with TemporaryDirectory() as work:
            path = Path(work) / "source.sqlite"
            with closing(sqlite3.connect(path)) as conn, conn:
                conn.execute(f"CREATE TABLE analog_measurements(read_ts, inverter, {', '.join(FIELDS)})")
                rows = [
                    (START + 0.25, 1, None, 200, 1, 40, 400, 25),
                    (START + 1, 1, 150, 200, 1, 42, 400, 25),
                    (START + 1, 1, 175, 200, 1, 42, 400, 25),
                    (START + 2, 1, 100, "bad", 1, 42, 400, 25),
                    (START + 1, 2, 150, 200, 1, 42, 400, 25),
                    (START + 2, 2, 150, 200, 1, 42, 400, 25),
                    (START - 1, 1, 140, 200, 1, 42, 400, 25),
                ]
                conn.executemany("INSERT INTO analog_measurements VALUES (?,?,?,?,?,?,?,?)", rows)
            before = path.read_bytes()
            series, raw, invalid_keys = read_measurements(path)
            self.assertEqual(before, path.read_bytes())
        self.assertEqual(invalid_keys, 0)
        self.assertEqual([row.at_us for row in series[1]], [START * SECOND + 250_000, (START + 2) * SECOND])
        self.assertEqual(len(series[2]), 2)
        self.assertEqual(raw[1]["source_rows"], 4)
        self.assertEqual(raw[1]["duplicate_key_rows"], 1)
        self.assertEqual(raw[1]["conflicting_keys_quarantined"], 1)
        self.assertEqual(raw[1]["missing_by_field"]["pv1power"], 1)
        self.assertEqual(raw[1]["invalid_by_field"]["pv1volt"], 1)

    def test_detector_distinguishes_thresholds_missing_and_recovery(self):
        observations = [
            sample(100), sample(160, power=0), sample(172, power=None),
            sample(184, power=3100, soc=101), sample(196, power=0), sample(257),
        ]
        findings = detect(observations)
        self.assertEqual(
            [(item.kind, item.at_us // SECOND) for item in findings],
            [("soc_range", 184), ("pv_step", 196), ("gap", 257)],
        )
        self.assertEqual(findings[-1].value, 61)

    def test_injection_labels_score_a_miss_and_leave_source_untouched(self):
        source = [sample(ts) for ts in range(100, 280, 12)]
        cases = [
            make_trial(source, 2, "short", "gap", 25, 100 * SECOND),
            make_trial(source, 2, "long", "gap", 110, 100 * SECOND),
            make_trial(source, 2, "soc", "soc_range", -3, 100 * SECOND),
        ]
        labels = [trial.label for trial in cases]
        predictions = predictions_for(cases)
        report = score(labels, predictions)
        self.assertEqual(len(source), 15)
        self.assertEqual(source[2].battsoc, 60)
        self.assertEqual(report["gap"]["tp"], 1)
        self.assertEqual(report["gap"]["fn"], 1)
        self.assertEqual(report["gap"]["tn"], 2)
        self.assertEqual(report["gap"]["recall"], 0.5)
        self.assertEqual(report["gap"]["median_replay_detection_delay_s"], 120)
        self.assertEqual(report["soc_range"]["tp"], 1)
        self.assertIsNone(report["pv_step"]["recall"])
        with self.assertRaisesRegex(ValueError, "identities"):
            score(labels, predictions + predictions[:1])

    def test_real_gaps_and_simulated_transport_have_separate_evidence(self):
        with TemporaryDirectory() as work:
            folder = Path(work)
            result = evaluate_edgeguard(
                folder,
                [{"inverter": 1, "previous_us": 300 * SECOND, "at_us": 450 * SECOND}],
                {"inverter": 2, "previous_sample_us": 87 * SECOND, "start_us": 100 * SECOND,
                 "end_us": 220 * SECOND, "id": "controlled-test"},
                60, "a" * 64,
            )
            for filename, scope, layers in (
                ("measured-offline-d2.sqlite", MEASURED, {"JOURNAL"}),
                ("simulated-offline-d2.sqlite", SIMULATED, {"JOURNAL", "FC03"}),
            ):
                with closing(sqlite3.connect(folder / filename)) as conn:
                    self.assertEqual(conn.execute("SELECT value FROM meta WHERE key='scope'").fetchone()[0], scope)
                    self.assertEqual({row[0] for row in conn.execute("SELECT DISTINCT layer FROM observation")}, layers)
                    self.assertEqual(conn.execute("SELECT COUNT(*) FROM pending").fetchone()[0], 0)
        measured = result["cases"]["measured"]
        simulated = result["cases"]["simulated"]
        self.assertEqual(measured["transition_types"], {
            "RECORDED_NO_VALID_DATA_CAUSE_UNDETERMINED": 1,
            "WATCHDOG_CLEAR_FC03_RECOVERY_UNVERIFIED": 1,
        })
        self.assertEqual(measured["d3_rule_claims"], 0)
        self.assertEqual(simulated["transition_types"], {
            "GATEWAY_MODBUS_READ_ERROR_OBSERVED": 1,
            "GATEWAY_MODBUS_READ_FAILURE_ASSOCIATED_WITH_DATA_STALENESS": 1,
            "FC03_AND_VALID_DATA_RECOVERY_OBSERVED": 1,
        })
        self.assertEqual(simulated["d3_rule_claims"], 3)
        self.assertEqual(simulated["model_requests"], 0)

    def test_replay_timer_fires_before_resumption_and_censors_tail(self):
        observations = [sample(ts) for ts in (100, 112, 136, 172, 202)]
        alerts = list(deadline_findings(observations, 30 * SECOND))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].at_us, 166 * SECOND)
        self.assertEqual(alerts[0].resumed_at_us, 172 * SECOND)
        self.assertEqual(alerts[0].value, 36)

    def test_pulse_waits_for_confirmation_without_duplicating_large_steps(self):
        policy = Policy(pulse_floor_w=800)
        prefix = [sample(100, power=100), sample(112, power=1050)]
        self.assertEqual(policy.detect(prefix), [])
        self.assertEqual(policy.detect(prefix + [sample(124, power=1040)]), [])
        self.assertEqual(policy.detect(prefix + [sample(124, power=None)]), [])
        self.assertEqual(policy.detect(prefix + [sample(145, power=110)]), [])
        alerts = policy.detect(prefix + [sample(124, power=110)])
        self.assertEqual(len(alerts), 1)
        self.assertEqual((alerts[0].signal_at_us, alerts[0].at_us), (112 * SECOND, 124 * SECOND))
        consistent = [
            replace(row, pv1curr=row.pv1power / row.pv1volt)
            for row in prefix + [sample(124, power=110)]
        ]
        self.assertEqual(policy.detect(consistent), [])
        self.assertEqual(policy.detect([replace(prefix[0], pv1curr=None), prefix[1], sample(124, power=110)]), [])
        large_step = [sample(100, power=100), sample(112, power=3000), sample(124, power=100)]
        self.assertEqual(policy.detect(large_step), detect(large_step))

    def test_adoption_rejects_lost_hits_and_new_control_alerts(self):
        labels = [{"id": "gap-1", "kind": "gap", "start_us": 100 * SECOND}]
        hit = {"at_us": 132 * SECOND}
        baseline = [{"id": "gap-1", "control_hits": [], "injection_hits": [hit]}]
        candidate = [{"id": "gap-1", "control_hits": [hit], "injection_hits": []}]
        report = check_rule("gap", range(4), labels, baseline, {"gap": 0}, candidate, {"gap": 0})
        self.assertEqual(report["lost_baseline_cases"], ["gap-1"])
        self.assertEqual(report["additional_control_alerts"], ["gap-1"])
        self.assertFalse(report["passed"])

    def test_residual_confirms_a_masked_spike_and_ignores_a_coherent_ramp(self):
        policy = Policy(pulse_floor_w=800)
        before, middle, after = [
            replace(sample(ts, power=power), pv1curr=power / 230)
            for ts, power in ((100, 500), (112, 1100), (124, 2400))
        ]
        inconsistent = replace(middle, pv1power=2100)
        self.assertEqual(policy.detect([before, inconsistent, after]), [])
        self.assertEqual(policy.detect([before, inconsistent], allow_residual_pulses=True), [])
        alerts = policy.detect([before, inconsistent, after], allow_residual_pulses=True)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].rule, "power_residual_pulse")
        self.assertEqual((alerts[0].signal_at_us, alerts[0].at_us), (112 * SECOND, 124 * SECOND))

        coherent = replace(inconsistent, pv1curr=2100 / 230)
        self.assertEqual(policy.detect([before, coherent, after], allow_residual_pulses=True), [])
        missing_reference = replace(after, pv1curr=None)
        self.assertEqual(policy.detect([before, inconsistent, missing_reference], allow_residual_pulses=True), [])


if __name__ == "__main__":
    unittest.main()
