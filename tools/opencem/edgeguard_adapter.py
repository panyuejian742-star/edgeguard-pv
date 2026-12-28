"""Use the pinned EdgeGuard D2 transaction and D3 evidence rules in an offline run."""

from collections import Counter
from contextlib import closing
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "stage1db/p1-product-candidate"
D2_LIVE = BASE / "EdgeGuard_D2_Live_Incremental_Candidate_20261021/tools/d2_live.py"
D3_BRIDGE = BASE / "EdgeGuard_D3_Event_Bridge_20261023/edgeguard_d3_event_bridge.py"
MEASURED = "OPENCEM_MEASURED_FILE_REPLAY"
SIMULATED = "OPENCEM_ARTIFICIAL_FC03_REPLAY"
SECOND = 1_000_000


def load_module(name, path):
    spec = spec_from_file_location(name, path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def stale_pair(inverter, previous_us, resumed_us, threshold, *, deadline_us=None, **provenance):
    start = previous_us + threshold * SECOND if deadline_us is None else deadline_us
    if not previous_us < start < resumed_us:
        raise ValueError("The stale deadline must fall inside the outage")
    origin = {"previous_sample_us": previous_us, "resumed_sample_us": resumed_us, **provenance}
    return [
        (inverter, start, "JOURNAL", "DATA_STALE_RAISED", origin),
        (inverter, resumed_us, "JOURNAL", "DATA_STALE_CLEARED", origin),
    ]


def measured_events(findings, threshold):
    return [
        event for gap in findings
        for event in stale_pair(
            gap["inverter"], gap["previous_us"], gap["at_us"], threshold,
            deadline_us=gap.get("deadline_us"),
        )
    ]


def simulated_events(label, threshold, good_outcome):
    device = label["inverter"]
    previous = label["previous_sample_us"]
    resumed = label["end_us"]
    raised, cleared = stale_pair(
        device, previous, resumed, threshold, deadline_us=label.get("deadline_us"), trial_id=label["id"],
    )
    timeout = max(label["start_us"], raised[1] - 5 * SECOND)
    if timeout >= raised[1]:
        raise ValueError("The simulated timeout must precede the stale event")
    origin = raised[4]
    return [
        (device, previous, "FC03", good_outcome, origin),
        (device, timeout, "FC03", "ASYNC_TIMEOUT", origin),
        raised,
        (device, resumed, "FC03", good_outcome, origin),
        cleared,
    ]


def normalize_events(specs, scope, devices, source_hash):
    events = []
    evidence = {}
    for position, (inverter, at_us, layer, observation, provenance) in enumerate(specs, 1):
        fact = {
            "scope": scope,
            "opencem_inverter": inverter,
            "at_us": at_us,
            "layer": layer,
            "observation": observation,
            "database_sha256": source_hash,
            **provenance,
        }
        raw = json.dumps(fact, sort_keys=True, separators=(",", ":")).encode()
        identifier = sha256(raw).hexdigest()
        evidence[identifier] = fact
        events.append({
            "device": devices[inverter],
            "at_ms": at_us // 1000,
            "source": layer,
            "loc": position,
            "outcome": observation if layer == "FC03" else None,
            "event": observation if layer == "JOURNAL" else None,
            "evidence_id": identifier,
            "source_hash": identifier,
            "source_ref": f"{scope}/analog_measurements?inverter={inverter}&t_us={at_us}",
        })
    return events, evidence


def write_ledger(live, rules, ledger, events, scope, source_hash):
    # The transaction expects two cursor anchors. Offline events have their own
    # provenance and never advance cursors into the live Gateway or journal.
    with TemporaryDirectory(prefix=".opencem-cursors-", dir=ledger.parent) as work:
        folder = Path(work)
        fc03 = folder / "empty_fc03"
        journal = folder / "empty_journal.sqlite"
        fc03.touch(exist_ok=False)
        with closing(sqlite3.connect(journal)) as conn:
            conn.execute("CREATE TABLE journal(id INTEGER, device TEXT, event TEXT, at_ms INTEGER)")
        with closing(sqlite3.connect(ledger, isolation_level=None)) as conn:
            conn.executescript(live.DDL)
            conn.executemany("INSERT INTO meta VALUES (?, ?)", (
                ("schema", "edgeguard.opencem.offline_d2.v1"),
                ("scope", scope),
                ("database_sha256", source_hash),
            ))
            dev, ino = live.file_identity(fc03)
            empty_hash = live.digest(b"")
            conn.execute("INSERT INTO cursor VALUES (1, 0, ?, ?, ?, 0, ?)", (empty_hash, dev, ino, empty_hash))
            conn.executemany(
                "INSERT INTO state VALUES (?, 'INSUFFICIENT_ACTIVE_EVIDENCE', NULL, NULL, NULL, NULL, NULL, 0)",
                ((device,) for device in rules.DEVICES),
            )
            replay_clock_ms = max((event["at_ms"] for event in events), default=0)
            stats = live.commit_tick(conn, folder, fc03, journal, rules, events, 0, 0, replay_clock_ms, 0)
            integrity = conn.execute("PRAGMA quick_check").fetchone()[0]
            if stats["pending"] or stats["late_quarantined"] or stats["processed"] != len(events) or integrity != "ok":
                raise ValueError("Offline D2 did not persist all observations in event order")
            states = dict(conn.execute("SELECT device, verdict FROM state"))
    return {**stats, "integrity": integrity, "states": states}


def project_d3(bridge, ledger, scope, evidence):
    rows = []
    watermark = 0
    with closing(bridge.reader(ledger.parent, ledger)) as conn:
        while transitions := bridge.select_after(conn, watermark):
            for transition in transitions:
                checked = bridge.check_transition(conn, transition)
                rule_record = bridge.processed_item(checked, "MODEL_DISABLED_RULE_ONLY")
                claims = rule_record["claims_verified_by_rules"]
                for claim in claims:
                    if scope == SIMULATED:
                        claim["statement_cn"] = "离线模拟：" + claim["statement_cn"]
                rows.append({
                    "scope": scope,
                    "transition_id": checked["transition_id"],
                    "inverter": evidence[checked["trigger_evidence_id"]]["opencem_inverter"],
                    "at_ms": checked["at_ms"],
                    "previous": checked["previous"],
                    "current": checked["current"],
                    "evidence_ids": checked["evidence_ids"],
                    "claims": claims,
                    "model_requests": rule_record["model_requests"],
                    "physical_root_cause_verified": rule_record["physical_root_cause_verified"],
                })
            watermark = transitions[-1][0]
    return rows


def evaluate_edgeguard(output, natural_gaps, simulated_gap, threshold, source_hash):
    bridge = load_module("opencem_d3_bridge", D3_BRIDGE)
    if bridge.file_hash(D2_LIVE) != bridge.D2_SHA:
        raise ValueError("Pinned EdgeGuard D2-live source mismatch")
    live = load_module("opencem_d2_live", D2_LIVE)
    rules = live.load_d2(ROOT)
    devices = dict(zip((1, 2), rules.DEVICES, strict=True))
    result = {
        "inverter_to_internal_d2_alias": devices,
        "d2_rule_sha256": live.D2_SHA,
        "d2_transaction_sha256": bridge.D2_SHA,
        "d3_bridge_sha256": bridge.file_hash(D3_BRIDGE),
        "cases": {},
    }
    cases = (
        ("measured", MEASURED, measured_events(natural_gaps, threshold)),
        ("simulated", SIMULATED, simulated_events(simulated_gap, threshold, rules.GOOD)),
    )
    for name, scope, specs in cases:
        events, evidence = normalize_events(specs, scope, devices, source_hash)
        ledger = output / f"{name}-offline-d2.sqlite"
        counts = write_ledger(live, rules, ledger, events, scope, source_hash)
        projected = project_d3(bridge, ledger, scope, evidence)
        path = output / f"{name}-edgeguard-evidence.json"
        with path.open("x", encoding="utf-8") as stream:
            json.dump({"scope": scope, "evidence": evidence, "transitions": projected}, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
        result["cases"][name] = {
            "scope": scope,
            **counts,
            "transition_types": dict(Counter(record["current"] for record in projected)),
            "d3_rule_claims": sum(len(record["claims"]) for record in projected),
            "model_requests": sum(record["model_requests"] for record in projected),
        }
    return result
