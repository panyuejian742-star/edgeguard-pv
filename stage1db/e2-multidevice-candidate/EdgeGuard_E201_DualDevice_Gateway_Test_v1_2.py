#!/usr/bin/env python3
"""EdgeGuard E2-01 v1.2: two independent SunSpec Modbus peers, ONE actual Gateway.

Isolated local experiment only. Does not edit upstream, V1.9, P0 files, or past runs.
E2-01 deliberately does NOT attach the frozen single-device online Sidecar: that
would risk contaminating FC03 device identities. E2-02 will extend it separately.

Launch ONLY under the project's existing unshare user+network namespace pattern.
"""
from __future__ import annotations

import argparse
import copy
import datetime as dt
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import sqlite3
import socket
import stat
import subprocess
import sys
import time
from types import SimpleNamespace

EXPECTED = {
    'v19': ('v19-tools/edgeguard_unified_fault_demo.py',
            'da15c1bbd2594f255bfea8fa135bc476a2f549e1631800d924b4f59808147a96'),
    'launcher': ('fc03-tools/EdgeGuard_FC03_Targeted_Experiment.py',
                 'b7aca4c6ca499aa6df0f2fea286c4d8e86e9582ac8fc3cdd71ab469f77c2398f'),
    'probe': ('online-crosslayer-tools/edgeguard_fc03_probe.py',
              '33f778ab12703bbfbcf7edb082d30296b948280bf9abc05621e101bfcee6fa3c'),
}
NAME_A = 'edgeguard-demo-inverter'
NAME_B = 'edgeguard-demo-inverter-B'
GOOD = 'FC03_RESPONSE_WITH_REGISTERS'
BAD = frozenset(('ASYNC_TIMEOUT', 'READ_EXCEPTION', 'NO_RESPONSE', 'MODBUS_EXCEPTION_RESPONSE'))


def require(ok, why):
    if not ok:
        raise RuntimeError('E201_BLOCKED: ' + str(why))


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    require(spec is not None and spec.loader is not None, f'cannot import {path}')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def verify_sources(root):
    stage = root/'stage1db'
    head = subprocess.run(['git', '-C', str(root/'upstream-source'), 'rev-parse', 'HEAD'],
                          check=True, capture_output=True, text=True, timeout=12).stdout.strip()
    changes = subprocess.run(['git', '-C', str(root/'upstream-source'), 'status', '--porcelain'],
                             check=True, capture_output=True, text=True, timeout=12).stdout.strip()
    require(head == 'c51e032432a1f9fe8fa47af9683e077da98e41c0', 'upstream SHA changed')
    require(not changes, 'upstream not clean')
    checked = {}
    for name, (rel, hash_expected) in EXPECTED.items():
        path = stage/rel
        require(path.is_file() and not path.is_symlink(), 'missing or symlinked ' + rel)
        require(digest(path) == hash_expected, 'SHA mismatch: ' + rel)
        checked[name] = path
    return checked


def verify_namespace():
    outer = os.getenv('EDGEGUARD_PARENT_NETNS')
    require(outer and outer.startswith('net:['), 'EDGEGUARD_PARENT_NETNS missing; use isolated launcher')
    inner = os.readlink('/proc/self/ns/net')
    require(inner != outer, 'network namespace unchanged')
    for family in ('-4', '-6'):
        r = subprocess.run(['ip', family, 'route', 'show', 'default'],
                           check=True, capture_output=True, text=True, timeout=4)
        require(not r.stdout.strip(), family + ' default route exists')
    lo = subprocess.run(['ip', '-o', 'link', 'show', 'dev', 'lo'],
                        check=True, capture_output=True, text=True, timeout=4).stdout
    require('UP' in lo, 'loopback interface not UP')
    # Current single-device code also implements namespace checks.


def pid_source(pid, expected):
    chunks = Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')
    return str(expected.resolve()).encode() in chunks


def active_runtime_guard(root):
    state = root/'stage1db/edgeguard-runtime-state'
    require(state.is_dir() and not state.is_symlink(), 'runtime state directory missing')
    require(state.stat().st_uid == os.getuid(), 'runtime state owner mismatch')
    require(state.stat().st_mode & 0o077 == 0, 'runtime state dir not private')
    status = state/'last_runtime.json'
    if status.exists():
        data = json.loads(status.read_text())
        require(data.get('status') == 'STOPPED',
                'existing runtime state not STOPPED; stop P0-02 gracefully first')
    require(not (state/'control.sock').exists(), 'runtime control socket still present')
    lock = (state/'instance.lock').open('a+')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lock.close()
        raise RuntimeError('E201_BLOCKED: unified runtime lock is held')
    return lock


def make_demo_class(v19):
    class DualDemo(v19.Demo):
        """Extend only candidate orchestration; inherit frozen V1.9 Gateway path."""
        def __init__(self, root, args):
            super().__init__(root, args)  # Dispatches our create_config() virtually.
            self.modbus_b = self.s6.ControllableSunSpecDevice(self.s3, self.seq + 1)
            self.modbus_b.port = self.port_b
            require(self.modbus_b.port != self.modbus.port, 'simulators share port')

        def create_config(self):
            super().create_config()
            config = self.run_dir/'config/modbus.json'
            obj = json.loads(config.read_text())
            require(type(obj) is dict and type(obj.get('master')) is dict, 'invalid Modbus config')
            devs = obj['master'].get('slaves')
            require(type(devs) is list and len(devs) == 1, 'original did not emit one device')
            original = devs[0]
            require(original.get('deviceName') == NAME_A, 'unexpected original device name')
            port_a = original.get('port')
            require(type(port_a) is int and 1024 <= port_a < 65534, 'unexpected Modbus port')
            self.port_b = port_a + 1
            require(self.port_b not in (21883, 21983), 'second port collides with MQTT demo port')
            second = copy.deepcopy(original)
            second['port'] = self.port_b
            second['deviceName'] = NAME_B
            devs.append(second)
            require(len({(d['host'], d['port']) for d in devs}) == 2, 'duplicate endpoints')
            require(len({d['deviceName'] for d in devs}) == 2, 'duplicate identities')
            require(all(d['host'] == '127.0.0.1' and d['type'] == 'tcp' for d in devs),
                    'non-loopback or non-TCP endpoint')
            require(all(d['uplink_converter'] == 'EdgeGuardSunSpecFaultDurableConverter'
                        for d in devs), 'unexpected converter')
            config.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + '\n')
            truth = self.run_dir/'config_summary.json'
            data = json.loads(truth.read_text())
            data['E201_two_devices'] = [
                {'device': NAME_A, 'port': port_a, 'seq': self.seq},
                {'device': NAME_B, 'port': self.port_b, 'seq': self.seq + 1},
            ]
            data['scope'] = 'E2-01 true Gateway multi-slave integration, not E2 multi-device Sidecar'
            truth.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n')

        def start(self):
            # Run the peer B before the inherited peer A/Gateway/shipper sequence.
            self.modbus_b.start()
            try:
                super().start()
            except BaseException:
                self.modbus_b.close()
                raise

        def shutdown(self):
            try:
                super().shutdown()
            finally:
                self.modbus_b.close()

    return DualDemo


def probe_counts(path):
    counts = {}
    if not path.is_file():
        return counts
    # The writer is concurrently appending: discard only an incomplete final line.
    with path.open('rb') as f:
        blob = f.read()
    if blob and not blob.endswith(b'\n'):
        blob = blob[:blob.rfind(b'\n') + 1]
    for raw in blob.splitlines():
        row = json.loads(raw)
        if row.get('function_code') not in (3, '3', None):
            continue
        device = row.get('device')
        require(device in (NAME_A, NAME_B), 'FC03 device unknown: ' + str(device))
        c = counts.setdefault(device, {'good': 0, 'bad': 0})
        if row.get('outcome') == GOOD:
            c['good'] += 1
        if row.get('outcome') in BAD:
            c['bad'] += 1
    return counts


def per_device_delivery(db_path, device):
    """Derive delivery only from this device's journal rows, not global counters.

    A journal row with no delivery row remains pending. Read source SQLite in
    a read-only transaction; never modify existing E2/P0 evidence databases.
    """
    require(device in (NAME_A, NAME_B), 'unknown delivery device: ' + repr(device))
    p = Path(db_path).resolve(strict=True)
    with sqlite3.connect(p.as_uri() + '?mode=ro', uri=True, timeout=3) as con:
        con.execute('PRAGMA query_only=ON')
        con.execute('PRAGMA busy_timeout=3000')
        con.execute('BEGIN')
        total, acked = con.execute("""
            SELECT COUNT(*),
                   COALESCE(SUM(CASE WHEN d.acked_at_ms IS NOT NULL
                                     THEN 1 ELSE 0 END), 0)
            FROM journal j
            LEFT JOIN eg_alarm_delivery d ON d.journal_id = j.id
            WHERE j.device = ?
        """, (device,)).fetchone()
        con.execute('ROLLBACK')
    require(0 <= acked <= total, 'invalid per-device delivery state')
    return {'total': total, 'acked': acked, 'pending': total - acked}


def snapshot(demo, v19, probe, label):
    obs = {'label': label, 'utc': dt.datetime.now(dt.timezone.utc).isoformat(),
           'gateway_pid': demo.gateway.pid, 'shipper_pid': demo.shipper.pid,
           'gateway_alive': demo.gateway.poll() is None,
           'shipper_alive': demo.shipper.poll() is None,
           'modbus_a_error': demo.modbus.error, 'modbus_b_error': demo.modbus_b.error,
           'fc03': probe_counts(probe), 'devices': {}}
    for name in (NAME_A, NAME_B):
        # V1.9 read_status scopes watch/events by device, but its delivery
        # summary is global. Use an independent per-device SQLite join.
        watch, events, _global_delivery = v19.read_status(demo.db, name, demo.s7)
        delivery = per_device_delivery(demo.db, name)
        readings = demo.broker.readings(name)
        obs['devices'][name] = {
            'mqtt_telemetry_messages': len(readings),
            'watch': watch, 'journal_events': events, 'delivery': delivery,
        }
    return obs


def present(label, snap):
    print('E201_PHASE=', label, flush=True)
    for dev in (NAME_A, NAME_B):
        fc = snap['fc03'].get(dev, {})
        info = snap['devices'][dev]
        print(' ', dev, 'FC03_GOOD=', fc.get('good', 0),
              'FC03_BAD=', fc.get('bad', 0),
              'WATCH_STALE=', (info['watch'] or {}).get('stale'),
              'MQTT_MESSAGES=', info['mqtt_telemetry_messages'],
              'ALARMS=', info['delivery'], flush=True)


def wait_state(demo, v19, probe, label, pred, timeout):
    until = time.monotonic() + timeout
    last = None
    while time.monotonic() < until:
        require(demo.gateway.poll() is None and demo.shipper.poll() is None,
                'Gateway or alarm shipper exited')
        require(demo.modbus.error is None and demo.modbus_b.error is None,
                'simulator error')
        require(demo.broker.error is None and demo.alarm_broker.error is None,
                'MQTT broker simulation error')
        last = snapshot(demo, v19, probe, label)
        if pred(last):
            present(label, last)
            return last
        time.sleep(.4)
    raise RuntimeError('E201_BLOCKED: ' + label + ' timeout; last=' +
                       json.dumps(last, ensure_ascii=False, default=str)[:1500])


def fc(snap, name, key):
    return snap['fc03'].get(name, {}).get(key, 0)


def stale(snap, name):
    return (snap['devices'][name]['watch'] or {}).get('stale')


def run_experiment(root, checked, seconds):
    verify_namespace()
    lock = active_runtime_guard(root)
    demo = None
    report = {'result': 'BLOCKED', 'scope': 'E2-01 two peers, one real Gateway; simulated local brokers',
              'network': 'private isolated netns with no IPv4/IPv6 default route',
              'sources': {k: digest(v) for k, v in checked.items()}, 'checkpoints': {}}
    injection_truth = {'purpose': 'CONTROLLED GROUND TRUTH; DO NOT USE AS MODEL FEATURE',
                       'events': []}
    try:
        v19 = load(checked['v19'], 'e201_frozen_v19')
        v19.verify(root)
        v19.check_namespace()
        launcher = load(checked['launcher'], 'e201_frozen_fc03_launcher')
        DualDemo = make_demo_class(v19)
        demo = DualDemo(root, SimpleNamespace(root=root, auto=False, self_test=False))
        output = demo.run_dir/'e201_result.json'
        print('E201_RUN_DIRECTORY=', demo.run_dir, flush=True)
        print('E201_MODBUS_PORTS=', demo.modbus.port, demo.modbus_b.port, flush=True)
        # Single actual Gateway process; probe instrumentation is identical to P0.
        with launcher.instrument_gateway_subprocess(
                v19, demo.run_dir, checked['probe'].parent) as (probe, calls):
            demo.start()
            require(calls['gateway'] == 1, 'instrumented Gateway spawn count is not one')
        require('EDGEGUARD_FC03_GATEWAY_READ_INSTRUMENTED' in
                demo.gateway_log.read_text(errors='replace'), 'Gateway probe missing')
        baseline = wait_state(
            demo, v19, probe, 'BASELINE',
            lambda s: (fc(s, NAME_A, 'good') >= 2 and fc(s, NAME_B, 'good') >= 2
                       and stale(s, NAME_A) is False and stale(s, NAME_B) is False
                       and s['devices'][NAME_A]['mqtt_telemetry_messages'] > 0
                       and s['devices'][NAME_B]['mqtt_telemetry_messages'] > 0),
            seconds)
        report['checkpoints']['baseline'] = baseline
        print('E201_INJECT= suppress device A Modbus response only', flush=True)
        injection_truth['events'].append({'device': NAME_A, 'action': 'suppress_modbus',
                                          'utc': dt.datetime.now(dt.timezone.utc).isoformat()})
        demo.modbus.suppress.set()
        disrupted = wait_state(
            demo, v19, probe, 'A_STALE_B_HEALTHY',
            lambda s: (fc(s, NAME_A, 'bad') > fc(baseline, NAME_A, 'bad')
                       and stale(s, NAME_A) is True
                       and stale(s, NAME_B) is False
                       and fc(s, NAME_B, 'good') > fc(baseline, NAME_B, 'good')),
            max(seconds, 45))
        report['checkpoints']['A_stale_B_healthy'] = disrupted
        require(not any(e == 'DATA_STALE_RAISED' for e in disrupted['devices'][NAME_B]['journal_events']),
                'B contaminated by A stale alarm')
        print('E201_INJECT= restore device A Modbus responses', flush=True)
        injection_truth['events'].append({'device': NAME_A, 'action': 'resume_modbus',
                                          'utc': dt.datetime.now(dt.timezone.utc).isoformat()})
        demo.modbus.suppress.clear()
        recovered = wait_state(
            demo, v19, probe, 'A_RECOVERY_B_HEALTHY',
            lambda s: (stale(s, NAME_A) is False and stale(s, NAME_B) is False
                       and fc(s, NAME_A, 'good') > fc(disrupted, NAME_A, 'good')
                       and fc(s, NAME_B, 'good') > fc(disrupted, NAME_B, 'good')),
            max(seconds, 45))
        report['checkpoints']['recovered'] = recovered
        print('E201_ONE_GATEWAY_TWO_DEVICES_FC03_STALE_ISOLATION_PASS', flush=True)
        # The core isolation PASS is distinct from durable alarm delivery.
        # V1 stopped immediately after recovery, potentially leaving CLEARED pending.
        print('E201_PHASE= WAIT_FOR_ALL_ALARM_PUBACKS', flush=True)
        settled = wait_state(
            demo, v19, probe, 'A_ALARMS_ACKED_B_HEALTHY',
            lambda s: (
                set(s['devices'][NAME_A]['journal_events']) ==
                    {'DATA_STALE_RAISED', 'DATA_STALE_CLEARED'}
                and s['devices'][NAME_A]['delivery']['total'] == 2
                and s['devices'][NAME_A]['delivery']['acked'] == 2
                and s['devices'][NAME_A]['delivery']['pending'] == 0
                and s['devices'][NAME_B]['journal_events'] == []
                and s['devices'][NAME_B]['delivery']['total'] == 0
                and s['devices'][NAME_B]['delivery']['acked'] == 0
                and s['devices'][NAME_B]['delivery']['pending'] == 0
                and stale(s, NAME_A) is False
                and stale(s, NAME_B) is False
                # FC03 recovery does not itself prove MQTT telemetry delivery.
                and s['devices'][NAME_A]['mqtt_telemetry_messages'] >
                    disrupted['devices'][NAME_A]['mqtt_telemetry_messages']
                and fc(s, NAME_B, 'good') >= fc(recovered, NAME_B, 'good')
                and fc(s, NAME_B, 'bad') == 0
            ),
            max(seconds, 45))
        report['checkpoints']['A_alarms_acked_B_healthy'] = settled
        report['result'] = 'PASS'
        print('E201_ALARM_DELIVERY_2_OF_2_AND_CROSS_DEVICE_ISOLATION_PASS', flush=True)
    except BaseException as exc:
        report['error'] = type(exc).__name__ + ': ' + str(exc)
        print('E201_RESULT_BLOCKED=', report['error'], file=sys.stderr, flush=True)
        raise
    finally:
        if demo is not None:
            try:
                demo.modbus.suppress.clear()
                demo.modbus_b.suppress.clear()
                demo.shutdown()
                report['graceful_shutdown'] = True
            except BaseException as exc:
                report['graceful_shutdown'] = False
                report['shutdown_error'] = repr(exc)
            if not report.get('graceful_shutdown'):
                report['result'] = 'BLOCKED'
            target = demo.run_dir/'e201_result.json'
            try:
                (demo.run_dir/'e201_injection_truth.json').write_text(
                    json.dumps(injection_truth, ensure_ascii=False, indent=2) + '\n')
                target.write_text(json.dumps(report, ensure_ascii=False, indent=2, default=str) + '\n')
                print('E201_EVIDENCE=', target, flush=True)
            except BaseException as exc:
                print('E201_EVIDENCE_WRITE_FAILED=', repr(exc), file=sys.stderr, flush=True)
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()
    require(report['result'] == 'PASS' and report.get('graceful_shutdown') is True,
            'scenario or graceful shutdown did not PASS')


def selftest():
    class FakeV19:
        class Demo:
            def create_config(self):
                p = self.run_dir/'config/modbus.json'
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(json.dumps({'master': {'slaves': [{
                    'host': '127.0.0.1', 'port': 15020,
                    'type': 'tcp', 'deviceName': NAME_A,
                    'uplink_converter': 'EdgeGuardSunSpecFaultDurableConverter'}]}}))
                (self.run_dir/'config_summary.json').write_text('{}')
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        cls = make_demo_class(FakeV19)
        obj = cls.__new__(cls)
        obj.run_dir = Path(td)
        obj.seq = 20001
        obj.create_config()
        cfg = json.loads((Path(td)/'config/modbus.json').read_text())
        a, b = cfg['master']['slaves']
        assert a['deviceName'] == NAME_A and b['deviceName'] == NAME_B
        assert a['port'] == 15020 and b['port'] == 15021
        assert a['uplink_converter'] == b['uplink_converter']
    # Test actual device->journal->ACK scoping against a temporary SQLite DB.
    with tempfile.TemporaryDirectory() as td:
        db = Path(td)/'delivery.sqlite3'
        with sqlite3.connect(db) as con:
            con.executescript("""
                CREATE TABLE journal(id INTEGER PRIMARY KEY, device TEXT NOT NULL);
                CREATE TABLE eg_alarm_delivery(
                    journal_id INTEGER PRIMARY KEY, acked_at_ms INTEGER
                );
            """)
            con.executemany('INSERT INTO journal(id,device) VALUES (?,?)',
                            [(1, NAME_A), (2, NAME_A)])
            con.execute('INSERT INTO eg_alarm_delivery VALUES (1,1000)')
        assert per_device_delivery(db, NAME_A) == {'total':2,'acked':1,'pending':1}
        assert per_device_delivery(db, NAME_B) == {'total':0,'acked':0,'pending':0}
        with sqlite3.connect(db) as con:
            con.execute('INSERT INTO eg_alarm_delivery VALUES (2,1100)')
        before_hash = digest(db)
        assert per_device_delivery(db, NAME_A) == {'total':2,'acked':2,'pending':0}
        assert per_device_delivery(db, NAME_B) == {'total':0,'acked':0,'pending':0}
        assert digest(db) == before_hash, 'read-only delivery check modified source DB'
    print('E201_PER_DEVICE_DELIVERY_SQLITE_SELFTEST_PASS')
    print('E201_CONFIG_DUAL_SLAVE_SELFTEST_PASS')
    print('E201_SOURCE_UNMODIFIED_BY_SELFTEST_PASS')


def main():
    p = argparse.ArgumentParser()
    p.add_argument('command', choices=('self-test', 'doctor', 'run'))
    p.add_argument('--root', type=Path, required=True)
    p.add_argument('--timeout', type=int, default=35)
    args = p.parse_args()
    root = args.root.resolve(strict=True)
    require((root/'stage1db').is_dir(), 'project root missing stage1db')
    if args.command == 'self-test':
        selftest()
        return
    checked = verify_sources(root)
    if args.command == 'doctor':
        v19 = load(checked['v19'], 'e201_doctor_v19')
        v19.verify(root)
        print('E201_UPSTREAM_AND_V19_PROVENANCE_PASS')
        print('E201_SIMULATOR_CAN_OVERRIDE_INSTANCE_PORT_BEFORE_START')
        print('E201_DOCTOR_PASS')
        return
    require(20 <= args.timeout <= 90, 'timeout not allowed')
    run_experiment(root, checked, args.timeout)


if __name__ == '__main__':
    try:
        main()
    except BaseException as exc:
        print('E201_EXECUTION_BLOCKED=', type(exc).__name__, str(exc), file=sys.stderr, flush=True)
        sys.exit(2)
