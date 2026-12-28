"""Check the pinned visibility query and the product's point-level acceptance."""

from contextlib import closing, redirect_stderr, redirect_stdout
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from io import StringIO
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from types import ModuleType
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / 'tools/e2e01.py'
spec = spec_from_file_location('telemetry_reader', SOURCE)
reader = module_from_spec(spec)
# Windows lacks fcntl. These SQL/REST tests never acquire a runtime lock.
# The empty placeholder has no lock functions and is scoped to this import.
if sys.platform == 'win32':
    with patch.dict(sys.modules, {'fcntl': ModuleType('fcntl')}):
        spec.loader.exec_module(reader)
else:
    spec.loader.exec_module(reader)


class TelemetryCounts(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
        self.db.executescript('CREATE TABLE device(id TEXT,name TEXT); CREATE TABLE ts_kv(entity_id TEXT,ts INT);')
        self.db.executemany('INSERT INTO device VALUES (?,?)', [('a', reader.DEVICE_A), ('b', reader.DEVICE_B)])
        # SQLite executes the same join and count. Only the PostgreSQL text cast
        # is omitted here. Real PostgreSQL is checked separately at acceptance.
        self.query = patch.object(reader, 'pg', side_effect=lambda sql: [row[0] for row in self.db.execute(sql.replace('::text', ''))])
        self.pg = self.query.start()
        self.addCleanup(self.query.stop)

    def test_empty_window_returns_zero_for_both_devices(self):
        self.assertEqual(reader.fresh_counts(200, 300), {reader.DEVICE_A: 0, reader.DEVICE_B: 0})

    def test_one_real_row_is_counted_and_an_unmatched_device_is_zero(self):
        self.db.execute("INSERT INTO ts_kv VALUES ('a', 250)")
        self.assertEqual(reader.fresh_counts(200, 300), {reader.DEVICE_A: 1, reader.DEVICE_B: 0})
        self.db.execute("INSERT INTO ts_kv VALUES ('b', 250)")
        self.assertEqual(reader.fresh_counts(200, 300), {reader.DEVICE_A: 1, reader.DEVICE_B: 1})

    def test_only_the_requested_devices_and_inclusive_time_bounds_match(self):
        self.db.executemany('INSERT INTO ts_kv VALUES (?,?)',
                            [('a', 199), ('a', 200), ('a', 300), ('b', 301), ('unrelated', 250)])
        self.assertEqual(reader.fresh_counts(200, 300), {reader.DEVICE_A: 2, reader.DEVICE_B: 0})

    def test_invalid_window_is_rejected_before_a_query(self):
        for start, end in ((0, 2), (2, 2), (3, 2)):
            with self.subTest(start=start, end=end), self.assertRaisesRegex(reader.Blocked, 'INVALID_TIME_RANGE'):
                reader.fresh_counts(start, end)
        self.pg.assert_not_called()


class ReadbackQuality(unittest.TestCase):
    product = Path(__file__).resolve().parents[4] / 'tools/product/edgeguard_business_health.py'
    a, b = reader.DEVICE_A, reader.DEVICE_B
    power, state, health = reader.TS_KEYS

    @classmethod
    def setUpClass(cls):
        spec = spec_from_file_location('business_health', cls.product)
        cls.health_tool = module_from_spec(spec)
        spec.loader.exec_module(cls.health_tool)

    def invoke(self, args, *, external=False):
        # Keep a real CLI round trip for freeze -> blocked -> pass -> fail.
        # Other cases run the same argument parser and file I/O without interpreter startup.
        argv = [str(self.product), *args]
        if external:
            return subprocess.run([sys.executable, '-I', '-B', *argv], capture_output=True, timeout=10)
        stdout, stderr = StringIO(), StringIO()
        with patch.object(sys, 'argv', argv), redirect_stdout(stdout), redirect_stderr(stderr):
            code = self.health_tool.main()
        return subprocess.CompletedProcess(argv, code, stdout.getvalue(), stderr.getvalue())

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.expected = Path(temp.name) / 'send.json'
        self.snapshot = Path(temp.name) / 'rest.json'
        scope = dict(session_id='isolated-01', start_ms=1000, end_ms=2000)
        self.manifest = dict(scope, points=[
            dict(device=device, key=key, ts=ts, value=value)
            for device, watts in ((self.a, 20), (self.b, 30))
            for ts in (1000, 2000)
            for key, value in ((self.power, watts), (self.state, '4'), (self.health, 'OK'))
        ])
        # Descending REST order, numeric text, independent of the sender list.
        self.observed = dict(scope, complete=True, agg='NONE', limit=300, devices={
            d: {k: [{'ts': 2000, 'value': v}, {'ts': 1000, 'value': v}]
                for k, v in ((self.power, p), (self.state, '4'), (self.health, 'OK'))}
            for d, p in ((self.a, '20.00'), (self.b, '30'))
        })
        self.rows = self.observed['devices'][self.b][self.power]

    def check(self, code, *, with_manifest=True):
        raw = json.dumps(self.manifest).encode()
        self.expected.write_bytes(raw)
        snapshot = {'expected_sha256': sha256(raw).hexdigest(), **self.observed}
        self.snapshot.write_text(json.dumps(snapshot), encoding='utf-8')
        command = ['--strict-readback', '--snapshot', str(self.snapshot)]
        if with_manifest:
            command += ['--expected', str(self.expected)]
        result = self.invoke(command)
        self.assertEqual(result.returncode, code, (result.stdout, result.stderr))
        self.assertTrue(result.stdout, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report['verdict'], ('PASS', 'FAIL', 'BLOCKED')[code])
        if code == 2:
            self.assertNotIn('missing', report)
        return report

    def test_out_of_order_inclusive_window_uses_device_and_key(self):
        self.observed['limit'] = 3  # Six rows per device, only two per key.
        self.assertEqual(self.check(0)['matched'], 12)
        self.rows[0]['value'] = '20'
        self.assertEqual(self.check(1)['wrong'], 1)

    def test_duplicate_fill_keeps_legacy_counts_but_loses_one_point(self):
        self.rows[0] = self.rows[1].copy()
        counts = reader.parse_rest_readback(self.observed['devices'][self.b], 1000, 2000)
        self.assertEqual(list(counts.values()), [2, 2, 2])
        report = self.check(1)
        self.assertEqual((report['expected'], report['matched'], report['missing'], report['duplicates']),
                         (12, 11, 1, 1))
        self.assertIn(dict(issue='missing', device=self.b, key=self.power, ts=2000), report['examples'])

    def test_conflicting_values_cannot_win_by_row_order(self):
        self.rows.append({'ts': 2000, 'value': '99'})
        for _ in range(2):
            report = self.check(1)
            self.assertEqual((report['matched'], report['conflicts'], report['duplicates']), (11, 1, 1))
            self.rows.reverse()

    def test_retry_does_not_improve_coverage(self):
        self.rows.append(self.rows[0].copy())
        report = self.check(1)
        self.assertEqual((report['matched'], report['duplicates']), (12, 1))

    def test_one_ms_drift_and_missing_key_are_distinct_from_extra_rows(self):
        self.rows[0]['ts'] -= 1
        del self.observed['devices'][self.a][self.health]
        report = self.check(1)
        self.assertEqual((report['matched'], report['missing'], report['extra']), (9, 3, 1))

    def test_bad_values_never_contribute_a_match(self):
        for value in (None, True, 'NaN', 'Infinity', '', '3_0', '30.0000000000000001'):
            with self.subTest(value=value):
                self.rows[0]['value'] = value
                report = self.check(1)
                self.assertEqual(report['matched'], 11)
                self.assertEqual(report['nulls'] + report['invalid'] + report['wrong'], 1)

    def test_status_is_not_a_fuzzy_number(self):
        self.observed['devices'][self.a][self.state][0]['value'] = '04'
        self.observed['devices'][self.b][self.health][1]['value'] = 'ok'
        self.assertEqual(self.check(1)['wrong'], 2)

    def test_limit_is_per_raw_key_even_for_nulls_and_outside_rows(self):
        self.rows.extend([{'ts': 999, 'value': None}] * 298)
        report = self.check(2)
        self.assertEqual(report['reason'], 'QUERY_LIMIT_REACHED')
        self.assertEqual(report.get('saturated'), dict(device=self.b, key=self.power, rows=300, limit=300))
        self.rows.append({'ts': 2001, 'value': '30'})
        self.assertEqual(self.check(2)['reason'], 'QUERY_LIMIT_REACHED')

    def test_one_below_cap_is_assessable_but_oversized_plan_needs_smaller_windows(self):
        for ts in range(1001, 1298):
            self.manifest['points'].append(dict(device=self.b, key=self.power, ts=ts, value=30))
            self.rows.append(dict(ts=ts, value='30.0'))
        self.assertEqual(self.check(0)['matched'], 309)
        self.manifest['points'].append(dict(device=self.b, key=self.power, ts=1298, value=30))
        self.assertEqual(self.check(2)['reason'], 'EXPECTED_WINDOW_TOO_LARGE')

    def test_only_in_window_rows_contribute_and_foreign_points_cannot_substitute(self):
        self.rows.extend([dict(ts=999, value=30), dict(ts=2001, value=30)])
        self.assertEqual(self.check(0)['outside'], 2)
        self.observed['devices']['other'] = {self.power: [self.rows.pop(0)]}
        self.observed['devices'][self.b]['other'] = [self.rows.pop(0)]
        report = self.check(1)
        self.assertEqual((report['missing'], report['extra'], report['matched']), (2, 2, 10))

    def test_no_manifest_no_fallback_to_live_assessment(self):
        self.assertEqual(self.check(2, with_manifest=False)['reason'], 'READBACK_INPUT_REQUIRED')

    def test_ambiguous_or_incomplete_expected_list_blocks_assessment(self):
        valid = self.manifest['points']
        for points in ([], valid + [valid[0]], valid[:-1] + [dict(valid[-1], ts=True)],
                       valid + [dict(valid[0], value=21)],
                       [r for r in valid if r['device'] != self.b or r['key'] != self.health],
                       [row for row in valid if row['key'] != self.power]):
            with self.subTest(count=len(points)):
                self.manifest['points'] = points
                self.check(2)

    def test_evidence_must_belong_to_same_complete_unaggregated_capture(self):
        valid = self.observed
        for changes in (dict(complete=False), dict(agg='AVG'), dict(start_ms=999),
                        dict(session_id='isolated-02'), dict(expected_sha256='0' * 64),
                        dict(limit=True), dict(devices={self.a: valid['devices'][self.a]})):
            with self.subTest(changes=changes):
                self.observed = {**valid, **changes}
                self.check(2)

    def test_bad_timestamp_cannot_be_counted_as_a_missing_sample(self):
        for ts in (True, 2000.0, '2000'):
            with self.subTest(ts=ts):
                self.rows[0]['ts'] = ts
                self.check(2)

    def queue_export(self, short=False):
        devices = ('A', 'B') if short else (self.a, self.b)
        power, state, health = ('W', 'run', 'health') if short else reader.TS_KEYS
        # Same messages(id,message) and decoded rows as the pre-send SQLite export.
        db = sqlite3.connect(':memory:')
        self.addCleanup(db.close)
        db.execute('CREATE TABLE messages(id INTEGER PRIMARY KEY, message TEXT)')
        for device, watt in zip(devices, (2800, 2900)):
            item = {'deviceName': device, 'telemetry': [
                {'ts': 1000, 'values': {power: watt, state: '4', health: 'OK'}}]}
            db.execute('INSERT INTO messages(message) VALUES (?)', (json.dumps(item),))
        rows = [[i, json.loads(text)] for i, text in db.execute('SELECT id,message FROM messages ORDER BY id')]
        return dict(session_id='queue-01', start_ms=1000, end_ms=2000, phase='before_send',
                    complete=True, queue_profile='ab-short' if short else 'edgeguard',
                    first_id=1, last_id=2, rows=rows)

    def freeze(self, export, code=0, name='frozen', *, external=False):
        source = self.expected.parent / 'queue.json'
        source.write_text(json.dumps(export), encoding='utf-8')
        out = source.parent / name
        result = self.invoke(['--freeze-queue', str(source), '--out-dir', str(out)], external=external)
        self.assertEqual(result.returncode, code, (result.stdout, result.stderr))
        self.assertTrue(result.stdout, result.stderr)
        self.assertEqual(json.loads(result.stdout)['verdict'], 'FROZEN' if code == 0 else 'BLOCKED')
        return out / 'expected.json', out / 'snapshot.json'

    def test_freeze_short_queue_then_verify_actual_snapshot_without_manual_hash(self):
        export = self.queue_export(short=True)
        manifest, snapshot = self.freeze(export, external=True)
        content = manifest.read_bytes()
        self.assertEqual(len(json.loads(content)['points']), 6)
        template = json.loads(snapshot.read_bytes())
        self.assertEqual(template['expected_sha256'], sha256(content).hexdigest())
        self.assertFalse(template['complete'])
        command = [sys.executable, '-I', '-B', str(self.product), '--strict-readback',
                   '--expected', str(manifest), '--snapshot', str(snapshot)]
        self.assertEqual(subprocess.run(command, capture_output=True, timeout=10).returncode, 2)
        template.update(complete=True, devices={
            d: {'W': [dict(ts=1000, value=w)], 'run': [dict(ts=1000, value='4')],
                'health': [dict(ts=1000, value='OK')]} for d, w in [('A', '2800'), ('B', '2900')]})
        snapshot.write_text(json.dumps(template), encoding='utf-8')
        result = subprocess.run(command, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(json.loads(result.stdout)['matched'], 6)
        template['devices']['B']['W'][0]['value'] = '2800'
        snapshot.write_text(json.dumps(template), encoding='utf-8')
        self.assertEqual(subprocess.run(command, capture_output=True, timeout=10).returncode, 1)
        self.freeze(export, code=2)  # Never overwrite a previous freeze or its evidence.
        self.assertEqual(manifest.read_bytes(), content)
        self.assertEqual(json.loads(snapshot.read_bytes()), template)

    def test_freeze_canonical_queue_preserves_multiple_timestamps_and_is_repeatable(self):
        export = self.queue_export()
        export['rows'][0][1]['telemetry'][0]['values']['eg_raw_evt1'] = 0
        export['rows'][0][1]['telemetry'].append(dict(ts=1001, values={self.power: 2810.5}))
        export['rows'][1][1]['attributes'] = {'model': 'synthetic'}
        first, _ = self.freeze(export)
        second, _ = self.freeze(export, name='repeat')
        self.assertEqual(first.read_bytes(), second.read_bytes())
        self.assertEqual(json.loads(first.read_bytes())['unqueried_values'], 1)
        points = json.loads(first.read_bytes())['points']
        self.assertEqual(len(points), 7)
        self.assertIn(dict(device=self.a, key=self.power, ts=1001, value='2810.5'), points)

    def test_freeze_refuses_partial_ambiguous_or_saturated_input_before_writing(self):
        for case in ('partial', 'after_send', 'gap', 'duplicate_id', 'no_ts', 'duplicate', 'conflict',
                     'limit', 'unknown_device', 'missing_values', 'implicit_alias'):
            with self.subTest(case=case):
                export = self.queue_export()
                row, message = export['rows'][0]
                readings = message['telemetry']
                if case == 'partial':
                    export['complete'] = False
                elif case == 'after_send':
                    export['phase'] = 'restart'
                elif case == 'gap':
                    export['last_id'] = 3
                elif case == 'duplicate_id':
                    export['rows'][1][0] = row
                elif case == 'no_ts':
                    del readings[0]['ts']
                elif case in ('duplicate', 'conflict'):
                    readings.append(dict(ts=1000, values={self.power: 2800 if case == 'duplicate' else 2810}))
                elif case == 'limit':
                    readings.extend(dict(ts=t, values={self.power: 2800}) for t in range(1001, 1300))
                elif case == 'unknown_device':
                    message['deviceName'] = 'C'
                elif case == 'missing_values':
                    readings[0]['values'] = {}
                elif case == 'implicit_alias':
                    export = self.queue_export(short=True)
                    del export['queue_profile']
                manifest, _ = self.freeze(export, code=2)
                self.assertFalse(manifest.parent.exists())


    def sqlite_batch(self):
        """A dedicated two-record batch. The insertion clock is outside the publish window."""
        path = self.expected.parent / 'batch.sqlite'
        export = self.queue_export()
        with closing(sqlite3.connect(path)) as db:
            db.execute('CREATE TABLE messages(id INTEGER PRIMARY KEY AUTOINCREMENT, '
                       'timestamp INTEGER NOT NULL, message TEXT NOT NULL)')
            db.execute('CREATE INDEX idx_timestamp ON messages(timestamp)')
            for _, message in export['rows']:
                values = message['telemetry'][0]['values']
                message['telemetry'].append({'ts': 2000, 'values': dict(values)})
                db.execute('INSERT INTO messages(timestamp,message) VALUES (?,?)', (9900, json.dumps(message)))
            db.commit()
        seal = dict(session_id='closed-batch', start_ms=1000, end_ms=2000, phase='before_send',
                    complete=True, queue_profile='edgeguard', stopped=True, fresh_queue=True,
                    persisted=True, rotated=False, expected_rows=2, sqlite_sha256=sha256(path.read_bytes()).hexdigest())
        return path, seal

    def sqlite_command(self, source, seal, *, code=2, extra=(), output='result'):
        seal_path = source.parent / 'seal.json'
        dest = source.parent / output
        command = ['--freeze-sqlite', str(source), '--out-dir', str(dest), *extra]
        if seal is not None:
            seal_path.write_text(json.dumps(seal), encoding='utf-8')
            command += ['--seal', str(seal_path)]
        before = {p.name: (p.stat().st_mtime_ns, p.read_bytes())
                  for p in source.parent.iterdir() if p.is_file()}
        result = self.invoke(command, external=(code == 0))
        self.assertEqual(result.returncode, code, (result.stdout, result.stderr))
        report = json.loads(result.stdout)
        self.assertEqual(report['verdict'], 'FROZEN' if code == 0 else 'BLOCKED')
        self.assertEqual(before, {p.name: (p.stat().st_mtime_ns, p.read_bytes())
                                  for p in source.parent.iterdir() if p.is_file()})
        if code and report['reason'] != 'OUTPUT_EXISTS':
            self.assertFalse(dest.exists())
        return report

    def test_sqlite_freeze_binds_the_untouched_snapshot_then_checks_both_devices(self):
        source, seal = self.sqlite_batch()
        frozen = self.sqlite_command(source, seal, code=0)
        self.assertEqual((frozen['rows'], frozen['expected']), (2, 12))
        out = source.parent / 'result'
        expected = out / 'expected.json'
        actual = out / 'snapshot.json'
        doc = json.loads(expected.read_bytes())
        self.assertEqual(doc['sqlite_sha256'], seal['sqlite_sha256'])
        self.assertEqual(doc['seal_sha256'], sha256((source.parent / 'seal.json').read_bytes()).hexdigest())
        self.assertEqual(frozen.get('sqlite_sha256'), doc['sqlite_sha256'])
        self.assertEqual(frozen.get('seal_sha256'), doc['seal_sha256'])
        self.assertEqual({p['ts'] for p in doc['points']}, {1000, 2000})
        template = json.loads(actual.read_bytes())
        self.assertEqual(template['expected_sha256'], sha256(expected.read_bytes()).hexdigest())
        command = ['--strict-readback', '--expected', str(expected), '--snapshot', str(actual)]
        self.assertEqual(self.invoke(command).returncode, 2)
        template.update(complete=True, devices={
            d: {k: [dict(ts=t, value=v) for t in (2000, 1000)]
                for k, v in ((self.power, watts), (self.state, '4'), (self.health, 'OK'))}
            for d, watts in ((self.a, '2800.0'), (self.b, '2900'))})
        actual.write_text(json.dumps(template), encoding='utf8')
        checked = self.invoke(command)
        self.assertEqual(checked.returncode, 0, checked.stdout)
        self.assertEqual(json.loads(checked.stdout)['matched'], 12)
        power = template['devices'][self.b][self.power]
        power[0] = power[1].copy()
        actual.write_text(json.dumps(template), encoding='utf8')
        checked = self.invoke(command)
        self.assertEqual(checked.returncode, 1)
        report = json.loads(checked.stdout)
        self.assertEqual((report['matched'], report['duplicates'], report['missing']), (11, 1, 1))
        self.assertEqual(self.sqlite_command(source, seal)['reason'], 'OUTPUT_EXISTS')
        self.assertEqual(json.loads(actual.read_bytes()), template)

    def test_sqlite_requires_independent_seal_and_unambiguous_mode(self):
        source, seal = self.sqlite_batch()
        self.sqlite_command(source, None)
        for field in seal.keys() - {'queue_profile'}:
            with self.subTest(missing=field):
                self.sqlite_command(source, {k: v for k, v in seal.items() if k != field})
        for change in (dict(phase='restart'), dict(rotated=True), dict(complete=1), dict(persisted=False),
                       dict(fresh_queue=False), dict(stopped=False), dict(expected_rows=True),
                       dict(expected_rows=3), dict(expected_rows=1795), dict(sqlite_sha256='0' * 64),
                       dict(start_ms=1001), dict(end_ms=1999), dict(queue_profile='ab-short')):
            with self.subTest(change=change):
                self.sqlite_command(source, {**seal, **change})
        for flags in (['--strict-readback'], ['--freeze-queue', str(source)], ['--snapshot', str(source)]):
            with self.subTest(flags=flags):
                self.sqlite_command(source, seal, extra=flags)

    def test_gateway_receipt_is_not_a_message_or_a_proof_of_delivery(self):
        source, seal = self.sqlite_batch()
        with closing(sqlite3.connect(source)) as db:
            db.execute('CREATE TABLE IF NOT EXISTS gateway_handoff ('
                       'slot INTEGER PRIMARY KEY CHECK(slot = 1), token TEXT NOT NULL)')
            db.execute('INSERT INTO gateway_handoff VALUES(1,hex(randomblob(32)))')
            db.commit()
        seal['sqlite_sha256'] = sha256(source.read_bytes()).hexdigest()
        self.sqlite_command(source, seal, code=0)
        self.assertEqual(self.sqlite_command(source, dict(seal, expected_rows=3), output='bad')['reason'],
                         'SQLITE_BATCH_MISMATCH')

    def test_malformed_wrong_slot_or_unrelated_receipt_table_blocks_even_with_new_seal(self):
        source, seal = self.sqlite_batch()
        raw = source.read_bytes()
        for definition, insert in (
                ('slot INTEGER PRIMARY KEY, token TEXT NOT NULL', '2,hex(randomblob(32))'),
                ('slot INTEGER PRIMARY KEY CHECK(slot=1), token TEXT NOT NULL', None),
                ('slot INTEGER PRIMARY KEY CHECK(slot=1), token TEXT NOT NULL', '1,randomblob(64)'),
                ('slot INTEGER PRIMARY KEY CHECK(slot=1), token TEXT NOT NULL', "1,'bad'"),
                ('slot INTEGER PRIMARY KEY CHECK(slot=1), token TEXT NOT NULL, x TEXT',
                 '1,hex(randomblob(32)),NULL')):
            with self.subTest(definition=definition, insert=insert):
                source.write_bytes(raw)
                with closing(sqlite3.connect(source)) as db:
                    db.execute(f'CREATE TABLE gateway_handoff ({definition})')
                    if insert:
                        db.execute(f'INSERT INTO gateway_handoff VALUES({insert})')
                    db.commit()
                self.sqlite_command(source, dict(seal, sqlite_sha256=sha256(source.read_bytes()).hexdigest()))

    def test_pending_gateway_handoff_blocks_even_for_renamed_snapshot(self):
        source, seal = self.sqlite_batch()
        source.with_name('data.db.handoff').touch()
        self.assertEqual(self.sqlite_command(source, seal)['reason'], 'SQLITE_SIDECAR_PRESENT')

    def test_sqlite_no_sidecars_or_wal_header_and_no_unsealed_bytes(self):
        source, seal = self.sqlite_batch()
        raw = source.read_bytes()
        for suffix in ('-wal', '-shm', '-journal'):
            with self.subTest(suffix=suffix):
                copy = source.with_name(suffix + '.sqlite')
                copy.write_bytes(raw)
                Path(str(copy) + suffix).touch()
                self.assertEqual(self.sqlite_command(copy, seal)['reason'], 'SQLITE_SIDECAR_PRESENT')
        with closing(sqlite3.connect(source)) as db:
            self.assertEqual(db.execute('PRAGMA journal_mode=WAL').fetchone(), ('wal',))
        self.assertEqual(self.sqlite_command(source, dict(seal, sqlite_sha256=sha256(source.read_bytes()).hexdigest()))
                         ['reason'], 'SQLITE_ROLLBACK_SNAPSHOT_REQUIRED')
        for changed in (raw[:-1], raw + b'unsealed', b'other format', b'x' * (2 * 1024 * 1024 + 1)):
            with self.subTest(size=len(changed)):
                source.write_bytes(changed)
                self.sqlite_command(source, dict(seal, sqlite_sha256=sha256(changed).hexdigest()))

    def test_sqlite_rejects_wrong_schema_and_deleted_or_replaced_rows_even_with_new_digest(self):
        source, seal = self.sqlite_batch()
        raw = source.read_bytes()
        changes = (
            'ALTER TABLE messages RENAME TO unrelated',
            'ALTER TABLE messages ADD COLUMN extra TEXT',
            'ALTER TABLE messages RENAME TO old; CREATE VIEW messages AS SELECT * FROM old',
            'ALTER TABLE messages RENAME TO old; CREATE TABLE messages(id INTEGER PRIMARY KEY, '
            'timestamp INTEGER NOT NULL, message TEXT NOT NULL); INSERT INTO messages SELECT * FROM old; DROP TABLE old',
            'DELETE FROM messages WHERE id=1',
            'DELETE FROM messages WHERE id=2',
            'UPDATE messages SET id=3 WHERE id=2',
            'INSERT INTO messages(timestamp,message) SELECT timestamp,message FROM messages WHERE id=1; '
            'DELETE FROM messages WHERE id=3',
            'UPDATE messages SET message=CAST(message AS BLOB) WHERE id=2',
            "UPDATE messages SET timestamp='pending' WHERE id=1",
            "UPDATE messages SET message='not JSON' WHERE id=1",
        )
        for sql in changes:
            with self.subTest(sql=sql):
                source.write_bytes(raw)
                with closing(sqlite3.connect(source)) as db:
                    db.executescript(sql)
                    count = db.execute("SELECT count(*) FROM sqlite_master WHERE name='messages'").fetchone()[0]
                    if count:
                        count = db.execute('SELECT count(*) FROM messages').fetchone()[0]
                self.sqlite_command(source, dict(seal, expected_rows=count or 2,
                                                 sqlite_sha256=sha256(source.read_bytes()).hexdigest()))

    def test_sqlite_rejects_corrupt_payloads_without_constructing_a_partial_manifest(self):
        source, seal = self.sqlite_batch()
        valid = dict(deviceName=self.a, telemetry=[dict(ts=1000, values={
            self.power: 2800, self.state: '4', self.health: 'OK'})])
        for issue in ('bad_device', 'unknown_key', 'no_ts', 'duplicate_field', 'duplicate_point', 'cap', 'null'):
            with self.subTest(issue=issue):
                message = json.loads(json.dumps(valid))
                point = message['telemetry'][0]
                if issue == 'bad_device':
                    message['deviceName'] = 'other'
                elif issue == 'unknown_key':
                    point['values']['mistyped_tag'] = 2
                elif issue == 'no_ts':
                    del point['ts']
                elif issue == 'duplicate_point':
                    message['telemetry'].append(point)
                elif issue == 'cap':
                    message['telemetry'].extend(dict(ts=t, values={self.power: 1}) for t in range(1001, 1300))
                elif issue == 'null':
                    point['values'][self.power] = None
                text = json.dumps(message)
                if issue == 'duplicate_field':
                    text = text.replace('"ts": 1000', '"ts": 1999, "ts": 1000')
                with closing(sqlite3.connect(source)) as db, db:
                    db.execute('UPDATE messages SET message=? WHERE id=1', (text,))
                self.sqlite_command(source, dict(seal, sqlite_sha256=sha256(source.read_bytes()).hexdigest()))


if __name__ == '__main__':
    unittest.main(verbosity=2)
