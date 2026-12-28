"""Exercise real SQLite locks in a disposable journal and D2 ledger."""

from contextlib import closing, redirect_stdout
from importlib.util import module_from_spec, spec_from_file_location
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch


def load(path):
    spec = spec_from_file_location(path.stem, path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PACKAGE = Path(__file__).resolve().parents[1]
BASE = PACKAGE.parent
normal = load(PACKAGE / 'edgeguard_normal_runtime.py')
d2 = load(BASE / 'EdgeGuard_D2_Live_Incremental_Candidate_20261021/tools/d2_live.py')
rules = load(BASE / 'EdgeGuard_D2_Shadow_Replay_Candidate_20261021/tools/d2_shadow.py')


class SqliteContention(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.run = self.root / 'demo_sqlite_contention'
        self.run.mkdir()
        self.out = self.root / 'ledger'
        self.fc03 = self.run / 'fc03_gateway_events.jsonl'
        self.fc03.touch()
        self.journal = self.run / 'alarm_journal.sqlite3'
        with closing(sqlite3.connect(self.journal)) as db:
            db.execute('CREATE TABLE journal(id INTEGER PRIMARY KEY, device TEXT, event TEXT, at_ms INT)')

    def test_source_reader_recovers_after_real_exclusive_lock(self):
        trace = io.StringIO()
        with closing(sqlite3.connect(self.journal, isolation_level=None)) as writer:
            writer.execute('BEGIN EXCLUSIVE')
            writer.execute('INSERT INTO journal VALUES (1, ?, ?, 1000)', (rules.DEVICES[0], 'DATA_STALE_RAISED'))
            clock = SimpleNamespace(sleep=lambda _: writer.execute('COMMIT'))
            with patch.object(normal, 'time', clock), redirect_stdout(trace):
                self.assertEqual(normal.source_ends(self.run), (0, 1))
        self.assertEqual(trace.getvalue().splitlines(), ['NORMAL_SQLITE_RETRY=ALARM_JOURNAL_END:SQLITE_BUSY:1'])

    def test_contended_d2_commit_rolls_back_then_replays_without_duplicates(self):
        with patch.object(d2, 'fingerprint', return_value=rules):
            normal.tick(d2, self.root, self.run, self.out, create=True)
            now_ms = int(time.time() * 1000) - 5000
            samples = [dict(schema_version=1, source='GATEWAY_SLAVE_READ', function_code=3,
                            device=device, wall_ms=now_ms, outcome=rules.GOOD) for device in rules.DEVICES]
            self.fc03.write_text(''.join(json.dumps(row) + '\n' for row in samples))
            ledger = self.out / 'd2_live_ledger.sqlite3'
            trace = io.StringIO()
            with closing(sqlite3.connect(ledger, isolation_level=None)) as reader:
                reader.execute('BEGIN')
                self.assertEqual(reader.execute('SELECT fc03_offset FROM cursor').fetchone(), (0,))

                def release_after_failed_commit(_):
                    reader.execute('ROLLBACK')
                    self.assertEqual(normal.shadow_state(self.out)['cursor'], (0, 0))
                    self.assertEqual(reader.execute('SELECT COUNT(*) FROM observation').fetchone(), (0,))

                clock = SimpleNamespace(time=time.time, sleep=release_after_failed_commit)
                with patch.object(normal, 'time', clock), redirect_stdout(trace):
                    stats = normal.tick(d2, self.root, self.run, self.out, create=False)
            self.assertEqual(trace.getvalue().splitlines(), ['NORMAL_SQLITE_RETRY=D2_TICK:SQLITE_BUSY:1'])
            self.assertEqual((stats['ingested'], stats['processed']), (2, 2))
            self.assertEqual(normal.tick(d2, self.root, self.run, self.out, create=False)['ingested'], 0)
            with closing(sqlite3.connect(ledger)) as reader:
                self.assertEqual(reader.execute('SELECT COUNT(*), COUNT(DISTINCT evidence_id) FROM observation').fetchone(), (2, 2))
                self.assertEqual(reader.execute('PRAGMA integrity_check').fetchone(), ('ok',))
            drain = normal.drain_after_stop(lambda: normal.tick(d2, self.root, self.run, self.out, create=False),
                                            lambda: normal.shadow_state(self.out), lambda: normal.source_ends(self.run))
            self.assertEqual(drain['final_cursor'], (self.fc03.stat().st_size, 0))
            self.assertEqual((drain['result'], drain['pending'], drain['late']), ('PASS', 0, 0))

    def test_permanent_schema_failure_is_reported_without_retry(self):
        with closing(sqlite3.connect(self.journal)) as db:
            db.execute('DROP TABLE journal')
        with patch.object(normal, 'time') as clock:
            with self.assertRaisesRegex(normal.Blocked, '^ALARM_JOURNAL_END_SQLITE_ERROR$'):
                normal.source_ends(self.run)
        clock.sleep.assert_not_called()

    def test_read_busy_after_commit_resumes_without_duplicate_observations(self):
        with patch.object(d2, 'fingerprint', return_value=rules):
            normal.tick(d2, self.root, self.run, self.out, create=True)
            self.fc03.write_text(json.dumps(dict(schema_version=1, source='GATEWAY_SLAVE_READ',
                function_code=3, device=rules.DEVICES[0], wall_ms=int(time.time()*1000)-5000,
                outcome=rules.GOOD)) + '\n')
            ledger = self.out / 'd2_live_ledger.sqlite3'
            original_commit = d2.commit_tick
            locked_once = False
            with closing(sqlite3.connect(ledger, isolation_level=None)) as writer:
                def lock_after_commit(*args):
                    nonlocal locked_once
                    result = original_commit(*args)
                    if not locked_once:
                        writer.execute('BEGIN EXCLUSIVE')
                        locked_once = True
                    return result

                clock = SimpleNamespace(time=time.time, sleep=lambda _: writer.execute('ROLLBACK'))
                with patch.object(d2, 'commit_tick', side_effect=lock_after_commit):
                    with patch.object(normal, 'time', clock), redirect_stdout(io.StringIO()):
                        resumed = normal.tick(d2, self.root, self.run, self.out, create=False)
                self.assertEqual((resumed['ingested'], resumed['processed']), (0, 0))
                self.assertEqual(writer.execute('SELECT COUNT(*), COUNT(DISTINCT evidence_id) FROM observation').fetchone(), (1, 1))

    def test_creation_is_never_retried_after_busy(self):
        with closing(sqlite3.connect(self.journal, isolation_level=None)) as writer:
            writer.execute('BEGIN EXCLUSIVE')
            with patch.object(d2, 'fingerprint', return_value=rules), patch.object(normal, 'time') as clock:
                clock.time.return_value = time.time()
                with self.assertRaisesRegex(normal.Blocked, '^D2_CREATE_SQLITE_BUSY$'):
                    normal.tick(d2, self.root, self.run, self.out, create=True)
            clock.sleep.assert_not_called()
        self.assertFalse(self.out.exists())

    def test_persistent_busy_is_bounded(self):
        with closing(sqlite3.connect(self.journal, isolation_level=None)) as writer:
            writer.execute('BEGIN EXCLUSIVE')

            def read_locked():
                with closing(sqlite3.connect(self.journal, timeout=0)) as db:
                    db.execute('SELECT id FROM journal')

            with patch.object(normal, 'time') as clock, redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(normal.Blocked, '^LOCK_TEST_SQLITE_BUSY$'):
                    normal.sqlite_step('LOCK_TEST', read_locked)
            self.assertEqual(clock.sleep.call_count, normal.SQLITE_ATTEMPTS - 1)


if __name__ == '__main__':
    unittest.main(verbosity=2)
