import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import baseline_check as b

class TestBaseline(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.rel='stage1db/p1-product-candidate/EdgeGuard_Integrated_Runtime_20261023/edgeguard_integrated.py'
        self.source=self.root/self.rel
        self.source.parent.mkdir(parents=True)
        self.source.write_bytes(b'original-p0-code')
        self.vrel='stage1db/.venv-modbus312/bin/python'
        self.py=self.root/self.vrel
        self.py.parent.mkdir(parents=True)
        self.py.write_bytes(b'python-placeholder')
        self.session_rel='stage1db/p1-product-candidate/EdgeGuard_Integrated_Runtime_20261023/sessions/integrated_20261023T120205_4402/session.json'
        self.m={'schema':b.SCHEMA,'component_files':{self.rel:{'sha256':hashlib.sha256(self.source.read_bytes()).hexdigest()}},
                'expected_runtime_venv':self.vrel,'known_session':self.session_rel,
                'historical_session_original_sources':{'bridge':'old-bridge','normal':'old-normal'},
                'upstream':{'git_commit_expected':'abc'}}
    def test_pin_baseline_only(self):
        r=b.analyze(self.root,self.m)
        self.assertEqual(r['code_baseline'],'PASS_PINNED')
        self.assertEqual(r['historical_session']['status'],'HISTORICAL_RECEIPT_NOT_AVAILABLE')
    def test_tamper_blocks(self):
        self.source.write_bytes(b'changed')
        r=b.analyze(self.root,self.m)
        self.assertEqual(r['code_baseline'],'BLOCKED')
        self.assertEqual(r['source_failures'][0]['reason'],'SHA256_MISMATCH')
    def test_symlink_blocks(self):
        destination=self.root/'elsewhere'
        destination.write_bytes(b'original-p0-code')
        self.source.unlink()
        self.source.symlink_to(destination)
        r=b.analyze(self.root,self.m)
        self.assertEqual(r['source_failures'][0]['reason'],'SYMLINK')
    def test_missing_environment_blocks(self):
        self.py.unlink()
        self.assertEqual(b.analyze(self.root,self.m)['code_baseline'],'BLOCKED')
    def test_old_session_report_and_no_sqlite_writes(self):
        parent=self.root/'stage1db/p1-product-candidate'
        led=parent/'EdgeGuard_D2_Resident_Normal_test_0001/d2_live_ledger.sqlite3'
        led.parent.mkdir(parents=True)
        with sqlite3.connect(led) as db:
            db.execute('CREATE TABLE transition(id INTEGER PRIMARY KEY)')
            db.execute('INSERT INTO transition VALUES (1)')
        sess=self.root/self.session_rel
        sess.parent.mkdir(parents=True)
        sto=sess.parent/'d3_event_bridge.sqlite3'
        with sqlite3.connect(sto) as db:
            db.execute('CREATE TABLE record(transition_id INTEGER PRIMARY KEY)')
            db.execute('CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT)')
            db.execute('INSERT INTO meta VALUES (?,?)',('source_ledger_path',str(led)))
            db.execute('INSERT INTO meta VALUES (?,?)',('watermark','1'))
            db.execute('INSERT INTO record VALUES (1)')
        sess.write_text(json.dumps({'schema':'edgeguard.integrated_session.v1',
                                   'result':'PASS_INTEGRATED_BOUNDED_STOP',
                                   'd3_bridge_source_sha256':'old-bridge',
                                   'normal_source_sha256':'old-normal',
                                   'd2_ledger':str(led),'d3_store':str(sto)}))
        before={str(p) for p in self.root.rglob('*')}
        result=b.analyze(self.root,self.m)['historical_session']
        after={str(p) for p in self.root.rglob('*')}
        self.assertEqual(before,after)
        self.assertEqual(result['recorded_version'],'PRE_P0')
        self.assertEqual(result['d2']['transitions'],1)
        self.assertEqual(result['d3']['records'],1)
        self.assertTrue(result['d3_source_path_consistent'])
    def test_wal_pending_is_not_counted(self):
        p=self.root/'ledger.sqlite3'; p.write_bytes(b'fake')
        Path(str(p)+'-wal').write_bytes(b'fake')
        self.assertEqual(b.inspect_sqlite(p,'d2')['status'],'NOT_CHECKED_WAL_REQUIRES_STABLE_SNAPSHOT')
    def test_manifest_invalid_path_rejected(self):
        m=dict(self.m)
        m['component_files']={'../outside':{'sha256':'a'*64}}
        p=self.root/'manifest.json';p.write_text(json.dumps(m))
        with self.assertRaises(b.Invalid):b.read_manifest(p)

if __name__=='__main__':unittest.main()
