"""Synthetic fixtures only; do NOT interact with a real EdgeGuard Gateway, ledger or model."""
import hashlib
import importlib.util
import json
from pathlib import Path
import os
import pwd
import sqlite3
import tempfile
import unittest
from contextlib import closing
from unittest.mock import patch

REVIEW=Path(__file__).resolve().parents[1]/'edgeguard_review.py'
ORIGINAL=Path('/mnt/data/eg_p1_work/EdgeGuard_P0_D2_D3_Recovery_20261023/candidate/edgeguard_d3_event_bridge.py')
# Tests should be portable when unpacked. The bundle includes its exact pinned
# copy as test fixture; do not import any private local machine paths.
ORIGINAL=Path(__file__).resolve().parents[1]/'tests'/'pinned_bridge_fixture.py'
spec=importlib.util.spec_from_file_location('review_under_test',REVIEW)
review=importlib.util.module_from_spec(spec);spec.loader.exec_module(review)

class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='edgeguard-review-')
        self.root=Path(self.tmp.name);os.chmod(self.root,0o700)
        base=self.root/'stage1db/p1-product-candidate'
        bridge_dir=base/'EdgeGuard_D3_Event_Bridge_20261023'
        bridge_dir.mkdir(parents=True)
        (bridge_dir/'edgeguard_d3_event_bridge.py').write_bytes(ORIGINAL.read_bytes())
        run=self.root/'stage1db/edgeguard-v1_9/runs/demo_fake';run.mkdir(parents=True)
        ledger_folder=base/'EdgeGuard_D2_Resident_Normal_fake';ledger_folder.mkdir(parents=True)
        ledger_folder.joinpath('SOURCE_BINDING.json').write_text(json.dumps({
          'schema':'edgeguard.normal_runtime.source_binding.v1',
          'mode':'NORMAL_TWO_DEVICE_REAL_TBCE_NO_FAULT',
          'd2_engine_sha256':'399a4b93085d803069e145285f7214800cc3c661347db3106c3a82695b05716b',
          'source_run':str(run)}),encoding='utf-8')
        self.ledger=ledger_folder/'d2_live_ledger.sqlite3'
        with closing(sqlite3.connect(self.ledger)) as con:
            con.executescript('''
                CREATE TABLE transition(id INTEGER PRIMARY KEY,device TEXT,at_ms INTEGER,old_verdict TEXT,new_verdict TEXT,trigger_evidence_id TEXT,evidence_refs_json TEXT);
                CREATE TABLE observation(evidence_id TEXT PRIMARY KEY,device TEXT,at_ms INTEGER,layer TEXT,observation TEXT,late INTEGER);
            ''')
            b='edgeguard-demo-inverter-B';e1='a'*64;e2='b'*64
            con.executemany('INSERT INTO observation VALUES(?,?,?,?,?,?)',[
                (e1,b,1000,'FC03','FC03 timeout',0),(e2,b,2000,'JOURNAL','DATA_STALE_RAISED',0)])
            con.execute('INSERT INTO transition VALUES (1,?,?,?,?,?,?)',(
                b,3000,'GATEWAY_MODBUS_READ_ERROR_OBSERVED',
                'GATEWAY_MODBUS_READ_FAILURE_ASSOCIATED_WITH_DATA_STALENESS',e2,json.dumps([e1,e2])))
            con.commit()
        self.session=base/'sessions'/'integrated_unit';self.session.mkdir(parents=True)
        os.chmod(self.session,0o700)
        self.store=self.session/'d3_event_bridge.sqlite3'
        self.bridge=review.load_bridge(self.root)
        self.bridge.init(self.root,self.ledger,self.store,True)
        self.bridge.process_batch(self.root,self.ledger,self.store,False,'none','none',0)
        self.session.joinpath('d3_bridge.lock').touch(mode=0o600)
        # Test fixture: synthetically pretend validated model response is recorded.
        with closing(sqlite3.connect(self.store)) as con:
            row=con.execute('SELECT body_json FROM record WHERE transition_id=1').fetchone()
            body=json.loads(row[0]);body['model_status']=review.DRAFT
            body['recommended_checks']=[{'code':'VERIFY_GATEWAY_MODBUS_TIMEOUTS','text_cn':'检查超时日志'}]
            con.execute('UPDATE record SET status=?,body_json=? WHERE transition_id=1',(
                review.DRAFT,review.canonical(body).decode(),))
            con.commit()
        os.chmod(self.store,0o600)
        self.uid=os.getuid() or 1000
        self.user=(pwd.getpwuid(os.getuid()).pw_name if os.getuid()!=0 else 'synthetic_operator')
        self.mockid=patch.object(review,'identity',lambda p,write:(self.uid,self.user));self.mockid.start()
        self.patched=patch.object(review,'load_bridge',lambda root:self.bridge);self.patched.start()
    def tearDown(self):
        self.patched.stop();self.mockid.stop();self.tmp.cleanup()
    def setup_review(self):review.setup(self.bridge,self.root,self.ledger,self.store,review.CONFIRM_SETUP)
    def current_hash(self):return review.record_verified(self.bridge,self.root,self.ledger,self.store,1)[2]
    def test_setup_backup_and_audit_empty(self):
        self.setup_review()
        with closing(review.connect(self.store,True)) as c:
            self.assertEqual(review.verify_chain(c)['audit_count'],0)
        self.assertEqual(len(list(self.session.glob('d3_review_preinit_*.sqlite3'))),1)
    def test_approve_once_and_chain(self):
        self.setup_review();h=self.current_hash()
        review.decide(self.bridge,self.root,self.ledger,self.store,1,'APPROVE_FOR_REFERENCE',
                      '已有证据支持仅供参考的结论',h,review.CONFIRM_DECIDE)
        with closing(review.connect(self.store,True)) as c:
            self.assertEqual(review.verify_chain(c)['audit_count'],1)
            self.assertEqual(c.execute('SELECT COUNT(*) FROM review_decision').fetchone()[0],1)
            self.assertEqual(c.execute('SELECT status FROM record WHERE transition_id=1').fetchone()[0],review.DRAFT)
        with self.assertRaisesRegex(review.Blocked,'REVIEW_ALREADY_FINALIZED'):
            review.decide(self.bridge,self.root,self.ledger,self.store,1,'REJECT','经人工检查证据与结论明显不一致',h,review.CONFIRM_DECIDE)
    def test_expected_record_digest_wrong_blocks(self):
        self.setup_review()
        with self.assertRaisesRegex(review.Blocked,'RECORD_CHANGED_RECHECK_REQUIRED'):
            review.decide(self.bridge,self.root,self.ledger,self.store,1,'REJECT','已核对原始证据发现存在重大疑点', '0'*64, review.CONFIRM_DECIDE)
    def test_missing_authorization_blocks(self):
        with self.assertRaisesRegex(review.Blocked,'EXPLICIT_REVIEW_SCHEMA_APPROVAL_REQUIRED'):
            review.setup(self.bridge,self.root,self.ledger,self.store,'')
    def test_unknown_response_may_not_be_approved(self):
        with closing(sqlite3.connect(self.store)) as c:
            body=json.loads(c.execute('SELECT body_json FROM record WHERE transition_id=1').fetchone()[0]);body['model_status']='MODEL_OUTCOME_UNKNOWN_NO_AUTO_RETRY'
            c.execute('UPDATE record SET status=?,body_json=? WHERE transition_id=1',(
                'MODEL_OUTCOME_UNKNOWN_NO_AUTO_RETRY',review.canonical(body).decode()))
            c.commit()
        self.setup_review();h=self.current_hash()
        with self.assertRaisesRegex(review.Blocked,'ONLY_MODEL_DRAFT_CAN_BE_APPROVED_OR_REJECTED'):
            review.decide(self.bridge,self.root,self.ledger,self.store,1,'APPROVE_FOR_REFERENCE',
                         '模型请求结局未知不能作为有效结论批准',h,review.CONFIRM_DECIDE)
        review.decide(self.bridge,self.root,self.ledger,self.store,1,'ESCALATE',
                      '模型请求结局不确定需人工核实',h,review.CONFIRM_DECIDE)
    def test_tampered_audit_detected(self):
        self.setup_review();h=self.current_hash()
        review.decide(self.bridge,self.root,self.ledger,self.store,1,'REJECT','设备故障根因证据不足需要拒绝该条诊断',h,review.CONFIRM_DECIDE)
        with closing(sqlite3.connect(self.store)) as con:
            con.execute("UPDATE review_audit SET reason='changed' WHERE seq=1");con.commit()
        with closing(review.connect(self.store,True)) as con:
            with self.assertRaisesRegex(review.Blocked,'AUDIT_CHAIN_HASH_MISMATCH'):
                review.verify_chain(con)
    def test_tampered_original_record_detected(self):
        self.setup_review();h=self.current_hash()
        review.decide(self.bridge,self.root,self.ledger,self.store,1,'REJECT','设备故障根因证据不足需要拒绝该条诊断',h,review.CONFIRM_DECIDE)
        with closing(sqlite3.connect(self.store)) as con:
            con.execute("UPDATE record SET status='MODEL_FAILED_NO_AUTO_RETRY' WHERE transition_id=1");con.commit()
        with closing(review.connect(self.store,True)) as con:
            with self.assertRaisesRegex(review.Blocked,'REVIEWED_RECORD_MUTATED'):
                review.verify_chain(con)
    def test_source_evidence_removed_blocks(self):
        self.setup_review()
        with closing(sqlite3.connect(self.ledger)) as con:
            con.execute('DELETE FROM observation WHERE evidence_id=?',('a'*64,));con.commit()
        with self.assertRaisesRegex(review.Blocked,'EVIDENCE_ID_NOT_UNIQUE_OR_MISSING'):
            self.current_hash()

if __name__=='__main__':unittest.main(verbosity=2)
