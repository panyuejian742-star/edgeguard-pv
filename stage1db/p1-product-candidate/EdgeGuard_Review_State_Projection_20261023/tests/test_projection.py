"""Synthetic, isolated audit/projection tests. No live ledger, Gateway, HTTP server or LLM."""
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

BUNDLE=Path(__file__).resolve().parents[1]
PROJECT=Path(os.environ.get('EDGEGUARD_TEST_PROJECT_ROOT',str(BUNDLE.parents[2])))
BASE=PROJECT/'stage1db/p1-product-candidate'
BRIDGE=BASE/'EdgeGuard_D3_Event_Bridge_20261023'
if not BRIDGE.is_dir():
    raise RuntimeError('Pinned EdgeGuard bridge dependency missing from project root; set EDGEGUARD_TEST_PROJECT_ROOT')
sys.path.insert(0,str(BRIDGE))
import edgeguard_review as review
import edgeguard_d3_event_bridge as bridge
spec=importlib.util.spec_from_file_location('review_projection_under_test',BRIDGE/'bridge_view.py')
viewer=importlib.util.module_from_spec(spec)
spec.loader.exec_module(viewer)

class Projection(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='edgeguard-review-projection-')
        self.root=Path(self.temp.name);os.chmod(self.root,0o700)
        base=self.root/'stage1db/p1-product-candidate'
        self.source_dir=base/'EdgeGuard_D2_Resident_Normal_test';self.source_dir.mkdir(parents=True)
        runs=self.root/'stage1db/edgeguard-v1_9/runs/synthetic';runs.mkdir(parents=True)
        (self.source_dir/'SOURCE_BINDING.json').write_text(json.dumps({
            'schema':'edgeguard.normal_runtime.source_binding.v1',
            'mode':'NORMAL_TWO_DEVICE_REAL_TBCE_NO_FAULT',
            'd2_engine_sha256':'399a4b93085d803069e145285f7214800cc3c661347db3106c3a82695b05716b',
            'source_run':str(runs)}))
        self.ledger=self.source_dir/'d2_live_ledger.sqlite3'
        with sqlite3.connect(self.ledger) as c:
            c.executescript('''CREATE TABLE transition(id INTEGER PRIMARY KEY,device TEXT,at_ms INTEGER,old_verdict TEXT,new_verdict TEXT,trigger_evidence_id TEXT,evidence_refs_json TEXT);
            CREATE TABLE observation(evidence_id TEXT PRIMARY KEY,device TEXT,at_ms INTEGER,layer TEXT,observation TEXT,late INTEGER);''')
            dev='edgeguard-demo-inverter-B';a='a'*64;b='b'*64
            c.executemany('INSERT INTO observation VALUES (?,?,?,?,?,?)',[
                (a,dev,1000,'FC03','FC03 timeout',0),(b,dev,2000,'JOURNAL','DATA_STALE_RAISED',0)])
            c.execute('INSERT INTO transition VALUES (1,?,?,?,?,?,?)',(
                dev,3000,'GATEWAY_MODBUS_READ_ERROR_OBSERVED',
                'GATEWAY_MODBUS_READ_FAILURE_ASSOCIATED_WITH_DATA_STALENESS',b,json.dumps([a,b])))
        self.session=base/'sessions/fake';self.session.mkdir(parents=True)
        os.chmod(self.session,0o700)
        self.store=self.session/'d3_event_bridge.sqlite3'
        bridge.init(self.root,self.ledger,self.store,True)
        bridge.process_batch(self.root,self.ledger,self.store,False,'none','none',0)
        (self.session/'d3_bridge.lock').touch(mode=0o600)
        os.chmod(self.store,0o600)
        self.uid=os.getuid() or 1000
        self.actor='synthetic_operator'
        self.mockviewerfile=patch.object(viewer,'__file__',str(BRIDGE/'bridge_view.py'))
        self.mockviewerfile.start()
        self.mockid=patch.object(review,'identity',lambda store,write:(self.uid,self.actor))
        self.mockid.start()
        self.mockload=patch.object(review,'load_bridge',lambda root:bridge)
        self.mockload.start()
    def tearDown(self):
        self.mockid.stop();self.mockload.stop();self.mockviewerfile.stop();self.temp.cleanup()
    def make_status(self,status):
        with sqlite3.connect(self.store) as c:
            raw=c.execute('SELECT body_json FROM record WHERE transition_id=1').fetchone()[0]
            data=json.loads(raw);data['model_status']=status
            if status==review.DRAFT:
                data['recommended_checks']=[{'code':'VERIFY_GATEWAY_MODBUS_TIMEOUTS','text_cn':'检查超时日志'}]
                data['model_brief_unverified']='DONT_LEAK_MODEL_BRIEF'
            c.execute('UPDATE record SET status=?,body_json=? WHERE transition_id=1',(
                status,review.canonical(data).decode()))
    def view(self):return viewer.BridgeReader(self.root,self.ledger,self.store).list()
    def setup_review(self):review.setup(bridge,self.root,self.ledger,self.store,review.CONFIRM_SETUP)
    def decide(self,choice):
        d=review.record_verified(bridge,self.root,self.ledger,self.store,1)[2]
        review.decide(bridge,self.root,self.ledger,self.store,1,choice,'合成样本审核理由，严格限制为仅供参考',d,review.CONFIRM_DECIDE)
    def test_uninitialized_rule_only_is_not_pending(self):
        import hashlib
        before=hashlib.sha256(self.store.read_bytes()).hexdigest()
        d2_before=hashlib.sha256(self.ledger.read_bytes()).hexdigest()
        resp=self.view()
        self.assertEqual(hashlib.sha256(self.store.read_bytes()).hexdigest(),before)
        self.assertEqual(hashlib.sha256(self.ledger.read_bytes()).hexdigest(),d2_before)
        self.assertEqual(resp['review_schema'],'NOT_INITIALIZED')
        self.assertEqual(resp['items'][0]['review_state'],'RULE_ONLY')
        self.assertIn('仅规则诊断',resp['items'][0]['human_review_status'])
    def test_uninitialized_draft_pending_and_no_model_brief_leak(self):
        self.make_status(review.DRAFT);rec=self.view()['items'][0]
        self.assertEqual(rec['review_state'],'PENDING_REVIEW')
        self.assertNotIn('model_brief_unverified',rec)
        self.assertNotIn('DONT_LEAK_MODEL_BRIEF',json.dumps(rec))
    def test_unknown_is_never_approved_without_decision(self):
        self.make_status('MODEL_OUTCOME_UNKNOWN_NO_AUTO_RETRY')
        self.assertEqual(self.view()['items'][0]['review_state'],'MODEL_OUTCOME_UNKNOWN')
    def test_approved_authoritative(self):
        self.make_status(review.DRAFT);self.setup_review();self.decide('APPROVE_FOR_REFERENCE')
        resp=self.view();r=resp['items'][0]
        self.assertEqual(resp['review_schema'],'INITIALIZED')
        self.assertEqual(r['review_state'],'APPROVED_FOR_REFERENCE')
        self.assertEqual(r['review_authority'],'VERIFIED_PERSISTED_DECISION')
        self.assertFalse(r['physical_root_cause_verified'])
        self.assertEqual(r['review_audit_seq'],1)
    def test_rejected_authoritative(self):
        self.make_status(review.DRAFT);self.setup_review();self.decide('REJECT')
        self.assertEqual(self.view()['items'][0]['review_state'],'REJECTED')
    def test_uncertain_escalated(self):
        self.make_status('MODEL_OUTCOME_UNKNOWN_NO_AUTO_RETRY');self.setup_review();self.decide('ESCALATE')
        self.assertEqual(self.view()['items'][0]['review_state'],'ESCALATED')
    def test_partial_review_schema_blocks(self):
        with sqlite3.connect(self.store) as c:c.execute('CREATE TABLE review_meta (key TEXT,value TEXT)')
        with self.assertRaisesRegex(viewer.LedgerError,'PARTIAL_REVIEW_SCHEMA'):
            self.view()
    def test_audit_tamper_blocks_not_legacy_fallback(self):
        self.make_status(review.DRAFT);self.setup_review();self.decide('REJECT')
        with sqlite3.connect(self.store) as c:c.execute("UPDATE review_audit SET reason='tampered'")
        with self.assertRaisesRegex(viewer.LedgerError,'REVIEW_AUDIT_VERIFICATION_BLOCKED'):
            self.view()
    def test_empty_not_initialized_no_diagnosis(self):
        with sqlite3.connect(self.store) as c:c.execute('DELETE FROM record')
        resp=self.view();self.assertEqual(resp['empty_state'],'NO_DIAGNOSIS');self.assertEqual(resp['count'],0)
    def test_non_get_read_only(self):
        fake=type('F',(),{'list':lambda self: {}})()
        api=viewer.ExtendedAPI.__new__(viewer.ExtendedAPI);api.bridge=fake
        code,payload=api.respond('POST','/api/v1/live/d3-events')
        self.assertEqual(code,405)
        self.assertEqual(payload['error']['code'],'READ_ONLY')
    def test_d2_evidence_missing_blocks_reviewed_decision(self):
        self.make_status(review.DRAFT);self.setup_review();self.decide('REJECT')
        with sqlite3.connect(self.ledger) as c:c.execute('DELETE FROM observation WHERE evidence_id=?',('a'*64,))
        with self.assertRaisesRegex(viewer.LedgerError,'REVIEWED_D2_EVIDENCE_VERIFICATION_BLOCKED'):
            self.view()

if __name__=='__main__':unittest.main(verbosity=2)
