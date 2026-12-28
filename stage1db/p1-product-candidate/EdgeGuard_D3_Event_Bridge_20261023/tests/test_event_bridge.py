import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
import sys
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import edgeguard_d3_event_bridge as b
from bridge_view import BridgeReader

class D3BridgeTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        base=self.root/'stage1db/p1-product-candidate'
        self.folder=base/'EdgeGuard_D2_Resident_Normal_SYNTHETIC'
        self.folder.mkdir(parents=True)
        run=self.root/'stage1db/edgeguard-v1_9/runs/demo_synthetic'
        run.mkdir(parents=True)
        self.ledger=self.folder/'d2_live_ledger.sqlite3'
        with sqlite3.connect(self.ledger) as con:
            con.executescript('''CREATE TABLE transition(id INTEGER PRIMARY KEY, device TEXT, at_ms INTEGER,old_verdict TEXT,new_verdict TEXT,trigger_evidence_id TEXT,evidence_refs_json TEXT);
            CREATE TABLE observation(evidence_id TEXT PRIMARY KEY, device TEXT,at_ms INTEGER,layer TEXT, observation TEXT,late INTEGER);
            ''')
        (self.folder/'SOURCE_BINDING.json').write_text(json.dumps({
            'schema':'edgeguard.normal_runtime.source_binding.v1',
            'source_run':str(run),
            'd2_engine_sha256':b.D2_SHA,
            'mode':b.BINDING_MODE}))
        self.out=base/'EdgeGuard_D3_Event_Bridge_20261023/state'
        self.out.mkdir(parents=True)
        self.store=self.out/'d3_event_bridge.sqlite3'

    def add(self,uid,verdict,device=b.B,missing=False):
        sha1='a'*64;sha2='b'*64
        with sqlite3.connect(self.ledger) as con:
            con.execute('INSERT OR IGNORE INTO observation VALUES (?,?,?,?,?,?)', (sha1,device,1000,'FC03','gateway exception',0))
            if not missing:con.execute('INSERT OR IGNORE INTO observation VALUES (?,?,?,?,?,?)',(sha2,device,1100,'JOURNAL','DATA_STALE',0))
            con.execute('INSERT INTO transition VALUES (?,?,?,?,?,?,?)',(uid,device,1500,'INSUFFICIENT_ACTIVE_EVIDENCE',verdict,sha1,json.dumps([sha1,sha2])))

    def test_initial_historical_events_skipped(self):
        self.add(1,'GATEWAY_MODBUS_READ_FAILURE_ASSOCIATED_WITH_DATA_STALENESS')
        b.init(self.root,self.ledger,self.store)
        self.assertEqual(0,b.process_batch(self.root,self.ledger,self.store,False,'unused','',3))
        with sqlite3.connect(self.store) as con:
            self.assertEqual(0,con.execute('SELECT COUNT(*) FROM record').fetchone()[0])
            self.assertEqual('1',con.execute("SELECT value FROM meta WHERE key='watermark'").fetchone()[0])

    def test_new_transition_independent_store_no_model(self):
        b.init(self.root,self.ledger,self.store)
        before=self.ledger.read_bytes()
        self.add(2,'GATEWAY_MODBUS_READ_FAILURE_ASSOCIATED_WITH_DATA_STALENESS')
        self.assertEqual(1,b.process_batch(self.root,self.ledger,self.store,False,'','',3))
        self.assertEqual(before != self.ledger.read_bytes(),True)  # source changed only by our test fixture
        with sqlite3.connect(self.store) as con:
            row=json.loads(con.execute('SELECT body_json FROM record').fetchone()[0])
            self.assertEqual(row['model_status'],'MODEL_DISABLED_RULE_ONLY')
            self.assertEqual(row['human_review_status'],'PENDING_REVIEW')
            self.assertEqual(row['claims_verified_by_rules'][0]['certainty'],'ASSOCIATED')
            self.assertEqual(0,b.process_batch(self.root,self.ledger,self.store,False,'','',3))
            self.assertEqual(1,con.execute('SELECT COUNT(*) FROM record').fetchone()[0])
        view=BridgeReader(self.root,self.ledger,self.store).list()
        self.assertEqual(view['count'],1)
        self.assertNotIn('model_brief_unverified',view['items'][0])

    def test_missing_cross_layer_evidence_blocks_without_checkpoint(self):
        b.init(self.root,self.ledger,self.store)
        self.add(1,'GATEWAY_MODBUS_READ_FAILURE_ASSOCIATED_WITH_DATA_STALENESS',missing=True)
        with self.assertRaises(b.Blocked):b.process_batch(self.root,self.ledger,self.store,False,'','',3)
        with sqlite3.connect(self.store) as con:
            self.assertEqual('0',con.execute("SELECT value FROM meta WHERE key='watermark'").fetchone()[0])

    def test_model_only_for_associated_and_once(self):
        b.init(self.root,self.ledger,self.store)
        self.add(1,'GATEWAY_MODBUS_READ_ERROR_OBSERVED')
        self.add(2,'GATEWAY_MODBUS_READ_FAILURE_ASSOCIATED_WITH_DATA_STALENESS')
        with patch.object(b,'model_attempt',return_value={'model':'fake','model_latency_ms':1,'model_brief_unverified':'unverified','recommended_checks':[]} ) as fake:
            b.process_batch(self.root,self.ledger,self.store,True,'','',3)
            b.process_batch(self.root,self.ledger,self.store,True,'','',3)
        self.assertEqual(fake.call_count,1)
        self.assertEqual(2,len(BridgeReader(self.root,self.ledger,self.store).list()['items']))

    def test_no_model_failure_auto_retry(self):
        b.init(self.root,self.ledger,self.store)
        self.add(1,'GATEWAY_MODBUS_READ_FAILURE_ASSOCIATED_WITH_DATA_STALENESS')
        with patch.object(b,'model_attempt',side_effect=RuntimeError('synthetic fault')) as fake:
            b.process_batch(self.root,self.ledger,self.store,True,'','',3)
            b.process_batch(self.root,self.ledger,self.store,True,'','',3)
        self.assertEqual(fake.call_count,1)
        with sqlite3.connect(self.store) as con:
            self.assertEqual('MODEL_FAILED_NO_AUTO_RETRY',con.execute('SELECT status FROM record').fetchone()[0])
            self.assertEqual('1',con.execute("SELECT value FROM meta WHERE key='model_calls'").fetchone()[0])

if __name__=='__main__':unittest.main()
