#!/usr/bin/env python3
"""Local-only read-only D2 + historical D3 + new D3 event bridge console.

No HTTP writes, no model calls. Live D2 activity is not proof of live Gateway.
"""
from __future__ import annotations
import argparse
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
from edgeguard_d3_api import ReadonlyAPI,load_snapshot,SOURCE_LEDGER_SHA256
from edgeguard_unified_api import LedgerReader,CombinedAPI,LedgerError,sha256_file
import edgeguard_review as review
import edgeguard_online_console as orig

REVIEW_SHA256 = 'e555da794a8e243a0ffe161de8c8211e1d33732c6fd90b437d66419cbfd90183'
MODEL_DRAFT = 'MODEL_DRAFT_PENDING_HUMAN_REVIEW'
MODEL_UNCERTAIN = frozenset({'MODEL_RESERVED', 'MODEL_OUTCOME_UNKNOWN_NO_AUTO_RETRY', 'MODEL_FAILED_NO_AUTO_RETRY'})
MODEL_RULE_ONLY = frozenset({'MODEL_BUDGET_EXHAUSTED_RULE_ONLY', 'MODEL_DISABLED_RULE_ONLY', 'MODEL_NOT_REQUIRED'})
REVIEW_LABELS = {
    'PENDING_REVIEW': '待人工审核',
    'APPROVED_FOR_REFERENCE': '已批准（仅供参考，非物理根因）',
    'REJECTED': '已驳回',
    'ESCALATED': '已升级人工处理',
    'MODEL_OUTCOME_UNKNOWN': '模型结果未知或失败，需人工核对',
    'RULE_ONLY': '仅规则诊断（无模型审核）',
}


def presentation_status(model_status, decision):
    # A prior decision takes precedence over the immutable original review flag.
    if decision is not None:
        if model_status == MODEL_DRAFT and decision == 'APPROVE_FOR_REFERENCE':
            return 'APPROVED_FOR_REFERENCE'
        if model_status == MODEL_DRAFT and decision == 'REJECT':
            return 'REJECTED'
        if (model_status == MODEL_DRAFT or model_status in MODEL_UNCERTAIN) and decision == 'ESCALATE':
            return 'ESCALATED'
        raise LedgerError('REVIEW_DECISION_MODEL_STATUS_CONFLICT')
    if model_status == MODEL_DRAFT:
        return 'PENDING_REVIEW'
    if model_status in MODEL_UNCERTAIN:
        return 'MODEL_OUTCOME_UNKNOWN'
    if model_status in MODEL_RULE_ONLY:
        return 'RULE_ONLY'
    raise LedgerError('UNKNOWN_D3_MODEL_STATUS')


class BridgeReader:
    def __init__(self,root,ledger,store):
        self.root=root.resolve(strict=True)
        self.ledger=ledger.absolute()
        self.store=store.absolute()
        if not self.store.is_file() or self.store.is_symlink() or not self.store.is_relative_to(self.root):
            raise LedgerError('D3_BRIDGE_STORE_NOT_AVAILABLE')
        if self.store.stat().st_size>32*1024*1024:raise LedgerError('D3_BRIDGE_STORE_OVERSIZE')
        st=self.store.stat()
        self.store_identity=(st.st_dev,st.st_ino)
        # Pin the installed local-review auditor; never silently fall back to a
        # legacy field if this dependency is missing or changed.
        module=Path(review.__file__).absolute()
        if (module.parent!=Path(__file__).resolve().parent or module.is_symlink() or not module.is_file()
                or hashlib.sha256(module.read_bytes()).hexdigest()!=REVIEW_SHA256):
            raise LedgerError('REVIEW_AUDITOR_SOURCE_PIN_MISMATCH')
        from edgeguard_d3_event_bridge import validate_store
        con,_=validate_store(self.root,self.ledger,self.store,readonly=True)
        con.close()

    def list(self):
        if self.store.is_symlink() or not self.store.is_file():
            raise LedgerError('D3_BRIDGE_STORE_GONE')
        st=self.store.stat()
        if (st.st_dev,st.st_ino)!=self.store_identity or st.st_size>32*1024*1024:
            raise LedgerError('D3_BRIDGE_STORE_CHANGED')
        # The HTTP path NEVER opens an rw connection, even if review tables
        # have not been initialized. WAL content remains visible via mode=ro.
        with closing(sqlite3.connect(self.store.as_uri()+'?mode=ro',uri=True,timeout=2)) as con:
            con.execute('PRAGMA query_only=ON')
            con.execute('PRAGMA busy_timeout=2000')
            con.execute('BEGIN')  # one consistent SQLite read snapshot
            table_names={r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'review_%'")}
            expected={'review_meta','review_decision','review_audit'}
            if not table_names:
                schema_state='NOT_INITIALIZED'
            elif expected.issubset(table_names):
                schema_state='INITIALIZED'
                try:
                    review.verify_chain(con)  # full decision/audit integrity check
                except (review.Blocked,sqlite3.Error,ValueError,TypeError,KeyError) as e:
                    raise LedgerError('REVIEW_AUDIT_VERIFICATION_BLOCKED') from e
            else:
                raise LedgerError('PARTIAL_REVIEW_SCHEMA')
            # Pull both record facts and authoritative decisions from the SAME snapshot.
            if schema_state=='INITIALIZED':
                rows=con.execute('SELECT r.transition_id,r.at_ms,r.device_id,r.status,r.snapshot_sha256,r.body_json,'
                    'd.decision,d.record_sha256,d.audit_seq '
                    'FROM record r LEFT JOIN review_decision d ON r.transition_id=d.transition_id '
                    'ORDER BY r.transition_id DESC LIMIT 30').fetchall()
            else:
                rows=[(*r,None,None,None) for r in con.execute(
                    'SELECT transition_id,at_ms,device_id,status,snapshot_sha256,body_json '
                    'FROM record ORDER BY transition_id DESC LIMIT 30').fetchall()]
            items=[]
            for tid,at_ms,device,model_status,snapshot,raw,decision,decision_hash,audit_seq in rows:
                data=json.loads(raw)
                if (type(data) is not dict or data.get('transition_id')!=tid or
                    data.get('at_ms')!=at_ms or data.get('device_id')!=device or
                    data.get('model_status')!=model_status or
                    data.get('physical_root_cause_verified') is not False or
                    data.get('model_brief_display_allowed') is not False):
                    raise LedgerError('D3_RECORD_INVALID')
                if decision is not None:
                    # A valid hash chain alone does not prove D2 evidence still
                    # matches. Check the reviewed source event and record digest.
                    try:
                        _,_,digest=review.record_verified(review.load_bridge(self.root),
                            self.root,self.ledger,self.store,tid)
                    except (review.Blocked,sqlite3.Error,ValueError,TypeError,KeyError) as e:
                        raise LedgerError('REVIEWED_D2_EVIDENCE_VERIFICATION_BLOCKED') from e
                    if digest!=decision_hash:
                        raise LedgerError('REVIEW_RECORD_DIGEST_CHANGED')
                code=presentation_status(model_status,decision)
                data.pop('model_brief_unverified',None)
                data.pop('model_failure_code',None)
                # Never expose the misleading original D3 field as authority.
                data.pop('human_review_status',None)
                data['review_state']=code
                data['human_review_status']=REVIEW_LABELS[code]  # existing UI reads this
                data['review_authority']=('VERIFIED_PERSISTED_DECISION' if decision is not None
                                           else 'VERIFIED_MODEL_STATUS_NO_DECISION')
                data['review_audit_seq']=audit_seq  # metadata, not the reviewer identity
                data['physical_root_cause_verified']=False
                items.append(data)
        return {'scope':'NEW_D2_TRANSITIONS_ONLY',
                'source_activity_is_not_gateway_proof':True,
                'model_auto_retry':False,
                'review_approval_endpoints':False,
                'review_schema':schema_state,
                'review_read_authority':'PERSISTED_DECISION_AND_AUDIT_VERIFIED_OR_MODEL_STATUS',
                'empty_state':'NO_DIAGNOSIS' if not items else None,
                'count':len(items),'items':items,
                'truncated_to_latest':30}

class ExtendedAPI(orig.OnlineAPI):
    def __init__(self,history,live,bridge):
        super().__init__(history,live)
        self.bridge=bridge

    def respond(self,method,target):
        if target=='/api/v1/live/d3-events':
            if method!='GET':return 405,{'error':{'code':'READ_ONLY'}}
            try:return 200,self.bridge.list()
            except (sqlite3.Error,LedgerError,OSError,TypeError,ValueError,json.JSONDecodeError,review.Blocked,KeyError):
                return 503,{'error':{'code':'D3_BRIDGE_STORE_UNAVAILABLE_OR_INVALID'}}
        return super().respond(method,target)

class ExtendedUIHandler(orig.UIHandler):pass

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--project-root',type=Path,default=Path.home()/'projects/edgeguard')
    ap.add_argument('--live-ledger',type=Path,required=True)
    ap.add_argument('--bridge-store',type=Path,required=True)
    ap.add_argument('--port',type=int,default=18771)
    args=ap.parse_args()
    if not 1024<=args.port<=65535:ap.error('port invalid')
    root=args.project_root.resolve(strict=True)
    parent=root/'stage1db/p1-product-candidate'
    preferred=parent/'EdgeGuard_Unified_V01_Shadow_demo_06jbhoxd/d2_live_ledger.sqlite3'
    options=[preferred] if preferred.is_file() and not preferred.is_symlink() else list(parent.glob('*/d2_live_ledger.sqlite3'))[:128]
    matches=[p for p in options if p.is_file() and not p.is_symlink() and p.stat().st_size<=64*1024*1024 and sha256_file(p)==SOURCE_LEDGER_SHA256]
    if len(matches)!=1:raise SystemExit('BLOCKED_FROZEN_LEDGER_IDENTITY')
    frozen=LedgerReader(root,matches[0],'frozen',SOURCE_LEDGER_SHA256)
    live=LedgerReader(root,args.live_ledger,'live',None)
    doc=load_snapshot(Path(__file__).parent/'data/D3_RUN_RESULT.json')
    if frozen.linkage(doc)['linkage_result']!='LEDGER_PIN_AND_ALL_REFERENCES_MATCH':
        raise SystemExit('BLOCKED_FROZEN_D3_LINKAGE')
    if matches[0].resolve()==args.live_ledger.resolve():raise SystemExit('BLOCKED_FROZEN_AS_LIVE')
    bridge=BridgeReader(root,args.live_ledger,args.bridge_store)
    api=ExtendedAPI(CombinedAPI(ReadonlyAPI(doc),frozen),live,bridge)
    ExtendedUIHandler.api=api
    with orig.LocalBoundedHTTPServer(('127.0.0.1',args.port),ExtendedUIHandler) as server:
        print('EDGEGUARD_D3_EVENT_CONSOLE=http://127.0.0.1:'+str(args.port)+'/',flush=True)
        print('LIVE_D3_EVENTS=BRIDGE_STORE_READONLY; HISTORIC_D3=FROZEN',flush=True)
        print('GATEWAY_STARTED=NO; MODEL_REQUESTS_BY_HTTP=0; HTTP_WRITES=0',flush=True)
        try:server.serve_forever(poll_interval=.2)
        except KeyboardInterrupt:pass

if __name__=='__main__':main()
