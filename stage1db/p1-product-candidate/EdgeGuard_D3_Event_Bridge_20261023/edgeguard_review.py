#!/usr/bin/env python3
"""EdgeGuard local OS-account review for P0 D3 event bridge store.

No HTTP write endpoints, model calls, Gateway startup, D2 mutations or record rewrites.
Review decisions are *advisory* and never confirm a physical root cause.
"""
from __future__ import annotations
import argparse
from contextlib import closing
from datetime import datetime, timezone
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import sqlite3
import stat
import sys

BRIDGE_SHA='18034e95a9408cc43c07859f43664bdf0b76ffec90aabddf44c111561058cc13'
CONFIRM_SETUP='AUTHORIZE_EDGEGUARD_LOCAL_REVIEW_SCHEMA_AND_BACKUP'
CONFIRM_DECIDE='AUTHORIZE_EDGEGUARD_LOCAL_REVIEW_DECISION'
HEX64=re.compile(r'^[0-9a-f]{64}$')
ZERO='0'*64
DRAFT='MODEL_DRAFT_PENDING_HUMAN_REVIEW'
UNCERTAIN={'MODEL_RESERVED','MODEL_OUTCOME_UNKNOWN_NO_AUTO_RETRY','MODEL_FAILED_NO_AUTO_RETRY'}
CHOICES={'APPROVE_FOR_REFERENCE','REJECT','ESCALATE'}
MAX_STORE=32*1024*1024
class Blocked(RuntimeError): pass

def need(cond,code):
    if not cond: raise Blocked(code)

def canonical(x):
    return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode('utf-8')

def sha(x):return hashlib.sha256(x).hexdigest()

def file_sha(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda:f.read(131072),b''):h.update(b)
    return h.hexdigest()

def valid_file(p):
    need(p.is_file() and not p.is_symlink(),'FILE_MISSING_OR_SYMLINK')
    need(p.stat().st_size<=MAX_STORE,'FILE_TOO_LARGE')

def load_bridge(project_root):
    p=project_root/'stage1db/p1-product-candidate/EdgeGuard_D3_Event_Bridge_20261023/edgeguard_d3_event_bridge.py'
    valid_file(p)
    need(file_sha(p)==BRIDGE_SHA,'P0_BRIDGE_SOURCE_PIN_MISMATCH')
    spec=importlib.util.spec_from_file_location('_eg_review_p0_bridge',p)
    need(spec is not None and spec.loader is not None,'BRIDGE_IMPORT_INVALID')
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def identity(store,write):
    # OS login/UID is a local-account authorization boundary, NOT web authentication.
    uid=os.getuid()
    need(uid!=0 and uid==os.geteuid(),'LOCAL_NONROOT_REAL_EUID_REQUIRED')
    need(os.getgroups() is not None,'OS_IDENTITY_UNAVAILABLE')
    who=pwd.getpwuid(uid).pw_name
    valid_file(store)
    st=store.stat()
    need(st.st_uid==uid and (stat.S_IMODE(st.st_mode)&0o077)==0,'STORE_OWNER_OR_PERMISSIONS_UNSAFE')
    need(store.parent.is_dir() and not store.parent.is_symlink(),'SESSION_DIRECTORY_INVALID')
    sd=store.parent.stat()
    need(sd.st_uid==uid and (stat.S_IMODE(sd.st_mode)&0o077)==0,'SESSION_DIRECTORY_PERMISSIONS_UNSAFE')
    if write:need(os.access(store,os.W_OK),'STORE_NOT_WRITABLE_BY_ACTOR')
    return uid,who

def connect(store,read_only):
    con=sqlite3.connect(store.as_uri()+'?mode=ro' if read_only else store.as_uri()+'?mode=rw',
                        uri=True,timeout=3)
    con.execute('PRAGMA busy_timeout=3000')
    if read_only:con.execute('PRAGMA query_only=ON')
    else: con.execute('PRAGMA synchronous=FULL')
    return con

def tables_present(c):
    names={r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    return {'review_meta','review_decision','review_audit'}.issubset(names)

def require_tables(c):
    need(tables_present(c),'REVIEW_SCHEMA_NOT_INITIALIZED')
    for name,cols in {
        'review_meta':{'key','value'},
        'review_decision':{'transition_id','decision','record_sha256','reviewer_uid','reviewer_name','reason','reviewed_at_utc','audit_seq'},
        'review_audit':{'seq','transition_id','decision','record_sha256','actor_uid','actor_name','reason','reviewed_at_utc','previous_hash','event_hash'}
    }.items():
        got={r[1] for r in c.execute(f'PRAGMA table_info({name})')}
        need(cols.issubset(got),'REVIEW_SCHEMA_UNEXPECTED_'+name)
    m=dict(c.execute('SELECT key,value FROM review_meta'))
    need(m.get('schema')=='edgeguard.local_review.v1','REVIEW_SCHEMA_VERSION_MISMATCH')
    return m

def verify_chain(c):
    m=require_tables(c)
    anchor=ZERO; last=0
    rows=c.execute('SELECT seq,transition_id,decision,record_sha256,actor_uid,actor_name,reason,reviewed_at_utc,previous_hash,event_hash FROM review_audit ORDER BY seq').fetchall()
    for seq,tid,decision,digest,uid,name,reason,at,prev,h in rows:
        need(seq==last+1 and prev==anchor,'AUDIT_CHAIN_ORDER_OR_PREVIOUS_BROKEN')
        event={'seq':seq,'transition_id':tid,'decision':decision,'record_sha256':digest,
               'actor_uid':uid,'actor_name':name,'reason':reason,'reviewed_at_utc':at,'previous_hash':prev}
        need(h==sha(canonical(event)),'AUDIT_CHAIN_HASH_MISMATCH')
        anchor=h;last=seq
    need(m.get('last_audit_seq')==str(last) and m.get('last_audit_hash')==anchor,
         'AUDIT_HEAD_INCONSISTENT')
    decisions=c.execute('SELECT transition_id,decision,record_sha256,reviewer_uid,reviewer_name,reason,reviewed_at_utc,audit_seq FROM review_decision').fetchall()
    need(len(decisions)==len(rows),'AUDIT_DECISION_COUNT_MISMATCH')
    for tid,decision,digest,uid,name,reason,at,seq in decisions:
        current=c.execute('SELECT at_ms,device_id,status,snapshot_sha256,body_json FROM record WHERE transition_id=?',(tid,)).fetchone()
        need(current is not None,'REVIEWED_SOURCE_RECORD_MISSING')
        at_ms,device_id,status,snapshot,body_raw=current
        try: body=json.loads(body_raw)
        except (TypeError,ValueError):raise Blocked('REVIEWED_RECORD_INVALID') from None
        observed=sha(canonical({'transition_id':tid,'at_ms':at_ms,'device_id':device_id,
                                'status':status,'snapshot_sha256':snapshot,'body':body}))
        need(observed==digest,'REVIEWED_RECORD_MUTATED')
        match=c.execute('SELECT transition_id,decision,record_sha256,actor_uid,actor_name,reason,reviewed_at_utc FROM review_audit WHERE seq=?',(seq,)).fetchone()
        need(match==(tid,decision,digest,uid,name,reason,at),'AUDIT_DECISION_INCONSISTENT')
    return {'audit_count':last,'last_audit_hash':anchor}

def binding_verified(bridge,root,ledger,store):
    need(ledger.absolute()!=store.absolute(),'LEDGER_STORE_SAME')
    try: source=bridge.binding_checked(root,ledger)
    except bridge.Blocked as exc: raise Blocked(str(exc)) from None
    try: context=bridge.validate_store(root,ledger,store,readonly=True)[0]
    except bridge.Blocked as exc: raise Blocked(str(exc)) from None
    with closing(context) as con:
        meta=dict(con.execute('SELECT key,value FROM meta'))
        need(meta.get('source_ledger_path')==str(ledger.absolute()),'SOURCE_LEDGER_PATH_MISMATCH')
    return source

def record_verified(bridge,root,ledger,store,tid):
    need(type(tid) is int and tid>0,'TRANSITION_ID_INVALID')
    with closing(bridge.validate_store(root,ledger,store,readonly=True)[0]) as out:
        row=out.execute('SELECT transition_id,at_ms,device_id,status,snapshot_sha256,body_json FROM record WHERE transition_id=?',(tid,)).fetchone()
        need(row is not None,'RECORD_NOT_FOUND')
        num,at,device,status,snapshot,raw=row
        need(type(raw) is str and len(raw)<=25000,'RECORD_BODY_INVALID')
        body=json.loads(raw)
        need(type(body) is dict and body.get('transition_id')==num and body.get('device_id')==device and
             body.get('at_ms')==at and body.get('model_status')==status and
             body.get('physical_root_cause_verified') is False,
             'RECORD_BODY_STATUS_MISMATCH')
        datahash=sha(canonical({'transition_id':num,'at_ms':at,'device_id':device,
                    'status':status,'snapshot_sha256':snapshot,'body':body}))
    with closing(bridge.reader(root,ledger)) as src:
        old=src.execute('SELECT id,device,at_ms,old_verdict,new_verdict,trigger_evidence_id,evidence_refs_json FROM transition WHERE id=?',(tid,)).fetchone()
        need(old is not None,'SOURCE_TRANSITION_MISSING')
        try: item=bridge.check_transition(src,old)
        except bridge.Blocked as exc: raise Blocked(str(exc)) from None
        claims=body.get('claims_verified_by_rules',[])
        need(type(claims) is list and len(claims)<=3,'CLAIM_STRUCTURE_INVALID')
        if claims:
            need(type(claims[0]) is dict and claims[0].get('evidence_ids')==item['evidence_ids'],
                 'CLAIM_EVIDENCE_REFERENCES_CHANGED')
        else:
            need(item['current'] not in bridge.STATUSES,'RULE_CLAIM_MISSING')
        need(item['transition_id']==tid and item['device_id']==device and item['at_ms']==at and
             item['current']==body.get('current') and sha(bridge.canonical(item))==snapshot,
             'SOURCE_EVIDENCE_OR_SNAPSHOT_MISMATCH')
    return status,body,datahash

def backup_db(store):
    dst=store.parent/('d3_review_preinit_'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')+'.sqlite3')
    fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    os.close(fd)
    try:
        with closing(connect(store,True)) as src,closing(sqlite3.connect(dst,timeout=3)) as dest:
            src.backup(dest)
            need(dest.execute('PRAGMA quick_check').fetchone()[0]=='ok','PREINIT_BACKUP_INVALID')
        with dst.open('rb') as f:os.fsync(f.fileno())
        return dst,file_sha(dst)
    except BaseException:
        dst.unlink(missing_ok=True)
        raise

def setup(bridge,root,ledger,store,confirm):
    need(confirm==CONFIRM_SETUP,'EXPLICIT_REVIEW_SCHEMA_APPROVAL_REQUIRED')
    uid,who=identity(store,True)
    lock=store.parent/'d3_bridge.lock'
    need(lock.is_file() and not lock.is_symlink(),'BRIDGE_LOCK_FILE_MISSING')
    fd=os.open(lock,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise Blocked('BRIDGE_ACTIVE_STOP_BEFORE_SCHEMA_CHANGE') from None
        with closing(connect(store,True)) as con:
            need(not tables_present(con),'REVIEW_ALREADY_INITIALIZED')
            existing={r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            need(not ({'review_meta','review_decision','review_audit'} & existing),'PARTIAL_REVIEW_SCHEMA_BLOCKED')
        bk,digest=backup_db(store)
        with closing(connect(store,False)) as con:
            con.execute('BEGIN IMMEDIATE')
            try:
                con.execute('CREATE TABLE review_meta (key TEXT PRIMARY KEY,value TEXT NOT NULL)')
                con.execute('CREATE TABLE review_decision ('
                            'transition_id INTEGER PRIMARY KEY,decision TEXT NOT NULL,record_sha256 TEXT NOT NULL,'
                            'reviewer_uid INTEGER NOT NULL,reviewer_name TEXT NOT NULL,reason TEXT NOT NULL,'
                            'reviewed_at_utc TEXT NOT NULL,audit_seq INTEGER NOT NULL UNIQUE)')
                con.execute('CREATE TABLE review_audit ('
                            'seq INTEGER PRIMARY KEY,transition_id INTEGER NOT NULL,decision TEXT NOT NULL,'
                            'record_sha256 TEXT NOT NULL,actor_uid INTEGER NOT NULL,actor_name TEXT NOT NULL,'
                            'reason TEXT NOT NULL,reviewed_at_utc TEXT NOT NULL,previous_hash TEXT NOT NULL,event_hash TEXT NOT NULL)')
                con.executemany('INSERT INTO review_meta VALUES (?,?)',[
                    ('schema','edgeguard.local_review.v1'),('reviewer_owner_uid',str(uid)),
                    ('source_store_sha_before_review_init',digest),('last_audit_seq','0'),('last_audit_hash',ZERO)])
                con.commit()
            except BaseException:
                con.rollback();raise
        print('EDGEGUARD_REVIEW_SETUP=PASS_LOCAL_ACCOUNT_ONLY')
        print('REVIEW_ACCOUNT='+who+' UID='+str(uid))
        print('PREINIT_BACKUP='+str(bk))
        print('PREINIT_BACKUP_SHA256='+digest)
    finally:os.close(fd)

def decide(bridge,root,ledger,store,tid,decision,reason,expected,confirm):
    need(confirm==CONFIRM_DECIDE,'EXPLICIT_REVIEW_DECISION_APPROVAL_REQUIRED')
    need(decision in CHOICES,'REVIEW_ACTION_INVALID')
    need(HEX64.fullmatch(expected) is not None,'EXPECTED_RECORD_SHA256_REQUIRED')
    need(type(reason) is str and 12<=len(reason.strip())<=500 and '\x00' not in reason,'REVIEW_REASON_INVALID')
    uid,who=identity(store,True)
    status,body,digest=record_verified(bridge,root,ledger,store,tid)
    need(digest==expected,'RECORD_CHANGED_RECHECK_REQUIRED')
    if decision in {'APPROVE_FOR_REFERENCE','REJECT'}:
        need(status==DRAFT,'ONLY_MODEL_DRAFT_CAN_BE_APPROVED_OR_REJECTED')
    else:
        need(status in UNCERTAIN or status==DRAFT,'ESCALATE_ONLY_MODEL_UNCERTAIN_OR_DRAFT')
    # A model free-text brief is always unverified, including for approved notes.
    need(body.get('model_brief_display_allowed') is False,'UNVERIFIED_FREE_TEXT_BOUNDARY')
    if decision=='APPROVE_FOR_REFERENCE':
        checks=body.get('recommended_checks')
        need(type(checks) is list and len(checks)>0 and len(checks)<=8 and
             all(type(c) is dict and type(c.get('code')) is str and len(c['code'])<=100 and
                 type(c.get('text_cn')) is str and len(c['text_cn'])<=400 for c in checks),
             'MODEL_RECOMMENDATIONS_NOT_STRUCTURED')
    with closing(connect(store,False)) as con:
        con.execute('BEGIN IMMEDIATE')
        try:
            verify_chain(con)
            owner=con.execute("SELECT value FROM review_meta WHERE key='reviewer_owner_uid'").fetchone()
            need(owner is not None and owner[0]==str(uid),'REVIEW_OWNER_UID_MISMATCH')
            row=con.execute('SELECT at_ms,device_id,status,snapshot_sha256,body_json FROM record WHERE transition_id=?',(tid,)).fetchone()
            need(row is not None,'RECORD_DISAPPEARED')
            at,device,now_status,snapshot,raw=row
            now_body=json.loads(raw)
            now_digest=sha(canonical({'transition_id':tid,'at_ms':at,'device_id':device,
                          'status':now_status,'snapshot_sha256':snapshot,'body':now_body}))
            need(now_digest==expected,'RECORD_CHANGED_DURING_REVIEW')
            need(con.execute('SELECT 1 FROM review_decision WHERE transition_id=?',(tid,)).fetchone() is None,
                 'REVIEW_ALREADY_FINALIZED')
            head=dict(con.execute('SELECT key,value FROM review_meta'))
            seq=int(head['last_audit_seq'])+1
            stamp=datetime.now(timezone.utc).isoformat(timespec='microseconds')
            event={'seq':seq,'transition_id':tid,'decision':decision,'record_sha256':expected,
                   'actor_uid':uid,'actor_name':who,'reason':reason.strip(),
                   'reviewed_at_utc':stamp,'previous_hash':head['last_audit_hash']}
            h=sha(canonical(event))
            con.execute('INSERT INTO review_audit VALUES (?,?,?,?,?,?,?,?,?,?)',
                        (seq,tid,decision,expected,uid,who,reason.strip(),stamp,head['last_audit_hash'],h))
            con.execute('INSERT INTO review_decision VALUES (?,?,?,?,?,?,?,?)',
                        (tid,decision,expected,uid,who,reason.strip(),stamp,seq))
            con.execute("UPDATE review_meta SET value=? WHERE key='last_audit_seq'",(str(seq),))
            con.execute("UPDATE review_meta SET value=? WHERE key='last_audit_hash'",(h,))
            con.commit()
        except BaseException:
            con.rollback();raise
    print('EDGEGUARD_REVIEW_DECISION=COMMITTED_LOCAL_ACCOUNT')
    print('REVIEW_TRANSITION_ID='+str(tid)+' DECISION='+decision)
    print('REVIEW_AUDIT_SEQ='+str(seq)+' HASH='+h)
    print('PHYSICAL_ROOT_CAUSE_VERIFIED=NO; MODEL_REQUESTS=0; D2_WRITES=0')

def list_or_detail(bridge,root,ledger,store,tid=None):
    with closing(connect(store,True)) as con:
        verify_chain(con)
        if tid is not None:
            status,body,digest=record_verified(bridge,root,ledger,store,tid)
            decision=con.execute('SELECT decision,reviewer_name,reviewed_at_utc,reason,audit_seq FROM review_decision WHERE transition_id=?',(tid,)).fetchone()
            safe={'transition_id':tid,'device_id':body['device_id'],'model_status':status,
                  'current':body['current'],'record_sha256':digest,
                  'rules':body['claims_verified_by_rules'],
                  'recommended_checks':body.get('recommended_checks',[]),
                  'review_decision':({'decision':decision[0],'reviewer_os_account':decision[1],
                                     'reviewed_at_utc':decision[2],'reason':decision[3],
                                     'audit_seq':decision[4]} if decision else None),
                  'unverified_model_brief_disclosed':False,'physical_root_cause_verified':False}
            print(json.dumps(safe,ensure_ascii=False,indent=2));return
        rows=con.execute('SELECT r.transition_id,r.device_id,r.status,d.decision FROM record r LEFT JOIN review_decision d '
                         'ON r.transition_id=d.transition_id ORDER BY r.transition_id DESC LIMIT 50').fetchall()
        print(json.dumps({'count_in_page':len(rows),'latest_50':[{'transition_id':tid,'device_id':dev,'model_status':status,
              'review_decision':dec or ('PENDING_REVIEW' if status==DRAFT else
                  'REQUIRES_RECONCILIATION' if status in UNCERTAIN else 'NOT_APPLICABLE_RULE_ONLY')}
              for tid,dev,status,dec in rows]},ensure_ascii=False,indent=2))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=['inspect','setup','list','show','decide','verify'])
    p.add_argument('--root',type=Path,default=Path.home()/'projects/edgeguard')
    p.add_argument('--ledger',type=Path,required=True)
    p.add_argument('--store',type=Path,required=True)
    p.add_argument('--transition-id',type=int)
    p.add_argument('--decision',choices=sorted(CHOICES))
    p.add_argument('--expected-record-sha256',default='')
    p.add_argument('--confirm',default='')
    a=p.parse_args()
    root=a.root.resolve(strict=True)
    bridge=load_bridge(root)
    ledger=bridge.check_under(root,a.ledger)
    store=bridge.check_under(root,a.store)
    need(store.name=='d3_event_bridge.sqlite3','REVIEW_STORE_NAME_INVALID')
    identity(store,a.action in {'setup','decide'})
    binding_verified(bridge,root,ledger,store)
    if a.action=='inspect':
        with closing(connect(store,True)) as con:
            drafts=con.execute("SELECT COUNT(*) FROM record WHERE status='MODEL_DRAFT_PENDING_HUMAN_REVIEW'").fetchone()[0]
            uncertain=con.execute("SELECT COUNT(*) FROM record WHERE status IN ('MODEL_RESERVED','MODEL_OUTCOME_UNKNOWN_NO_AUTO_RETRY','MODEL_FAILED_NO_AUTO_RETRY')").fetchone()[0]
            print('REVIEW_ELIGIBLE_DRAFTS='+str(drafts)+' UNKNOWN_OR_FAILED='+str(uncertain))
            print('REVIEW_SCHEMA='+('INITIALIZED' if tables_present(con) else 'NOT_INITIALIZED'))
            if tables_present(con):
                info=verify_chain(con)
                print('AUDIT_CHAIN='+str(info['audit_count'])+'_VERIFIED')
        print('EDGEGUARD_REVIEW_INSPECT=PASS_READONLY; MODEL_REQUESTS=0; D2_WRITES=0');return
    if a.action=='setup':setup(bridge,root,ledger,store,a.confirm);return
    if a.action=='decide':
        need(a.transition_id is not None and a.decision is not None,'DECISION_INPUT_REQUIRED')
        need(sys.stdin.isatty(),'INTERACTIVE_REASON_TTY_REQUIRED')
        reason=input('审核理由（本地终端输入，不进入命令行历史）: ')
        decide(bridge,root,ledger,store,a.transition_id,a.decision,reason,a.expected_record_sha256,a.confirm);return
    with closing(connect(store,True)) as con:info=verify_chain(con)
    if a.action=='verify':
        print('EDGEGUARD_REVIEW_AUDIT=PASS_CHAIN_AND_DECISION_CONSISTENCY')
        print('REVIEW_COUNT='+str(info['audit_count'])+' HASH='+info['last_audit_hash']);return
    if a.action=='list':list_or_detail(bridge,root,ledger,store);return
    need(a.transition_id is not None,'TRANSITION_ID_REQUIRED')
    list_or_detail(bridge,root,ledger,store,a.transition_id)

if __name__=='__main__':
    try:main()
    except (Blocked,sqlite3.Error,OSError,ValueError,KeyError,TypeError,OverflowError) as e:
        print('EDGEGUARD_REVIEW_BLOCKED='+(str(e) if isinstance(e,Blocked) else type(e).__name__),file=sys.stderr)
        sys.exit(2)
