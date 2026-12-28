#!/usr/bin/env python3
"""EdgeGuard D2: two-device immutable evidence timeline replay / Shadow prototype.

D2-R only: replay historical FC03 + SQLite journal into an isolated durable state DB.
No Gateway, MQTT, TCP, platform queries, journal mutation or injection truth reads.
Do NOT market as online autonomous monitoring; that remains D2-live.
"""
from __future__ import annotations
import argparse
import fcntl
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys

A='edgeguard-demo-inverter'
B='edgeguard-demo-inverter-B'
DEVICES=(A,B)
GOOD='FC03_RESPONSE_WITH_REGISTERS'
BAD=frozenset(('ASYNC_TIMEOUT','READ_EXCEPTION','NO_RESPONSE','MODBUS_EXCEPTION_RESPONSE'))
OUTCOMES=BAD|{GOOD,'OTHER_RESPONSE','UNCLASSIFIED_RESPONSE'}
EVENTS=frozenset(('DATA_STALE_RAISED','DATA_STALE_CLEARED','DEVICE_FAULT_RAISED','DEVICE_FAULT_UPDATED','DEVICE_FAULT_CLEARED'))
ROOT_REL='stage1db/edgeguard-v1_9/runs'
RUNS={
'E2E02A':('demo_rnbdxwok','e2e02a_real_tbce_result.json','1a00956c5f346ea9e047b9868bcca2563307f4dd0f149aea16be3751880c5b02',None,'PASS'),
'E2E02B':('demo_vu1y454f','e2e02b_real_tbce_result.json','85c3393eaf612599302d9d4b829fbb5ef85e77725206412a54b7fbbfe0612bd9','664499972c40f5c8eac9a2cb9610911b7dbbd7fdb6683764f5a59244a484d707','BLOCKED')}
E2E01_REL=ROOT_REL+'/demo_44al_w5g/e2e01_real_tbce_result.json'
E2E01_SHA='d897dc9b318a090613d759e1453f1bda59a80dc5c08bf70168b2244a6e6c2190'
SCHEMA='edgeguard.d2.shadow_historical_replay.v1'
MAX_PROBE=64*1024*1024
MAX_DB=64*1024*1024
PINNED_COMPONENTS={
 'stage1db/online-crosslayer-tools/edgeguard_online_crosslayer.py':'df5b84bb38f3cefb8106ea6956478de24d1f5c18401f82f6c717928bfb326206',
 'stage1db/online-crosslayer-tools/edgeguard_fc03_probe.py':'33f778ab12703bbfbcf7edb082d30296b948280bf9abc05621e101bfcee6fa3c',
}

class Blocked(Exception):pass

def need(ok,msg):
    if not ok: raise Blocked(str(msg))

def sha(raw):return hashlib.sha256(raw).hexdigest()

def encode(obj):return (json.dumps(obj,ensure_ascii=False,sort_keys=True,indent=2)+'\n').encode()

def safe_file(root,relative,maxbytes,expected=None):
    need(root.is_dir() and not root.is_symlink(),'ROOT_UNSAFE')
    p=root
    for part in Path(relative).parts:
        need(part not in ('','.', '..'),'REL_PATH_INVALID')
        p=p/part
        need(not p.is_symlink(),'SYMLINK_IN_SOURCE_'+relative)
    need(p.is_file(),'MISSING_'+relative)
    need(p.stat().st_size<=maxbytes,'OVERSIZE_'+relative)
    raw=p.read_bytes()
    value=sha(raw)
    need(expected is None or value==expected,'SOURCE_HASH_MISMATCH_'+relative)
    return p,raw,value

def fc03_records(raw,case,rel,h):
    need(not raw or raw.endswith(b'\n'),'TRUNCATED_JSONL_'+case)
    records=[]; counts={dev:Counter() for dev in DEVICES}
    pos=0
    for linenum,line in enumerate(raw.splitlines(keepends=True),1):
        offset=pos;pos+=len(line)
        need(len(line)<=16384 and line.strip(), 'EVENT_LENGTH_'+case+'_'+str(linenum))
        try:r=json.loads(line)
        except (ValueError,UnicodeError) as ex:raise Blocked('EVENT_JSON_'+case+'_'+str(linenum)) from ex
        need(type(r) is dict,'EVENT_ROW_'+case)
        need(r.get('source')=='GATEWAY_SLAVE_READ' and r.get('schema_version')==1,'FC03_SOURCE_SCHEMA_'+case)
        dev=r.get('device');need(dev in DEVICES,'UNKNOWN_DEVICE_'+case)
        fc=r.get('function_code');need(fc in (3,'3',None),'FC03_FUNCTION_CODE_'+case)
        stamp=r.get('wall_ms');need(type(stamp) is int and stamp>0,'FC03_TIMESTAMP_'+case)
        outcome=r.get('outcome');need(outcome in OUTCOMES,'UNKNOWN_FC03_OUTCOME_'+case)
        counts[dev][outcome]+=1
        eid=sha((case+'|'+h+'|'+str(offset)+'|'+str(len(line))+'|'+dev).encode())
        records.append({'case':case,'device':dev,'at_ms':stamp,'source':'FC03','loc':offset,
                        'evidence_id':eid,'ref':rel+'#byte='+str(offset),
                        'outcome':outcome,'event':None,'source_sha':h})
    return records,counts

def journal_records(path,case,rel,db_sha):
    # Frozen SQLite only. immutable=1 suppresses -shm creation and filesystem changes;
    # WAL sidecars would be ignored, so stop rather than return potentially stale data.
    for suffix in ('-wal','-shm'):
        need(not Path(str(path)+suffix).exists(),'SOURCE_SQLITE_SIDECAR_PRESENT_'+case+suffix)
    conn=sqlite3.connect(path.as_uri()+'?mode=ro&immutable=1',uri=True,timeout=3)
    try:
        conn.execute('PRAGMA query_only=ON')
        tables={r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        need({'journal','device_watch','device_fault_state'} <= tables,'JOURNAL_TABLES_MISSING_'+case)
        cols={r[1] for r in conn.execute('PRAGMA table_info(journal)')}
        need({'id','device','event','at_ms','last_good_ms','age_ms','details_json'}<=cols,'JOURNAL_COLS_MISSING_'+case)
        rows=conn.execute('SELECT id,device,event,at_ms FROM journal ORDER BY id').fetchall()
    finally:conn.close()
    seen=set();recs=[]
    for row_id,dev,event,ms in rows:
        need(type(row_id) is int and row_id>0 and row_id not in seen,'JOURNAL_ID_INVALID_'+case)
        seen.add(row_id)
        need(dev in DEVICES,'JOURNAL_DEVICE_INVALID_'+case)
        need(event in EVENTS,'JOURNAL_EVENT_UNKNOWN_'+case)
        need(type(ms) is int and ms>0,'JOURNAL_TIMESTAMP_INVALID_'+case)
        evidence=sha((case+'|'+db_sha+'|journal.id='+str(row_id)+'|'+dev).encode())
        recs.append({'case':case,'device':dev,'at_ms':ms,'source':'JOURNAL','loc':row_id,
                     'evidence_id':evidence,'ref':rel+'#journal.id='+str(row_id),
                     'outcome':None,'event':event,'source_sha':db_sha})
    return recs

def read_one(root,case):
    run,audit,expected,probe_expected,hist=RUNS[case]
    prefix=ROOT_REL+'/'+run+'/'
    # Only raw hash verification of audit; absolutely NEVER parse ground_truth,
    # result, criteria or harness checkpoint windows for inference.
    safe_file(root,prefix+audit,2*1024*1024,expected)
    evrel=prefix+'fc03_gateway_events.jsonl'
    _,raw,p_sha=safe_file(root,evrel,MAX_PROBE,probe_expected)
    frecs,counts=fc03_records(raw,case,evrel,p_sha)
    dbrel=prefix+'alarm_journal.sqlite3'
    db,_,dbsha=safe_file(root,dbrel,MAX_DB)
    jrecs=journal_records(db,case,dbrel,dbsha)
    all_recs=sorted(frecs+jrecs,key=lambda x:(x['at_ms'],0 if x['source']=='FC03' else 1,x['loc']))
    needs={
      'audit':expected,'fc03':p_sha,'journal_db':dbsha,
      'fc03_count':len(frecs),'journal_count':len(jrecs),
      'probe_histogram':{d:dict(sorted(counts[d].items())) for d in DEVICES}}
    need(len({r['evidence_id'] for r in all_recs})==len(all_recs),'EVIDENCE_ID_COLLISION_'+case)
    return all_recs,needs

def inspect_sources(root):
    safe_file(root,E2E01_REL,2*1024*1024,E2E01_SHA)
    for rel,expected in PINNED_COMPONENTS.items():
        safe_file(root,rel,MAX_PROBE,expected)
    items={};meta={}
    for case in ('E2E02A','E2E02B'):
        items[case],meta[case]=read_one(root,case)
    return items,meta

SCHEMA_SQL='''
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE cursor (case_id TEXT PRIMARY KEY, idx INTEGER NOT NULL, total INTEGER NOT NULL,
                    last_fc03_offset INTEGER, last_journal_id INTEGER);
CREATE TABLE observation (
 case_id TEXT NOT NULL, idx INTEGER NOT NULL, device TEXT NOT NULL, at_ms INTEGER NOT NULL,
 layer TEXT NOT NULL, observation TEXT NOT NULL, evidence_id TEXT NOT NULL UNIQUE,
 source_ref TEXT NOT NULL, source_sha256 TEXT NOT NULL,
 PRIMARY KEY (case_id,idx));
CREATE TABLE state (
 case_id TEXT NOT NULL, device TEXT NOT NULL, verdict TEXT NOT NULL,
 stale INTEGER, stale_raised_ms INTEGER, last_read_success_ms INTEGER,
 last_read_failure_ms INTEGER, last_watch_clear_ms INTEGER,
 updated_ms INTEGER NOT NULL, PRIMARY KEY(case_id,device));
CREATE TABLE transition (
 case_id TEXT NOT NULL, device TEXT NOT NULL, at_ms INTEGER NOT NULL,
 old_verdict TEXT NOT NULL, new_verdict TEXT NOT NULL,
 trigger_evidence_id TEXT NOT NULL, evidence_refs_json TEXT NOT NULL,
 FOREIGN KEY(trigger_evidence_id) REFERENCES observation(evidence_id));
CREATE INDEX transition_case_device ON transition(case_id,device,at_ms);
'''

def source_signature(meta):
    return sha(encode({'schema':SCHEMA,'e2e01':E2E01_SHA,'sources':meta}))

def initial_schema(db,sig,meta,rows):
    con=sqlite3.connect(db,isolation_level=None,timeout=5)
    try:
        con.execute('PRAGMA journal_mode=DELETE')
        con.execute('BEGIN IMMEDIATE')
        for statement in SCHEMA_SQL.strip().split(';'):
            if statement.strip():con.execute(statement)
        con.execute('INSERT INTO meta VALUES (?,?)',('schema',SCHEMA))
        con.execute('INSERT INTO meta VALUES (?,?)',('source_signature',sig))
        con.execute('INSERT INTO meta VALUES (?,?)',('source_manifest_json',encode(meta).decode()))
        for case in ('E2E02A','E2E02B'):
            con.execute('INSERT INTO cursor (case_id,idx,total) VALUES (?,?,?)',(case,0,len(rows[case])))
            for dev in DEVICES:
                con.execute('''INSERT INTO state (case_id,device,verdict,stale,stale_raised_ms,
                 last_read_success_ms,last_read_failure_ms,last_watch_clear_ms,updated_ms)
                 VALUES (?,?,?,?,?,?,?,?,?)''',(case,dev,'INSUFFICIENT_ACTIVE_EVIDENCE',None,None,None,None,None,0))
        con.execute('COMMIT')
    except BaseException:
        if con.in_transaction:con.execute('ROLLBACK')
        raise
    finally:con.close()

def decide(state,row):
    # Evaluate only observations with at_ms <= row.at_ms. Never read final device_watch.
    _,dev,old,stale,raised,last_good,last_bad,cleared,_=state
    now=row['at_ms']
    if row['source']=='FC03':
        if row['outcome']==GOOD:last_good=now
        if row['outcome'] in BAD:last_bad=now
    elif row['event']=='DATA_STALE_RAISED':
        stale=1;raised=now
    elif row['event']=='DATA_STALE_CLEARED':
        stale=0;cleared=now
    if stale==1:
        if (last_bad is not None and raised is not None
                and raised-20000<=last_bad<=now):
            verdict='GATEWAY_MODBUS_READ_FAILURE_ASSOCIATED_WITH_DATA_STALENESS'
        else:
            verdict='RECORDED_NO_VALID_DATA_CAUSE_UNDETERMINED'
    elif stale==0 and raised is not None and cleared is not None and cleared>=raised:
        if last_good is not None and last_good>=raised and last_good<=now:
            verdict='FC03_AND_VALID_DATA_RECOVERY_OBSERVED'
        else:verdict='WATCHDOG_CLEAR_FC03_RECOVERY_UNVERIFIED'
    elif row['source']=='FC03' and row['outcome'] in BAD:
        verdict='GATEWAY_MODBUS_READ_ERROR_OBSERVED'
    else:verdict='INSUFFICIENT_ACTIVE_EVIDENCE'
    references=[row['evidence_id']]
    return verdict,(stale,raised,last_good,last_bad,cleared),references

def replay_transaction(con,case,records,start,end):
    con.execute('BEGIN IMMEDIATE')
    try:
        for idx in range(start,end):
            row=records[idx];dev=row['device']
            old=con.execute('''SELECT case_id,device,verdict,stale,stale_raised_ms,
                     last_read_success_ms,last_read_failure_ms,last_watch_clear_ms,updated_ms
                     FROM state WHERE case_id=? AND device=?''',(case,dev)).fetchone()
            need(old is not None,'STATE_MISSING_'+case+'_'+dev)
            need(old[-1]<=row['at_ms'] or old[-1]==0,'EVENT_TIME_BACKWARDS_'+case)
            verdict,values,refs=decide(old,row)
            con.execute('''INSERT INTO observation
                (case_id,idx,device,at_ms,layer,observation,evidence_id,source_ref,source_sha256)
                VALUES (?,?,?,?,?,?,?,?,?)''',(case,idx,dev,row['at_ms'],row['source'],
                   row['outcome'] if row['source']=='FC03' else row['event'],
                   row['evidence_id'],row['ref'],row['source_sha']))
            con.execute('''UPDATE state SET verdict=?, stale=?,stale_raised_ms=?,
                last_read_success_ms=?,last_read_failure_ms=?,last_watch_clear_ms=?,updated_ms=?
                WHERE case_id=? AND device=?''',(verdict,*values,row['at_ms'],case,dev))
            if old[2]!=verdict:
                if verdict=='GATEWAY_MODBUS_READ_FAILURE_ASSOCIATED_WITH_DATA_STALENESS':
                    # Include independently observed FC03 error and Watchdog stale refs.
                    bad_event=con.execute('''SELECT evidence_id FROM observation WHERE case_id=?
                      AND device=? AND layer='FC03' AND observation IN (?,?,?,?)
                      AND at_ms BETWEEN ? AND ? ORDER BY at_ms DESC,idx DESC LIMIT 1''',
                      (case,dev,*sorted(BAD),max(1,(values[1] or row['at_ms'])-20000),row['at_ms'])).fetchone()
                    stale_event=con.execute('''SELECT evidence_id FROM observation WHERE case_id=?
                      AND device=? AND layer='JOURNAL' AND observation='DATA_STALE_RAISED'
                      AND at_ms<=? ORDER BY at_ms DESC,idx DESC LIMIT 1''',(case,dev,row['at_ms'])).fetchone()
                    if bad_event:refs.append(bad_event[0])
                    if stale_event:refs.append(stale_event[0])
                if verdict=='FC03_AND_VALID_DATA_RECOVERY_OBSERVED':
                    ok_event=con.execute('''SELECT evidence_id FROM observation WHERE case_id=?
                      AND device=? AND layer='FC03' AND observation=? AND at_ms>=? AND at_ms<=?
                      ORDER BY at_ms DESC,idx DESC LIMIT 1''',
                      (case,dev,GOOD,values[1] or 1,row['at_ms'])).fetchone()
                    cleared_event=con.execute('''SELECT evidence_id FROM observation WHERE case_id=?
                      AND device=? AND layer='JOURNAL' AND observation='DATA_STALE_CLEARED'
                      AND at_ms<=? ORDER BY at_ms DESC,idx DESC LIMIT 1''',(case,dev,row['at_ms'])).fetchone()
                    if ok_event:refs.append(ok_event[0])
                    if cleared_event:refs.append(cleared_event[0])
                refs=list(dict.fromkeys(refs))
                need((verdict not in ('FC03_AND_VALID_DATA_RECOVERY_OBSERVED',
                       'GATEWAY_MODBUS_READ_FAILURE_ASSOCIATED_WITH_DATA_STALENESS')) or len(refs)>=2,
                     'MISSING_ASSOCIATED_EVIDENCE')
                con.execute('''INSERT INTO transition
                    (case_id,device,at_ms,old_verdict,new_verdict,trigger_evidence_id,evidence_refs_json)
                    VALUES (?,?,?,?,?,?,?)''',(case,dev,row['at_ms'],old[2],verdict,row['evidence_id'],json.dumps(refs)))
        last_fc03=max((r['loc'] for r in records[:end] if r['source']=='FC03'),default=None)
        last_journal=max((r['loc'] for r in records[:end] if r['source']=='JOURNAL'),default=None)
        con.execute('UPDATE cursor SET idx=?,last_fc03_offset=?,last_journal_id=? WHERE case_id=?',
                    (end,last_fc03,last_journal,case))
        con.execute('COMMIT')
    except BaseException:
        if con.in_transaction:con.execute('ROLLBACK')
        raise

def replay(db,rows,meta,batch_size,limit):
    con=sqlite3.connect(db,timeout=5,isolation_level=None)
    try:
        con.execute('PRAGMA foreign_keys=ON')
        need(con.execute('PRAGMA integrity_check').fetchone()[0]=='ok','D2_LEDGER_INTEGRITY_FAIL')
        metadata=dict(con.execute('SELECT key,value FROM meta'))
        need(metadata.get('schema')==SCHEMA and metadata.get('source_signature')==source_signature(meta),'D2_SOURCE_SIGNATURE_CHANGED')
        for case in ('E2E02A','E2E02B'):
            idx,total=con.execute('SELECT idx,total FROM cursor WHERE case_id=?',(case,)).fetchone()
            need(total==len(rows[case]) and 0<=idx<=total,'D2_CURSOR_CHANGED_'+case)
            existing=con.execute('SELECT idx,evidence_id,device,at_ms,observation FROM observation WHERE case_id=? ORDER BY idx',(case,)).fetchall()
            need(len(existing)==idx,'D2_OBSERVATION_CURSOR_MISMATCH_'+case)
            for j,(record_idx,evidence_id,device,at_ms,observation) in enumerate(existing):
                expected=rows[case][j]
                need(record_idx==j and evidence_id==expected['evidence_id']
                     and device==expected['device'] and at_ms==expected['at_ms']
                     and observation==(expected['outcome'] if expected['source']=='FC03' else expected['event']),
                     'D2_OBSERVATION_SOURCE_DRIFT_'+case+'_'+str(j))
            end=min(total,idx+limit) if limit is not None else total
            while idx<end:
                next_idx=min(idx+batch_size,end)
                replay_transaction(con,case,rows[case],idx,next_idx)
                idx=next_idx
            print(f'D2_{case}_PROCESSED={idx}/{total}')
        for case,dev,verdict in con.execute('SELECT case_id,device,verdict FROM state ORDER BY case_id,device'):
            print(f'D2_{case}_{"A" if dev==A else "B"}_LAST_VERDICT={verdict}')
        observed=con.execute('SELECT COUNT(*) FROM observation').fetchone()[0]
        changes=con.execute('SELECT COUNT(*) FROM transition').fetchone()[0]
        print('D2_DURABLE_OBSERVATIONS='+str(observed))
        print('D2_DURABLE_TRANSITIONS='+str(changes))
    finally:con.close()

def safe_output(root,arg):
    dest=Path(arg).absolute()
    need(dest!=root and not dest.is_symlink(),'OUTPUT_INVALID')
    parent=dest.parent.resolve(strict=True)
    frozen=(root/ROOT_REL).resolve(strict=True)
    need(not parent.is_relative_to(frozen),'OUTPUT_INSIDE_FROZEN_RUNS')
    need(parent.is_dir(),'OUTPUT_PARENT_MISSING')
    need(not dest.is_relative_to(frozen),'OUTPUT_IN_FROZEN_RUNS')
    allowed=(root/'stage1db/p1-product-candidate').resolve(strict=True)
    need(parent==allowed,'OUTPUT_PARENT_OUTSIDE_CANDIDATE_AREA')
    return dest

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('command',choices=('preflight','replay','resume'))
    p.add_argument('--root',required=True)
    p.add_argument('--output',help='new independent output dir; replay creates, resume requires')
    p.add_argument('--batch-size',type=int,default=256)
    p.add_argument('--max-events-per-case',type=int)
    a=p.parse_args()
    need(1<=a.batch_size<=4096,'BATCH_SIZE_INVALID')
    need(a.max_events_per_case is None or 1<=a.max_events_per_case<=100000,'LIMIT_INVALID')
    root=Path(a.root).resolve(strict=True)
    rows,meta=inspect_sources(root)
    for case in ('E2E02A','E2E02B'):
        m=meta[case]
        print(f'D2_{case}_FC03_EVENTS={m["fc03_count"]}')
        print(f'D2_{case}_JOURNAL_EVENTS={m["journal_count"]}')
        print(f'D2_{case}_FC03_SHA256={m["fc03"]}')
        print(f'D2_{case}_JOURNAL_DB_SHA256={m["journal_db"]}')
    print('D2_SOURCE_SIGNATURE='+source_signature(meta))
    print('D2_GROUND_TRUTH=NOT_READ')
    print('D2_PHASE_WINDOWS=NOT_USED')
    if a.command=='preflight':
        need(a.output is None,'PREFLIGHT_MUST_NOT_WRITE')
        print('D2_PREFLIGHT=PASS_READONLY')
        print('GATEWAY_STARTED=NO; MQTT_SEND=0; UPSTREAM_WRITES=0')
        return
    need(a.output is not None,'OUTPUT_REQUIRED')
    out=safe_output(root,a.output)
    if a.command=='replay':
        need(not out.exists() and not out.is_symlink(),'OUTPUT_ALREADY_EXISTS')
        out.mkdir(mode=0o700)
        db=out/'d2_shadow_ledger.sqlite3'
        initial_schema(db,source_signature(meta),meta,rows)
    else:
        need(out.is_dir() and not out.is_symlink(),'RESUME_OUTPUT_NOT_FOUND')
        db=out/'d2_shadow_ledger.sqlite3'
        need(db.is_file() and not db.is_symlink(),'RESUME_DB_NOT_FOUND')
    lock=out/'.d2_runner.lock'
    if a.command=='replay':
        fd=os.open(lock,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    else:
        need(lock.is_file() and not lock.is_symlink(),'RESUME_LOCK_MISSING')
        fd=os.open(lock,os.O_RDWR|os.O_NOFOLLOW)
    try:
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError as ex:raise Blocked('ALREADY_RUNNING') from ex
        replay(db,rows,meta,a.batch_size,a.max_events_per_case)
    finally:
        os.close(fd)
    print('D2_OUTPUT='+str(out))
    print('D2_BUILD=PASS_OFFLINE_HISTORICAL_SHADOW')
    print('SOURCE_WRITES=0; NETWORK_CALLS=0; GATEWAY_STARTED=NO')

if __name__=='__main__':
    try:main()
    except (Blocked,sqlite3.Error,OSError,ValueError,TypeError) as exc:
        print('D2_BLOCKED='+str(exc),file=sys.stderr)
        sys.exit(2)
