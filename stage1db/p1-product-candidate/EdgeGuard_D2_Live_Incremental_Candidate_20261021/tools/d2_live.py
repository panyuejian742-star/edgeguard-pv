#!/usr/bin/env python3
"""EdgeGuard D2-Live incremental SHADOW adapter (controlled single-tick only).

Reuses SHA-pinned D2-R decide() and evidence boundary. Does not launch Gateway,
write source SQLite, publish MQTT, manipulate devices, or use injection ground truth.
Continuous running and live Gateway attachment are NOT enabled in this candidate.
"""
from __future__ import annotations
import argparse
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import sys
import time

D2_REL='stage1db/p1-product-candidate/EdgeGuard_D2_Shadow_Replay_Candidate_20261021/tools/d2_shadow.py'
D2_SHA='ca593633e39e4f3e0a70a479ff7a109e7ebad8dcdd2c1f01b6da257f4370a0ed'
FROZEN_LEDGER_REL='stage1db/p1-product-candidate/EdgeGuard_D2_Shadow_E202A_E202B_20261021/d2_shadow_ledger.sqlite3'
FROZEN_LEDGER_SHA='74e87477b72ec817df305df6de1376ded79b3705e407ad001365c4f8162d966c'
SOURCE_REL='stage1db/edgeguard-v1_9/runs'
OUT_REL='stage1db/p1-product-candidate'
SCHEMA='edgeguard.d2live.incremental_shadow.v1'
APPROVAL_SCHEMA='edgeguard.d2live.shadow_only_human_approval.v1'
APPROVAL_NAME='D2LIVE_SHADOW_APPROVAL.json'
MAX_FILE=64*1024*1024
MAX_LINES_PER_TICK=3000
MAX_JOURNAL_PER_TICK=3000
MAX_SKEW_MS=10000
MAX_LINE=16384

class Blocked(Exception):pass

def need(x,msg):
    if not x: raise Blocked(msg)

def digest(b):return hashlib.sha256(b).hexdigest()

def serial(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()

def read_stable(p,maximum,expected=None):
    need(p.is_file() and not p.is_symlink(),'MISSING_OR_SYMLINK_'+p.name)
    st=p.stat();need(st.st_size<=maximum,'OVERSIZE_'+p.name)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        fst=os.fstat(fd);need((st.st_dev,st.st_ino)==(fst.st_dev,fst.st_ino),'SOURCE_RACE')
        with os.fdopen(fd,'rb',closefd=False) as f:raw=f.read(maximum+1)
        need(len(raw)<=maximum,'OVERSIZE_'+p.name)
    finally:os.close(fd)
    got=digest(raw)
    need(expected is None or got==expected,'SHA_MISMATCH_'+p.name)
    return raw,got

def load_d2(root):
    p=root/D2_REL
    read_stable(p,2*1024*1024,D2_SHA)
    spec=importlib.util.spec_from_file_location('edgeguard_d2_live_pinned',p)
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    return m

def path_guard(root,runarg,outarg=None):
    root=root.resolve(strict=True)
    need(root.is_dir() and not root.is_symlink(),'ROOT_INVALID')
    run=Path(runarg).absolute()
    need(run.is_dir() and not run.is_symlink(),'RUN_DIR_INVALID')
    need(run.resolve(strict=True)==run,'RUN_PATH_SYMLINK')
    base=(root/SOURCE_REL).resolve(strict=True)
    need(run.parent==base,'RUN_NOT_IN_DEDICATED_RUN_ROOT')
    need(run.name.startswith('demo_'),'RUN_DIR_NAME_UNEXPECTED')
    if outarg is None:return root,run,None
    out=Path(outarg).absolute();need(not out.is_symlink(),'OUTPUT_SYMLINK')
    parent=(root/OUT_REL).resolve(strict=True)
    need(out.parent.resolve(strict=True)==parent,'OUTPUT_OUTSIDE_CANDIDATE_AREA')
    need(not out.is_relative_to(base),'OUTPUT_OVERLAPS_FROZEN_RUNS')
    return root,run,out

def fingerprint(root,run):
    m=load_d2(root)
    read_stable(root/FROZEN_LEDGER_REL,64*1024*1024,FROZEN_LEDGER_SHA)
    for relative,expected in m.PINNED_COMPONENTS.items():
        read_stable(root/relative,MAX_FILE,expected)
    return m

def paths(run):
    fc=run/'fc03_gateway_events.jsonl';db=run/'alarm_journal.sqlite3'
    for p in (fc,db):
        need(p.is_file() and not p.is_symlink(),'SOURCE_MISSING_'+p.name)
    need(fc.stat().st_size<=MAX_FILE and db.stat().st_size<=MAX_FILE,'SOURCE_OVERSIZE')
    return fc,db

def db_header(db):
    # A WAL read-only connection may create the -shm sidecar on some SQLite builds.
    # Refuse unless it ALREADY exists. Do not silently touch source directory.
    fd=os.open(db,os.O_RDONLY|os.O_NOFOLLOW)
    try: header=os.read(fd,100)
    finally:os.close(fd)
    need(header.startswith(b'SQLite format 3\x00'),'SOURCE_SQLITE_BAD_HEADER')
    wal_mode=header[18:20]==b'\x02\x02'
    has_wal=Path(str(db)+'-wal').exists()
    if wal_mode or has_wal:
        need(Path(str(db)+'-shm').exists(),'WAL_SHM_MISSING_READ_ONLY_BLOCK')
    con=sqlite3.connect(db.as_uri()+'?mode=ro',uri=True,timeout=2)
    try:
        con.execute('PRAGMA query_only=ON')
        need(con.execute('PRAGMA integrity_check').fetchone()[0]=='ok','SOURCE_SQLITE_INTEGRITY')
        cols={r[1] for r in con.execute('PRAGMA table_info(journal)')}
        need({'id','device','event','at_ms'}<=cols,'JOURNAL_SCHEMA_MISMATCH')
        return con.execute('PRAGMA journal_mode').fetchone()[0]
    finally:con.close()

def prefix_sha(path,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    h=hashlib.sha256()
    try:
        with os.fdopen(fd,'rb',closefd=False) as f:
            left=limit
            while left:
                chunk=f.read(min(65536,left));need(chunk,'FC03_SOURCE_TRUNCATED')
                h.update(chunk);left-=len(chunk)
    finally:os.close(fd)
    return h.hexdigest()

def scan_fc03(path,offset,runid,devs,now_ms):
    # Scan bounded snapshot. Hold unterminated final line: never lose partial bytes.
    st=path.stat();need(st.st_size<=MAX_FILE,'FC03_MAX_FILE')
    need(offset<=st.st_size,'FC03_TRUNCATED')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    events=[];new_offset=offset
    try:
        stat=os.fstat(fd);need((stat.st_dev,stat.st_ino)==(st.st_dev,st.st_ino),'FC03_IDENTITY_RACE')
        os.lseek(fd,offset,os.SEEK_SET)
        remain=min(st.st_size-offset,MAX_FILE)
        buf=b'';pos=offset
        while remain and len(events)<MAX_LINES_PER_TICK:
            chunk=os.read(fd,min(remain,65536));need(chunk,'FC03_SHORT_READ')
            remain-=len(chunk);buf+=chunk
            while b'\n' in buf and len(events)<MAX_LINES_PER_TICK:
                index=buf.index(b'\n')
                line=buf[:index+1];buf=buf[index+1:]
                need(1<len(line)<=MAX_LINE,'FC03_LINE_INVALID')
                try:r=json.loads(line)
                except (UnicodeError,ValueError) as ex:raise Blocked('FC03_INVALID_JSON') from ex
                need(type(r) is dict and r.get('source')=='GATEWAY_SLAVE_READ'
                     and r.get('schema_version')==1,'FC03_SCHEMA_INVALID')
                dev=r.get('device');need(dev in devs,'FC03_UNKNOWN_DEVICE')
                need(r.get('function_code') in (3,'3',None),'FC03_FUNCTION_NOT_3')
                ms=r.get('wall_ms');need(type(ms) is int and ms>0,'FC03_TIMESTAMP_INVALID')
                need(ms<=now_ms+MAX_SKEW_MS,'FC03_TIMESTAMP_IN_FUTURE')
                outcome=r.get('outcome');need(outcome in devs._outcomes,'FC03_OUTCOME_INVALID')
                rawhash=digest(line)
                identifier=digest(serial((runid,'FC03',pos,dev,rawhash)))
                events.append({'device':dev,'at_ms':ms,'source':'FC03','loc':pos,
                               'outcome':outcome,'event':None,'evidence_id':identifier,
                               'source_hash':rawhash,'source_ref':'fc03_gateway_events.jsonl#byte='+str(pos)})
                pos+=len(line);new_offset=pos
            need(len(buf)<=MAX_LINE or b'\n' in buf,'FC03_PARTIAL_LINE_OVERSIZE')
    finally:os.close(fd)
    return events,new_offset,st

class AllowedDevices(tuple):
    # Carries outcomes without changing the original D2 source parser or classifier.
    def __new__(cls,d2):
        obj=super().__new__(cls,d2.DEVICES)
        obj._outcomes=d2.OUTCOMES
        return obj

def scan_journal(path,last_id,runid,devs,now_ms):
    # Read-only snapshot, no source DB write connection. Never consult device_watch final state.
    con=sqlite3.connect(path.as_uri()+'?mode=ro',uri=True,timeout=2)
    events=[]
    try:
        con.execute('PRAGMA query_only=ON')
        rows=con.execute('SELECT id,device,event,at_ms FROM journal WHERE id>? ORDER BY id LIMIT ?',
                         (last_id,MAX_JOURNAL_PER_TICK)).fetchall()
        for pk,device,event,ms in rows:
            need(type(pk) is int and pk>last_id,'JOURNAL_ID_INVALID')
            need(device in devs,'JOURNAL_UNKNOWN_DEVICE')
            need(event in ('DATA_STALE_RAISED','DATA_STALE_CLEARED',
                'DEVICE_FAULT_RAISED','DEVICE_FAULT_UPDATED','DEVICE_FAULT_CLEARED'),
                'JOURNAL_EVENT_INVALID')
            need(type(ms) is int and ms>0 and ms<=now_ms+MAX_SKEW_MS,
                'JOURNAL_TIME_INVALID')
            h=digest(serial((pk,device,event,ms)))
            eid=digest(serial((runid,'JOURNAL',pk,device,h)))
            events.append({'device':device,'at_ms':ms,'source':'JOURNAL','loc':pk,
                 'outcome':None,'event':event,'evidence_id':eid,'source_hash':h,
                 'source_ref':'alarm_journal.sqlite3#journal.id='+str(pk)})
    finally:con.close()
    return events,(events[-1]['loc'] if events else last_id)

DDL='''
CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
CREATE TABLE cursor (id INTEGER PRIMARY KEY CHECK(id=1),fc03_offset INTEGER NOT NULL,
 fc03_prefix_sha TEXT NOT NULL, fc03_dev INTEGER NOT NULL,fc03_ino INTEGER NOT NULL,
 journal_id INTEGER NOT NULL, journal_prefix_sha TEXT NOT NULL);
CREATE TABLE pending(evidence_id TEXT PRIMARY KEY,device TEXT NOT NULL,at_ms INT NOT NULL,
 layer TEXT NOT NULL,observation TEXT NOT NULL,source_ref TEXT NOT NULL,source_hash TEXT NOT NULL,
 loc INTEGER NOT NULL);
CREATE TABLE observation(evidence_id TEXT PRIMARY KEY,device TEXT NOT NULL,at_ms INTEGER NOT NULL,
 layer TEXT NOT NULL,observation TEXT NOT NULL,source_ref TEXT NOT NULL,
 source_hash TEXT NOT NULL,late INTEGER NOT NULL CHECK(late IN (0,1)));
CREATE TABLE state(device TEXT PRIMARY KEY,verdict TEXT NOT NULL,stale INTEGER,
 stale_raised_ms INTEGER,last_read_success_ms INTEGER,last_read_failure_ms INTEGER,
 last_watch_clear_ms INTEGER,updated_ms INTEGER NOT NULL);
CREATE TABLE transition (id INTEGER PRIMARY KEY,device TEXT NOT NULL,at_ms INTEGER NOT NULL,
 old_verdict TEXT NOT NULL,new_verdict TEXT NOT NULL,trigger_evidence_id TEXT NOT NULL,
 evidence_refs_json TEXT NOT NULL);
CREATE INDEX pending_ts ON pending(at_ms,layer,loc);
CREATE INDEX observation_device_ts ON observation(device,at_ms);
'''

def file_identity(p):
    st=p.stat();return st.st_dev,st.st_ino

def init_ledger(path,run,m,fc):
    need(not path.exists() and not path.is_symlink(),'LEDGER_ALREADY_EXISTS')
    con=sqlite3.connect(path,timeout=5,isolation_level=None)
    try:
        con.execute('PRAGMA journal_mode=DELETE')
        con.execute('BEGIN IMMEDIATE')
        for command in DDL.split(';'):
            if command.strip():con.execute(command)
        con.executemany('INSERT INTO meta VALUES(?,?)',(
            ('schema',SCHEMA),('run',str(run)),('pinned_d2_sha256',D2_SHA),
            ('frozen_ledger_sha256',FROZEN_LEDGER_SHA)))
        dev,ino=file_identity(fc)
        con.execute('INSERT INTO cursor VALUES(1,?,?,?,?,?,?)',
                    (0,digest(b''),dev,ino,0,digest(b'')))
        for device in m.DEVICES:
            con.execute('INSERT INTO state VALUES(?,?,?,?,?,?,?,?)',
                        (device,'INSUFFICIENT_ACTIVE_EVIDENCE',None,None,None,None,None,0))
        con.execute('COMMIT')
    except BaseException:
        if con.in_transaction:con.execute('ROLLBACK')
        raise
    finally:con.close()

def journal_history_digest(db,limit):
    # Full incremental-prefix verification: avoids silently accepting edited committed rows.
    con=sqlite3.connect(db.as_uri()+'?mode=ro',uri=True,timeout=2)
    h=hashlib.sha256()
    try:
        con.execute('PRAGMA query_only=ON')
        for row in con.execute('SELECT id,device,event,at_ms FROM journal WHERE id<=? ORDER BY id',(limit,)):
            h.update(serial(row)+b'\n')
    finally:con.close()
    return h.hexdigest()

def get_state(con,device):
    return con.execute('''SELECT ? AS case_id,device,verdict,stale,stale_raised_ms,
          last_read_success_ms,last_read_failure_ms,last_watch_clear_ms,updated_ms
          FROM state WHERE device=?''',('LIVE',device)).fetchone()

def commit_tick(con,run,fc,db,m,events,new_offset,new_jid,now_ms,holdback_ms):
    old=con.execute('SELECT fc03_offset,fc03_prefix_sha,fc03_dev,fc03_ino,journal_id,journal_prefix_sha FROM cursor WHERE id=1').fetchone()
    need(old is not None,'CURSOR_MISSING')
    cur_offset,oldprefix,dev,ino,last_id,old_jhash=old
    need(file_identity(fc)==(dev,ino),'FC03_ROTATED_OR_REPLACED')
    need(prefix_sha(fc,cur_offset)==oldprefix,'FC03_COMMITTED_PREFIX_CHANGED')
    need(journal_history_digest(db,last_id)==old_jhash,'JOURNAL_COMMITTED_PREFIX_CHANGED')
    need(new_offset>=cur_offset and new_jid>=last_id,'CURSOR_REGRESSION')
    con.execute('BEGIN IMMEDIATE')
    try:
        # All ledger updates and both source cursors commit together.
        for ev in events:
            con.execute('''INSERT INTO pending(evidence_id,device,at_ms,layer,observation,
               source_ref,source_hash,loc) VALUES(?,?,?,?,?,?,?,?)''',
               (ev['evidence_id'],ev['device'],ev['at_ms'],ev['source'],
                ev['outcome'] if ev['source']=='FC03' else ev['event'],
                ev['source_ref'],ev['source_hash'],ev['loc']))
        con.execute('UPDATE cursor SET fc03_offset=?,fc03_prefix_sha=?,journal_id=?,journal_prefix_sha=? WHERE id=1',
                    (new_offset,prefix_sha(fc,new_offset),new_jid,journal_history_digest(db,new_jid)))
        pending=con.execute('''SELECT evidence_id,device,at_ms,layer,observation,source_ref,source_hash,loc
              FROM pending WHERE at_ms<=? ORDER BY at_ms,CASE WHEN layer='FC03' THEN 0 ELSE 1 END,loc,evidence_id''',
              (now_ms-holdback_ms,)).fetchall()
        count=0;late=0;trans=0
        for eid,device,at_ms,layer,obs,ref,source_hash,loc in pending:
            state=get_state(con,device)
            need(state is not None,'MISSING_DEVICE_STATE')
            is_late=int(at_ms<state[-1])
            con.execute('''INSERT INTO observation VALUES(?,?,?,?,?,?,?,?)''',
                        (eid,device,at_ms,layer,obs,ref,source_hash,is_late))
            if is_late:late+=1
            else:
                ev={'device':device,'at_ms':at_ms,'source':layer,'loc':loc,
                    'outcome':obs if layer=='FC03' else None,
                    'event':obs if layer=='JOURNAL' else None,'evidence_id':eid}
                verdict,vals,refs=m.decide(state,ev)
                con.execute('''UPDATE state SET verdict=?,stale=?,stale_raised_ms=?,
                    last_read_success_ms=?,last_read_failure_ms=?,last_watch_clear_ms=?,updated_ms=?
                    WHERE device=?''',(verdict,*vals,at_ms,device))
                if verdict!=state[2]:
                    if verdict=='GATEWAY_MODBUS_READ_FAILURE_ASSOCIATED_WITH_DATA_STALENESS':
                        bad=con.execute('''SELECT evidence_id FROM observation WHERE device=? AND late=0
                           AND layer='FC03' AND observation IN (?,?,?,?) AND at_ms BETWEEN ? AND ?
                           ORDER BY at_ms DESC LIMIT 1''',
                           (device,*sorted(m.BAD),max(1,(vals[1] or at_ms)-20000),at_ms)).fetchone()
                        stale=con.execute('''SELECT evidence_id FROM observation WHERE device=? AND late=0
                           AND layer='JOURNAL' AND observation='DATA_STALE_RAISED' AND at_ms<=?
                           ORDER BY at_ms DESC LIMIT 1''',(device,at_ms)).fetchone()
                        if bad:refs.append(bad[0])
                        if stale:refs.append(stale[0])
                    if verdict=='FC03_AND_VALID_DATA_RECOVERY_OBSERVED':
                        good=con.execute('''SELECT evidence_id FROM observation WHERE device=? AND late=0
                           AND layer='FC03' AND observation=? AND at_ms BETWEEN ? AND ?
                           ORDER BY at_ms DESC LIMIT 1''',(device,m.GOOD,vals[1] or 1,at_ms)).fetchone()
                        cleared=con.execute('''SELECT evidence_id FROM observation WHERE device=? AND late=0
                           AND layer='JOURNAL' AND observation='DATA_STALE_CLEARED' AND at_ms<=?
                           ORDER BY at_ms DESC LIMIT 1''',(device,at_ms)).fetchone()
                        if good:refs.append(good[0])
                        if cleared:refs.append(cleared[0])
                    refs=list(dict.fromkeys(refs))
                    need(verdict not in ('GATEWAY_MODBUS_READ_FAILURE_ASSOCIATED_WITH_DATA_STALENESS',
                      'FC03_AND_VALID_DATA_RECOVERY_OBSERVED') or len(refs)>=2,
                      'TRANSITION_CROSS_LAYER_EVIDENCE_MISSING')
                    con.execute('''INSERT INTO transition(device,at_ms,old_verdict,new_verdict,trigger_evidence_id,evidence_refs_json)
                        VALUES (?,?,?,?,?,?)''',(device,at_ms,state[2],verdict,eid,json.dumps(refs)))
                    trans+=1
            con.execute('DELETE FROM pending WHERE evidence_id=?',(eid,))
            count+=1
        con.execute('COMMIT')
        return {'ingested':len(events),'processed':count,'late_quarantined':late,
                'transitions':trans,'pending':con.execute('SELECT COUNT(*) FROM pending').fetchone()[0]}
    except BaseException:
        if con.in_transaction:con.execute('ROLLBACK')
        raise

def tick(root,run,out,now_ms,holdback_ms,create=False):
    m=fingerprint(root,run)
    fc,db=paths(run)
    db_header(db)
    if create:
        need(not out.exists() and not out.is_symlink(),'OUTPUT_ALREADY_EXISTS')
        out.mkdir(mode=0o700)
        init_ledger(out/'d2_live_ledger.sqlite3',run,m,fc)
    need(out.is_dir() and not out.is_symlink(),'OUTPUT_MISSING')
    ledger=out/'d2_live_ledger.sqlite3'
    need(ledger.is_file() and not ledger.is_symlink(),'LEDGER_MISSING')
    # Advisory lock is on standalone sidecar ledger only. No Gateway locks touched.
    fd=os.open(ledger,os.O_RDWR|os.O_NOFOLLOW)
    try:
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError as ex:raise Blocked('SHADOW_ALREADY_RUNNING') from ex
        con=sqlite3.connect(ledger,isolation_level=None,timeout=3)
        try:
            con.execute('PRAGMA foreign_keys=ON')
            need(con.execute('PRAGMA integrity_check').fetchone()[0]=='ok','LEDGER_INTEGRITY')
            meta=dict(con.execute('SELECT key,value FROM meta'))
            need(meta.get('schema')==SCHEMA and meta.get('run')==str(run)
                 and meta.get('pinned_d2_sha256')==D2_SHA
                 and meta.get('frozen_ledger_sha256')==FROZEN_LEDGER_SHA,'META_CHANGED')
            off,ph,dev,ino,jid,jph=con.execute('''SELECT fc03_offset,fc03_prefix_sha,fc03_dev,fc03_ino,journal_id,journal_prefix_sha FROM cursor WHERE id=1''').fetchone()
            need(file_identity(fc)==(dev,ino),'FC03_ROTATED_OR_REPLACED')
            need(prefix_sha(fc,off)==ph,'FC03_COMMITTED_PREFIX_CHANGED')
            need(journal_history_digest(db,jid)==jph,'JOURNAL_COMMITTED_PREFIX_CHANGED')
            devices=AllowedDevices(m)
            fresh,offset,_=scan_fc03(fc,off,run.name,devices,now_ms)
            journal,jlast=scan_journal(db,jid,run.name,devices,now_ms)
            report=commit_tick(con,run,fc,db,m,fresh+journal,offset,jlast,now_ms,holdback_ms)
            curs=con.execute('SELECT fc03_offset,journal_id FROM cursor WHERE id=1').fetchone()
            print('D2LIVE_FC03_OFFSET='+str(curs[0]))
            print('D2LIVE_JOURNAL_ID='+str(curs[1]))
            for dev,verdict in con.execute('SELECT device,verdict FROM state ORDER BY device'):
                print('D2LIVE_'+('A' if dev==m.A else 'B')+'_VERDICT='+verdict)
            for k,v in report.items():print('D2LIVE_'+k.upper()+'='+str(v))
            print('D2LIVE_TICK=PASS_INCREMENTAL_SHADOW')
            print('GATEWAY_STARTED=NO; NETWORK_CALLS=0; SOURCE_WRITES=0; MQTT_SEND=0')
            return report
        finally:con.close()
    finally:os.close(fd)

def require_approval(root,run,out,holdback):
    # Deployment requires separate user consent. No approval is included in the package.
    approval=root/OUT_REL/APPROVAL_NAME
    raw,_=read_stable(approval,4096)
    try:doc=json.loads(raw)
    except ValueError as e:raise Blocked('APPROVAL_INVALID_JSON') from e
    expected={'schema':APPROVAL_SCHEMA,'approved':True,'run_dir':str(run),
              'output_dir':str(out),'holdback_ms':holdback,
              'scope':'READ_ONLY_FC03_AND_JOURNAL_SHADOW_LEDGER_ONLY_NO_GATEWAY_NO_MQTT'}
    need(type(doc) is dict and doc==expected,'APPROVAL_SCOPE_MISMATCH')
    return digest(raw)

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('command',choices=('preflight','once-create','once-resume'))
    ap.add_argument('--root',required=True)
    ap.add_argument('--run-dir',required=True)
    ap.add_argument('--output')
    ap.add_argument('--holdback-ms',type=int,default=3000)
    ap.add_argument('--offline-as-of-ms',type=int,help='Only for immutable synthetic fixture tests; not permitted via CLI')
    args=ap.parse_args()
    need(args.offline_as_of_ms is None,'CLI_CLOCK_OVERRIDE_FORBIDDEN')
    need(0<=args.holdback_ms<=30000,'HOLDBACK_OUT_OF_RANGE')
    root,run,out=path_guard(Path(args.root),args.run_dir,args.output)
    m=fingerprint(root,run)
    fc,db=paths(run)
    mode=db_header(db)
    print('D2LIVE_D2_RULE_ENGINE=PINNED_SHA256_'+D2_SHA)
    print('D2LIVE_D2_FROZEN_LEDGER=PASS_SHA256')
    print('D2LIVE_SOURCE_JOURNAL_MODE='+mode)
    print('D2LIVE_FC03_BYTES='+str(fc.stat().st_size))
    if args.command=='preflight':
        need(out is None,'PREFLIGHT_CANNOT_HAVE_OUTPUT')
        print('D2LIVE_PREFLIGHT=PASS_READONLY')
        print('SOURCE_WRITES=0; NETWORK_CALLS=0; GATEWAY_STARTED=NO')
        return
    need(out is not None,'OUTPUT_REQUIRED')
    print('D2LIVE_APPROVAL_SHA256='+require_approval(root,run,out,args.holdback_ms))
    tick(root,run,out,int(time.time()*1000),args.holdback_ms,
         create=args.command=='once-create')

if __name__=='__main__':
    try:main()
    except (Blocked,OSError,sqlite3.Error,ValueError,TypeError) as e:
        print('D2LIVE_BLOCKED='+str(e),file=sys.stderr)
        sys.exit(2)
