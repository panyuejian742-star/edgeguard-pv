#!/usr/bin/env python3
"""Read-only presentation API for existing D2-Live SQLite + pinned historic D3.

Does NOT run the Unified one-shot orchestrator, D2 tick, MQTT, Gateway, or LLM.
Live mode means querying an *existing* D2 SQLite source on each request, not
starting or validating the availability of a continuously running producer.
"""
from __future__ import annotations
import argparse
from contextlib import closing
import hashlib
from http.server import HTTPServer
import json
from pathlib import Path
import re
import sqlite3
from urllib.parse import urlsplit
from edgeguard_d3_api import (Handler, ReadonlyAPI, load_snapshot, InvalidSnapshot,
                              RESULT_SHA256, SOURCE_LEDGER_SHA256)

DEVICE_A = 'edgeguard-demo-inverter'
DEVICE_B = 'edgeguard-demo-inverter-B'
DEVICES = {DEVICE_A, DEVICE_B}
HEX64 = re.compile(r'^[a-f0-9]{64}$')
MAX_DB_BYTES = 64 * 1024 * 1024
MAX_TRANSITIONS = 100
MAX_OBSERVATION_CHARS = 4096
REQUIRED_COLUMNS = {
    'state': {'device', 'verdict'},
    'transition': {'id','device','at_ms','old_verdict','new_verdict',
                   'trigger_evidence_id','evidence_refs_json'},
    'observation': {'evidence_id','device','at_ms','layer','observation','late'},
    'cursor': {'id','fc03_offset','journal_id'},
    'pending': set(),
}

class LedgerError(RuntimeError):
    pass

def ensure(check: bool, code: str):
    if not check: raise LedgerError(code)

def sha256_file(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for b in iter(lambda: f.read(128*1024),b''):h.update(b)
    return h.hexdigest()

def under_project(root: Path, path: Path):
    ensure(root.is_dir() and not root.is_symlink(),'PROJECT_ROOT_INVALID')
    root=root.resolve(strict=True)
    ensure(path.is_file() and not path.is_symlink(),'LEDGER_NOT_REGULAR_FILE')
    # No symlink anywhere in the relative path, including its parent dirs.
    abs_path=path.absolute()
    ensure(abs_path.is_relative_to(root),'LEDGER_OUTSIDE_PROJECT')
    cur=root
    for seg in abs_path.relative_to(root).parts:
        cur=cur/seg
        ensure(not cur.is_symlink(),'LEDGER_PATH_HAS_SYMLINK')
    return abs_path

class LedgerReader:
    def __init__(self, root: Path, ledger: Path, mode: str, expected_sha256: str|None,
                 show_observation: bool=False):
        ensure(mode in ('frozen','live'),'LEDGER_MODE_INVALID')
        self.path=under_project(root,ledger)
        self.mode=mode
        self.show_observation=show_observation
        self.expected_sha256=expected_sha256
        ensure(self.path.stat().st_size<=MAX_DB_BYTES, 'LEDGER_TOO_LARGE')
        if mode=='frozen':
            ensure(type(expected_sha256) is str and HEX64.fullmatch(expected_sha256),
                   'FROZEN_REQUIRES_EXACT_SHA256')
            ensure(all(not Path(str(self.path)+s).exists() for s in ('-wal','-shm','-journal')),
                   'FROZEN_HAS_SQLITE_SIDECARS')
            ensure(sha256_file(self.path)==expected_sha256,'FROZEN_LEDGER_SHA256_MISMATCH')
        else:
            ensure(expected_sha256 is None,'LIVE_MUST_NOT_CLAIM_PINNED_SOURCE')
            # If a live WAL exists, the corresponding SHM must already exist.
            # A read-only connection must not initialize a new WAL SHM file.
            if Path(str(self.path)+'-wal').exists():
                ensure(Path(str(self.path)+'-shm').exists(),'LIVE_WAL_WITHOUT_SHM_BLOCKED')
        self._stat=self.path.stat()
        with closing(self.connection()) as con:
            self.validate_schema(con)
            if mode=='frozen':
                ensure(con.execute('PRAGMA integrity_check').fetchone()[0]=='ok',
                       'FROZEN_LEDGER_INTEGRITY_ERROR')

    def connection(self):
        ensure(self.path.is_file() and not self.path.is_symlink(),'LEDGER_CHANGED_OR_SYMLINK')
        st=self.path.stat()
        ensure((st.st_dev,st.st_ino)==(self._stat.st_dev,self._stat.st_ino),'LEDGER_REPLACED')
        ensure(st.st_size<=MAX_DB_BYTES,'LEDGER_TOO_LARGE')
        if self.mode=='frozen':
            ensure((st.st_size,st.st_mtime_ns,st.st_ctime_ns)==
                   (self._stat.st_size,self._stat.st_mtime_ns,self._stat.st_ctime_ns),
                   'FROZEN_LEDGER_CHANGED_AFTER_START')
            ensure(all(not Path(str(self.path)+suffix).exists()
                       for suffix in ('-wal','-shm','-journal')),
                   'FROZEN_HAS_NEW_SQLITE_SIDECARS')
        # immutable=1 is only safe for an already frozen, writer-free ledger.
        uri=self.path.as_uri() + ('?mode=ro&immutable=1' if self.mode=='frozen' else '?mode=ro')
        con=sqlite3.connect(uri,uri=True,timeout=1)
        con.execute('PRAGMA query_only=ON')
        con.execute('PRAGMA busy_timeout=1000')
        return con

    @staticmethod
    def validate_schema(con):
        tables={row[0] for row in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        ensure(set(REQUIRED_COLUMNS).issubset(tables),'LEDGER_REQUIRED_TABLE_MISSING')
        for table,columns in REQUIRED_COLUMNS.items():
            actual={row[1] for row in con.execute(f'PRAGMA table_info({table})')}
            ensure(columns.issubset(actual),'LEDGER_COLUMN_MISSING_'+table.upper())

    def read(self, operation: str, device=None, evidence_id=None):
        # A single consistent SQLite read transaction per HTTP request.
        with closing(self.connection()) as con:
            try:
                con.execute('BEGIN')
                if operation=='status':
                    states=con.execute('SELECT device,verdict FROM state ORDER BY device').fetchall()
                    ensure(all(d in DEVICES for d,_ in states),'UNEXPECTED_DEVICE_IN_STATE')
                    ensure(len(set(d for d,_ in states))==len(states),'DUPLICATE_DEVICE_STATE')
                    cursor=con.execute('SELECT fc03_offset,journal_id FROM cursor WHERE id=1').fetchone()
                    ensure(cursor is not None,'CURSOR_MISSING')
                    pending=con.execute('SELECT COUNT(*) FROM pending').fetchone()[0]
                    return {'source_mode':self.mode.upper()+'_READONLY',
                            'source_temporal_scope': 'FROZEN' if self.mode=='frozen' else 'LIVE_SOURCE_ON_DEMAND',
                            'continuous_processing_confirmed':False,
                            'device_states':[{'device_id':d,'verdict':v} for d,v in states],
                            'cursor':{'fc03_offset':cursor[0],'journal_id':cursor[1]},
                            'pending':pending,
                            'd3_result_bound_to_this_ledger':(
                                self.mode=='frozen' and self.expected_sha256==SOURCE_LEDGER_SHA256)}
                if operation=='transitions':
                    ensure(device in DEVICES,'DEVICE_NOT_SUPPORTED')
                    rows=con.execute('SELECT id,at_ms,old_verdict,new_verdict,trigger_evidence_id,evidence_refs_json '
                                     'FROM transition WHERE device=? ORDER BY id DESC LIMIT ?',
                                     (device,MAX_TRANSITIONS+1)).fetchall()
                    truncated=len(rows)>MAX_TRANSITIONS
                    items=[]
                    for uid,at,old,new,trigger,raw in reversed(rows[:MAX_TRANSITIONS]):
                        refs=json.loads(raw)
                        ensure(type(refs) is list and all(type(x) is str and HEX64.fullmatch(x) for x in refs)
                               and type(trigger) is str and trigger in refs,'INVALID_TRANSITION_REFERENCES')
                        items.append({'transition_id':uid,'at_ms':at,'previous':old,'current':new,
                                      'trigger_evidence_id':trigger,'evidence_ids':refs})
                    return {'device_id':device,'source_mode':self.mode.upper()+'_READONLY',
                            'transitions':items,'returned_count':len(items),'truncated':truncated,
                            'order':'TRANSITION_ID_ASCENDING'}
                if operation=='evidence':
                    ensure(type(evidence_id) is str and HEX64.fullmatch(evidence_id),'EVIDENCE_ID_INVALID')
                    row=con.execute('SELECT device,at_ms,layer,observation,late FROM observation '
                                    'WHERE evidence_id=? LIMIT 2',(evidence_id,)).fetchall()
                    if not row: return None
                    ensure(len(row)==1,'EVIDENCE_ID_DUPLICATE')
                    dev,at,layer,obs,late=row[0]
                    ensure(dev in DEVICES and layer in ('FC03','JOURNAL'),'EVIDENCE_SOURCE_INVALID')
                    ensure(type(obs) is str,'OBSERVATION_FORMAT_INVALID')
                    result={'evidence_id':evidence_id,'device_id':dev,'at_ms':at,'layer':layer,
                            'late':bool(late),'reference_found_in_ledger':True,
                            'raw_observation_sha256':hashlib.sha256(obs.encode('utf-8')).hexdigest(),
                            'raw_observation_included':self.show_observation,
                            'evidence_id_content_digest_independently_verified':False,
                            'source_mode':self.mode.upper()+'_READONLY'}
                    if self.show_observation:
                        ensure(len(obs)<=MAX_OBSERVATION_CHARS,'OBSERVATION_TOO_LONG_TO_EXPOSE')
                        result['observation']=obs
                    return result
                if operation=='linkage':
                    return None
                raise LedgerError('UNKNOWN_OPERATION')
            except (sqlite3.Error,json.JSONDecodeError,TypeError,ValueError) as e:
                raise LedgerError('LEDGER_READ_INVALID') from e
            finally:
                con.execute('ROLLBACK')

    def linkage(self, d3_doc):
        refs=sorted({i for c in d3_doc['claims_verified_by_rules'] for i in c['evidence_ids']})
        with closing(self.connection()) as con:
            con.execute('BEGIN')
            try:
                found=[ref for ref in refs if con.execute('SELECT 1 FROM observation WHERE evidence_id=? LIMIT 1',(ref,)).fetchone()]
            finally:
                con.execute('ROLLBACK')
        pinned=self.mode=='frozen' and self.expected_sha256==SOURCE_LEDGER_SHA256
        return {'d3_source_ledger_sha256':SOURCE_LEDGER_SHA256,
                'configured_ledger_sha256_verified': self.expected_sha256 if self.mode=='frozen' else None,
                'source_ledger_identity_matches_d3':pinned,
                'referenced_count':len(refs),'references_found_count':len(found),
                'references_missing':[x for x in refs if x not in found],
                'linkage_result':('LEDGER_PIN_AND_ALL_REFERENCES_MATCH' if pinned and len(found)==len(refs)
                                  else 'NOT_FULLY_BOUND_TO_D3_SOURCE'),
                'semantic_ground_truth_verified':False}

class CombinedAPI:
    def __init__(self, historical:ReadonlyAPI, reader:LedgerReader):
        self.historical=historical
        self.reader=reader
    def respond(self,method,target):
        if method!='GET':return 405,{'error':{'code':'READ_ONLY'}}
        if len(target)>256 or any(c in target for c in ('%','\\','?','#')):
            return 400,{'error':{'code':'INVALID_REQUEST_PATH'}}
        path=urlsplit(target).path
        if path=='/healthz':
            try:
                state=self.reader.read('status')
            except (LedgerError,sqlite3.Error,OSError):
                return 503,{'status':'D2_SOURCE_UNAVAILABLE','d3_historical_status':'READY_HISTORICAL_ONLY'}
            return 200,{'status':'READY_HISTORICAL_D3_PLUS_D2_READONLY',
                        'ledger_mode':self.reader.mode,'device_count':len(state['device_states']),
                        'model_requests':0,'write_endpoints':False,
                        'live_gateway_or_shadow_engine_confirmed':False}
        if path=='/api/v1/unified/status':return self.guard('status')
        if path=='/api/v1/unified/devices':
            code,payload=self.guard('status')
            if code!=200:return code,payload
            return 200,{'devices':payload['device_states'],'source_mode':payload['source_mode'],
                        'continuous_processing_confirmed':False}
        if path=='/api/v1/unified/d3-linkage':
            try:return 200,self.reader.linkage(self.historical.snapshot)
            except (LedgerError,sqlite3.Error,OSError):
                return 503,{'error':{'code':'D2_LEDGER_UNAVAILABLE'}}
        prefix='/api/v1/unified/devices/'
        if path.startswith(prefix) and path.endswith('/transitions'):
            device=path[len(prefix):-len('/transitions')]
            if device not in DEVICES:return 404,{'error':{'code':'DEVICE_NOT_FOUND'}}
            return self.guard('transitions',device=device)
        prefix='/api/v1/unified/evidence/'
        if path.startswith(prefix):
            eid=path[len(prefix):]
            if not HEX64.fullmatch(eid):return 404,{'error':{'code':'EVIDENCE_NOT_FOUND'}}
            return self.guard('evidence',evidence_id=eid)
        # Historical D3 routes and their original evidence limitations stay unchanged.
        return self.historical.respond(method,target)
    def guard(self,operation,**kwargs):
        try:
            data=self.reader.read(operation,**kwargs)
            if data is None:return 404,{'error':{'code':'EVIDENCE_NOT_FOUND'}}
            return 200,data
        except (LedgerError,sqlite3.Error,OSError) as e:
            # Don't expose local paths, DB content, or file permissions to HTTP clients.
            return 503,{'error':{'code':'D2_LEDGER_UNAVAILABLE_OR_INVALID'}}


def main():
    p=argparse.ArgumentParser(description='EdgeGuard D2 SQLite and historical D3 read-only API')
    p.add_argument('--project-root',type=Path,default=Path.home()/'projects/edgeguard')
    p.add_argument('--ledger',type=Path,required=True)
    p.add_argument('--mode',choices=['frozen','live'],required=True)
    p.add_argument('--expected-sha256',default=None)
    p.add_argument('--show-observation',action='store_true',
                   help='Explicitly allow returning up to 4096 chars of raw observation; may contain sensitive info')
    p.add_argument('--port',type=int,default=18766)
    args=p.parse_args()
    if not 1024<=args.port<=65535:p.error('port must be 1024..65535')
    try:
        doc=load_snapshot(Path(__file__).resolve().parent/'data/D3_RUN_RESULT.json')
        ledger=LedgerReader(args.project_root,args.ledger,args.mode,args.expected_sha256,
                            args.show_observation)
    except (LedgerError,InvalidSnapshot,sqlite3.Error,OSError,ValueError) as exc:
        p.exit(2,'START_BLOCKED='+str(exc)+'\n')
    api=CombinedAPI(ReadonlyAPI(doc),ledger)
    handler=type('UnifiedHandler',(Handler,),{'api':api})
    with HTTPServer(('127.0.0.1',args.port),handler) as server:
        print('EDGEGUARD_UNIFIED_D2_D3_READONLY_READY=http://127.0.0.1:'+str(args.port),flush=True)
        print('LEDGER_MODE='+args.mode.upper()+'_READONLY',flush=True)
        print('LIVE_PRODUCERS_STARTED=NO; MODEL_REQUESTS=0; SQL_MUTATION_STATEMENTS=0',flush=True)
        try:server.serve_forever(poll_interval=0.2)
        except KeyboardInterrupt:pass

if __name__=='__main__':main()
