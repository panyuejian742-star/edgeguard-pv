#!/usr/bin/env python3
"""Bounded read-only D2->D3 evidence bridge. Independent append-only decision store.

Default mode does NOT call the LLM. The optional single-attempt LLM call is
explicitly approved, loopback-only, whitelisted and cannot write to Gateway.
This worker never starts Gateway or a D2 producer.
"""
from __future__ import annotations
import argparse
from contextlib import closing
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import sqlite3
import sys
import time
import urllib.error
import urllib.request

A='edgeguard-demo-inverter'
B='edgeguard-demo-inverter-B'
DEVICES=(A,B)
BINDING_MODE='NORMAL_TWO_DEVICE_REAL_TBCE_NO_FAULT'
FAULT_MODE='CONTROLLED_B_FC03_RESPONSE_SUPPRESSION'
BINDING_MODES=(BINDING_MODE,FAULT_MODE)
D2_SHA='399a4b93085d803069e145285f7214800cc3c661347db3106c3a82695b05716b'
ADAPTER_SHA='ee1826150dcb41404b4dfd60c0e4b5c3aa9068ed395191cab0bb9f130373ee04'
APPROVAL='AUTHORIZE_D3_SINGLE_ATTEMPT_LOCAL_LLM_FOR_NEW_D2_EVENTS'
HEX64=re.compile(r'^[a-f0-9]{64}$')
STATUSES={
 'GATEWAY_MODBUS_READ_ERROR_OBSERVED':('READ_EXCEPTION_OBSERVED','OBSERVED','已观测到设备 {device} 的 Gateway Modbus FC03 读取异常。'),
 'GATEWAY_MODBUS_READ_FAILURE_ASSOCIATED_WITH_DATA_STALENESS':('READ_FAILURE_ASSOCIATED_WITH_STALENESS','ASSOCIATED','设备 {device} 的 Modbus 读取失败与数据过期存在观测关联，底层根因仍未知。'),
 'FC03_AND_VALID_DATA_RECOVERY_OBSERVED':('DATA_COLLECTION_RECOVERY_OBSERVED','OBSERVED','设备 {device} 已观测到 FC03 采集与有效数据恢复。'),
}
MAX_DB=64*1024*1024
class Blocked(RuntimeError):pass

def need(c,code):
    if not c:raise Blocked(code)

def file_hash(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for part in iter(lambda:f.read(131072),b''):h.update(part)
    return h.hexdigest()

def canonical(obj):return json.dumps(obj,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode('utf8')

def check_under(root,path,want_file=True):
    need(root.is_dir() and not root.is_symlink(),'ROOT_NOT_DIRECTORY')
    root=root.resolve(strict=True)
    path=path.absolute()
    need(path.is_relative_to(root),'PATH_OUTSIDE_PROJECT')
    cur=root
    for piece in path.relative_to(root).parts:
        cur=cur/piece
        need(not cur.is_symlink(),'SYMLINK_BLOCKED')
    need(path.is_file() if want_file else path.is_dir(),'SOURCE_NOT_FOUND')
    return path

def reader(root,ledger):
    ledger=check_under(root,ledger)
    need(ledger.stat().st_size<=MAX_DB,'LEDGER_OVERSIZE')
    if Path(str(ledger)+'-wal').exists():
        need(Path(str(ledger)+'-shm').exists(),'LEDGER_WAL_WITHOUT_SHM')
    db=sqlite3.connect(ledger.as_uri()+'?mode=ro',uri=True,timeout=1)
    db.execute('PRAGMA query_only=ON')
    db.execute('PRAGMA busy_timeout=1000')
    for name,cols in {
        'transition':{'id','device','at_ms','old_verdict','new_verdict','trigger_evidence_id','evidence_refs_json'},
        'observation':{'evidence_id','device','at_ms','layer','observation','late'},
    }.items():
        existing={row[1] for row in db.execute(f'PRAGMA table_info({name})')}
        need(cols.issubset(existing),'LEDGER_SCHEMA_MISMATCH_'+name)
    return db

def binding_checked(root,ledger):
    base=root/'stage1db/p1-product-candidate'
    need(ledger.name=='d2_live_ledger.sqlite3','LEDGER_FILENAME_UNEXPECTED')
    need(ledger.parent.parent.resolve()==base.resolve(),'D2_SOURCE_PARENT_INVALID')
    path=check_under(root,ledger.parent/'SOURCE_BINDING.json')
    need(path.stat().st_size<=8192,'BINDING_TOO_LARGE')
    val=json.loads(path.read_text(encoding='utf8'))
    need(type(val) is dict and val.get('d2_engine_sha256')==D2_SHA,'BINDING_MISMATCH')
    mode=val.get('mode')
    if mode==BINDING_MODE:
        need(ledger.parent.name.startswith('EdgeGuard_D2_Resident_Normal_'),
             'NORMAL_SOURCE_DIRECTORY_INVALID')
        need(val.get('schema')=='edgeguard.normal_runtime.source_binding.v1',
             'NORMAL_SOURCE_SCHEMA_INVALID')
    elif mode==FAULT_MODE:
        # Never accept a fault session under the normal namespace or schema.
        need(ledger.parent.name.startswith('EdgeGuard_D2_Resident_FC03_'),
             'FAULT_SOURCE_DIRECTORY_INVALID')
        need(val.get('schema')=='edgeguard.p2b2.controlled_fc03.source_binding.v1',
             'FAULT_SOURCE_SCHEMA_INVALID')
        need(set(val)=={'schema','mode','d2_engine_sha256','source_run',
                      'fault_device','control','max_fault_seconds','created_at_utc'},
             'FAULT_SOURCE_FIELDS_INVALID')
        need(val.get('fault_device')==B and
             val.get('control')=='FC03_RESPONSE_SUPPRESSION_ONLY' and
             type(val.get('max_fault_seconds')) is int and
             10<=val['max_fault_seconds']<=60,
             'FAULT_SOURCE_SCOPE_INVALID')
        need(type(val.get('created_at_utc')) is str and
             len(val['created_at_utc'])<=64 and
             val['created_at_utc'].endswith('+00:00'),
             'FAULT_SOURCE_TIME_INVALID')
    else:
        raise Blocked('SOURCE_MODE_NOT_AUTHORIZED')
    run=Path(val.get('source_run',''))
    need(run.is_absolute() and run.is_relative_to(root/'stage1db/edgeguard-v1_9/runs'),
         'SOURCE_RUN_OUT_OF_SCOPE')
    check_under(root,run,want_file=False)
    return {'source_binding_sha256':file_hash(path),'source_run':str(run),
            'ledger_path':str(ledger),'ledger_device':ledger.stat().st_dev,
            'ledger_inode':ledger.stat().st_ino}

def source_identity(ledger):
    st=ledger.stat()
    return (st.st_dev,st.st_ino)

def highest(db):return int(db.execute('SELECT COALESCE(MAX(id),0) FROM transition').fetchone()[0])

def select_after(db,watermark):
    # A large backlog must be drained in bounded chunks, never permanently BLOCKED.
    return db.execute('SELECT id,device,at_ms,old_verdict,new_verdict,trigger_evidence_id,evidence_refs_json '
        'FROM transition WHERE id>? ORDER BY id ASC LIMIT 64',(watermark,)).fetchall()

def check_transition(db,row):
    uid,device,at,old,new,trigger,refs_raw=row
    need(type(uid) is int and uid>0,'TRANSITION_ID_INVALID')
    need(device in DEVICES,'TRANSITION_DEVICE_INVALID')
    need(type(at) is int and at>0,'TRANSITION_TIMESTAMP_INVALID')
    need(type(new) is str and type(old) is str,'TRANSITION_VERDICT_INVALID')
    refs=json.loads(refs_raw)
    need(type(refs) is list and 1<=len(refs)<=16 and len(refs)==len(set(refs)) and
         all(type(e) is str and HEX64.fullmatch(e) for e in refs) and trigger in refs,'TRANSITION_REFS_INVALID')
    evidence=[]
    for eid in refs:
        match=db.execute('SELECT device,at_ms,layer,observation,late FROM observation WHERE evidence_id=? LIMIT 2',(eid,)).fetchall()
        need(len(match)==1,'EVIDENCE_ID_NOT_UNIQUE_OR_MISSING')
        d,ms,layer,obs,late=match[0]
        need(d==device and type(ms) is int and ms<=at and late==0 and
             layer in ('FC03','JOURNAL') and type(obs) is str and len(obs)<=4096,
             'EVIDENCE_DEVICE_TIME_OR_LAYER_INVALID')
        evidence.append({'id':eid,'at_ms':ms,'layer':layer,'observation':obs})
    need(new not in STATUSES or any(e['layer']=='FC03' for e in evidence),
         'FC03_EVIDENCE_REQUIRED')
    if new=='GATEWAY_MODBUS_READ_FAILURE_ASSOCIATED_WITH_DATA_STALENESS':
        need({'FC03','JOURNAL'}.issubset({e['layer'] for e in evidence}),
             'CROSS_LAYER_EVIDENCE_REQUIRED')
    return {'transition_id':uid,'device_id':device,'at_ms':at,'previous':old,'current':new,
            'trigger_evidence_id':trigger,'evidence_ids':refs,'evidence':evidence}

def adapter():
    source=Path(__file__).parent/'reference/d3_model_frozen_adapter.py'
    need(source.is_file() and not source.is_symlink() and file_hash(source)==ADAPTER_SHA,'D3_REFERENCE_SHA_CHANGED')
    spec=importlib.util.spec_from_file_location('edgeguard_d3_verified_network_helpers',source)
    need(spec is not None and spec.loader is not None,'D3_REFERENCE_IMPORT_FAILED')
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    return m

def single_claim_schema(m,claim):
    need(type(claim) is dict and set(claim)=={'code','evidence_ids'},'SCHEMA_CLAIM_FIELDS')
    code=claim['code'];ids=claim['evidence_ids']
    need(type(code) is str and re.fullmatch(r'[A-Z][A-Z0-9_]{0,95}',code) is not None,
         'SCHEMA_CLAIM_CODE_INVALID')
    need(type(ids) is list and 1<=len(ids)<=64 and
         all(type(x) is str and len(x)<=128 for x in ids),'SCHEMA_EVIDENCE_IDS_INVALID')
    return {'type':'object','additionalProperties':False,
       'required':['schema','claims','checks','brief'],
       'properties':{
          'schema':{'type':'string','const':m.SCHEMA},
          'claims':{'type':'array','minItems':1,'maxItems':1,
             'items':{'type':'object','additionalProperties':False,
                'required':['code','evidence_ids'],
                'properties':{'code':{'type':'string','enum':[code]},
                    'evidence_ids':{'type':'array','minItems':1,
                                    'maxItems':len(ids),'items':{'type':'string'}}}}},
          'checks':{'type':'array','minItems':1,'maxItems':4,
                    'uniqueItems':True,'items':{'type':'string','enum':list(m.CHECKS)}},
          'brief':{'type':'string','minLength':40,'maxLength':200}}}


def bridge_schema_model_call(m,endpoint,model,messages,claim):
    # Only self-owned Bridge code changes. Frozen adapter remains pinned, and
    # keeps authority over endpoint constraints, prompt and final semantics.
    m.sanitize_endpoint(endpoint)
    need(type(model) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}',model)
         is not None,'MODEL_NAME_INVALID')
    need(type(messages) is list and len(messages)==2,'MODEL_MESSAGES_INVALID')
    document={'model':model,'messages':messages,'stream':False,'think':False,
              'format':single_claim_schema(m,claim),
              'options':{'temperature':0,'num_predict':1536}}
    payload=json.dumps(document,ensure_ascii=False).encode('utf-8')
    need(len(payload)<=32*1024,'PROMPT_OVERSIZE')
    client=urllib.request.build_opener(urllib.request.ProxyHandler({}),m.NoRedirect())
    request=urllib.request.Request(endpoint,data=payload,
              headers={'Content-Type':'application/json','Accept':'application/json'},method='POST')
    started=time.monotonic_ns()
    try:
        with client.open(request,timeout=45) as response:
            need(response.status==200,'LOCAL_OLLAMA_STATUS_NON_200')
            content=response.read(48*1024+1)
            need(len(content)<=48*1024,'MODEL_RESPONSE_OVERSIZE')
    except urllib.error.HTTPError as e:
        raise Blocked('LOCAL_OLLAMA_HTTP_'+str(e.code)) from None
    except (urllib.error.URLError,TimeoutError,ConnectionError):
        raise Blocked('LOCAL_MODEL_CONNECTION_OR_TIMEOUT') from None
    latency=(time.monotonic_ns()-started)//1000000
    try:
        outer=json.loads(content.decode('utf-8'))
    except (UnicodeError,json.JSONDecodeError):
        raise Blocked('OLLAMA_HTTP_ENVELOPE_INVALID_JSON') from None
    need(type(outer) is dict and type(outer.get('message')) is dict,
         'OLLAMA_RESPONSE_SHAPE')
    need(outer.get('done') is True,'OLLAMA_INCOMPLETE_RESPONSE')
    message=outer['message']
    need(not message.get('tool_calls'),'MODEL_TOOL_CALL_FORBIDDEN')
    brief=message.get('content')
    need(type(brief) is str,'MODEL_TEXT_MISSING')
    need(bool(brief.strip()),'OLLAMA_MODEL_CONTENT_EMPTY')
    try:
        proposal=json.loads(brief)
    except json.JSONDecodeError:
        raise Blocked('OLLAMA_MODEL_CONTENT_INVALID_JSON_DONE_LENGTH' if
           outer.get('done_reason')=='length' else 'OLLAMA_MODEL_CONTENT_INVALID_JSON') from None
    need(outer.get('done_reason')!='length','OLLAMA_INCOMPLETE_DONE_LENGTH')
    need(type(proposal) is dict,'OLLAMA_MODEL_CONTENT_NOT_OBJECT')
    return proposal,latency


def model_attempt(item,model,endpoint):
    m=adapter()
    code,certainty,text=STATUSES[item['current']]
    claim={'code':code,'evidence_ids':item['evidence_ids']}
    env={'device':item['device_id'], 'transitions':[{'at_ms':item['at_ms'],
         'current':item['current'],'previous':item['previous'],
         'trigger_id':item['trigger_evidence_id'],'evidence_ids':item['evidence_ids']}],
         'evidence':item['evidence']}
    try:
        raw,latency=bridge_schema_model_call(m,endpoint,model,m.proposal_prompt(env,[claim]),claim)
        m.validate_proposal(raw,[claim])
    except m.Blocked as exc:
        code=str(exc)
        allowed='ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_'
        safe=(1<=len(code)<=100 and
              code[0] in 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' and
              all(ch in allowed for ch in code))
        raise Blocked(code if safe else
                      'ADAPTER_FAILURE_CODE_REDACTED') from None
    return {'model':model,'model_latency_ms':latency,'model_brief_unverified':raw['brief'],
            'recommended_checks':[{'code':code,'text_cn':m.CHECKS[code]} for code in raw['checks']],
            'model_transport':'LOCAL_LOOPBACK_OLLAMA','model_requests':1}

def store_open(store,created=False,readonly=False):
    uri=store.as_uri()+"?mode=ro" if readonly else str(store)
    con=sqlite3.connect(uri,timeout=2,uri=readonly)
    if readonly:con.execute("PRAGMA query_only=ON")
    else:con.execute('PRAGMA synchronous=FULL')
    con.execute('PRAGMA busy_timeout=2000')
    if created:
        con.executescript('''
        CREATE TABLE meta (key TEXT PRIMARY KEY,value TEXT NOT NULL);
        CREATE TABLE record (
          transition_id INTEGER PRIMARY KEY, at_ms INTEGER NOT NULL,
          device_id TEXT NOT NULL, status TEXT NOT NULL,
          snapshot_sha256 TEXT NOT NULL, body_json TEXT NOT NULL);
        ''')
    return con

def init(root,ledger,store,include_existing=False):
    need(not store.exists() and not store.is_symlink(),'OUTPUT_STORE_ALREADY_EXISTS')
    need(store.name=='d3_event_bridge.sqlite3','OUTPUT_STORE_NAME_INVALID')
    need(store.parent.is_dir() and not store.parent.is_symlink(),'OUTPUT_PARENT_MISSING')
    need(store.absolute().is_relative_to(root/'stage1db/p1-product-candidate'),'OUTPUT_OUT_OF_SCOPE')
    need(store.parent!=ledger.parent,'SOURCE_AND_OUTPUT_SAME_DIRECTORY')
    source=binding_checked(root,ledger)
    with closing(reader(root,ledger)) as db:
        existing_max=highest(db)
        # For a newly owned, fresh runtime ledger the integration launcher must
        # include transitions produced between Gateway startup and bridge init.
        last=0 if include_existing else existing_max
    fd=os.open(store,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    os.close(fd)
    try:
        with closing(store_open(store,True)) as con:
            pairs={'schema':'edgeguard.d3.event_bridge.v1','source_binding_sha256':source['source_binding_sha256'],
                   'source_ledger_path':source['ledger_path'],'ledger_device':str(source['ledger_device']),
                   'ledger_inode':str(source['ledger_inode']),'watermark':str(last),
                   'init_mode':('INCLUDE_ALL_SOURCE_TRANSITIONS' if include_existing else 'EXISTING_TRANSITIONS_EXCLUDED'),
                   'bootstrap_max_at_init':str(existing_max),'model_calls':'0'}
            con.executemany('INSERT INTO meta VALUES (?,?)',pairs.items());con.commit()
    except BaseException:
        store.unlink(missing_ok=True)
        raise
    print('D3_EVENT_BRIDGE_INITIALIZED=PASS; BOOTSTRAP_MODE='+
          ('INCLUDE_ALL_SOURCE_TRANSITIONS' if include_existing else 'EXISTING_TRANSITIONS_EXCLUDED'))
    print('INITIAL_TRANSITION_WATERMARK='+str(last))
    print('MODEL_REQUESTS=0; GATEWAY_STARTED=NO; D2_TICK_CALLED=NO')

def verify_prior_snapshot_after_device_drift(root, ledger, out, meta, allow_legacy_empty=False):
    """Read-only continuity proof for a legacy D3 store after a dev_t change.

    st_dev is a Linux mount-local identifier, not a durable database identity.
    This checks the full committed D3 prefix against the current D2 facts,
    without modifying historical metadata, records or the D2 ledger.
    A legacy empty prefix cannot prove byte-for-byte historical DB identity.
    """
    need(meta.get('init_mode') in
         ('INCLUDE_ALL_SOURCE_TRANSITIONS','EXISTING_TRANSITIONS_EXCLUDED'),
         'BRIDGE_DEVICE_DRIFT_INIT_MODE_INVALID')
    # Pre-P0 stores had no bootstrap_max_at_init. Only an empty, zero-watermark
    # legacy store may be viewed read-only after an st_dev drift. No on-disk
    # migration, no historical event reconstruction, and no live write access.
    if 'bootstrap_max_at_init' not in meta:
        need(allow_legacy_empty, 'BRIDGE_DEVICE_DRIFT_LEGACY_READONLY_ONLY')
        need(meta.get('init_mode')=='EXISTING_TRANSITIONS_EXCLUDED' and
             meta.get('watermark')=='0' and meta.get('model_calls')=='0',
             'BRIDGE_DEVICE_DRIFT_LEGACY_META_UNSUPPORTED')
        need(out.execute('SELECT COUNT(*) FROM record').fetchone()[0]==0,
             'BRIDGE_DEVICE_DRIFT_LEGACY_RECORDS_PRESENT')
        with closing(reader(root,ledger)) as src:
            src.execute('BEGIN')
            try:
                need(highest(src)==0, 'BRIDGE_DEVICE_DRIFT_LEGACY_SOURCE_NONEMPTY')
            finally:
                src.execute('ROLLBACK')
        return
    try:
        watermark=int(meta['watermark'])
        bootstrap=int(meta['bootstrap_max_at_init'])
    except (KeyError,ValueError,TypeError):
        raise Blocked('BRIDGE_DEVICE_DRIFT_WATERMARK_INVALID') from None
    need(0<=watermark<=100000 and 0<=bootstrap<=100000,
         'BRIDGE_DEVICE_DRIFT_WATERMARK_OUT_OF_SCOPE')
    floor=bootstrap if meta['init_mode']=='EXISTING_TRANSITIONS_EXCLUDED' else 0
    need(watermark>=floor,'BRIDGE_DEVICE_DRIFT_WATERMARK_REGRESSED')
    with closing(reader(root,ledger)) as src:
        src.execute('BEGIN')
        try:
            need(highest(src)>=watermark,'BRIDGE_DEVICE_DRIFT_SOURCE_REGRESSED')
            source_rows=src.execute(
                'SELECT id,device,at_ms,old_verdict,new_verdict,trigger_evidence_id,evidence_refs_json '
                'FROM transition WHERE id>? AND id<=? ORDER BY id',
                (floor,watermark)).fetchall()
            saved_rows=out.execute(
                'SELECT transition_id,snapshot_sha256 FROM record ORDER BY transition_id').fetchall()
            need(len(source_rows)==len(saved_rows) and len(saved_rows)<=100000,
                 'BRIDGE_DEVICE_DRIFT_RECORD_PREFIX_MISMATCH')
            for raw,stored in zip(source_rows,saved_rows):
                transition_id,expected_digest=stored
                need(raw[0]==transition_id and
                     hashlib.sha256(canonical(check_transition(src,raw))).hexdigest()==expected_digest,
                     'BRIDGE_DEVICE_DRIFT_EVIDENCE_MISMATCH')
        finally:
            src.execute('ROLLBACK')


def validate_store(root,ledger,store,readonly=False):
    check_under(root,store)
    need(store.name=='d3_event_bridge.sqlite3' and store.parent!=ledger.parent,
         'OUTPUT_STORE_LOCATION_INVALID')
    source=binding_checked(root,ledger)
    con=store_open(store,readonly=readonly)
    meta=dict(con.execute('SELECT key,value FROM meta'))
    try:
        need(meta.get('schema')=='edgeguard.d3.event_bridge.v1' and
             meta.get('source_binding_sha256')==source['source_binding_sha256'] and
             meta.get('source_ledger_path')==source['ledger_path'] and
             meta.get('ledger_inode')==str(source['ledger_inode']),
             'BRIDGE_SOURCE_IDENTITY_CHANGED')
        if meta.get('ledger_device')!=str(source['ledger_device']):
            # Keep runtime device+inode checks, but do not persistently pin an
            # old WSL mount's st_dev across reboot. Refuse without prefix proof.
            verify_prior_snapshot_after_device_drift(root,ledger,con,meta,
                                                     allow_legacy_empty=readonly)
        return con,meta
    except BaseException:
        con.close()
        raise

def processed_item(item,status,model=None):
    code,certainty,template=STATUSES.get(item['current'],(None,None,None))
    rule=[] if code is None else [{'code':code,'certainty':certainty,
        'statement_cn':template.format(device=item['device_id']),
        'evidence_ids':item['evidence_ids']}]
    return {'schema':'edgeguard.d3.event_record.v1','device_id':item['device_id'],
        'transition_id':item['transition_id'],'at_ms':item['at_ms'],
        'current':item['current'],'previous':item['previous'],
        'source_temporal_scope':'NEW_TRANSITION_AFTER_BRIDGE_INITIALIZATION',
        'claims_verified_by_rules':rule,
        'underlying_evidence_reference_found_in_ledger':True,
        'physical_root_cause_verified':False,'human_review_status':'PENDING_REVIEW' if rule else 'NOT_APPLICABLE',
        'model_status':status,'model_brief_display_allowed':False,
        'model_requests':0,'safety_notice':'规则证据仅支持观测和关联，不证明物理根因；不可据此自动控制设备。'}

def reconcile_uncertain_reservations(out):
    """Fail-safe reconciliation of persisted pre-network reservations.

    Lock ownership is established by watch before this function is invoked.
    A previous process may have sent a request and crashed before saving its
    response, so ALWAYS mark as unknown and NEVER send it again automatically.
    """
    rows=out.execute("SELECT transition_id,body_json FROM record WHERE status='MODEL_RESERVED' ORDER BY transition_id").fetchall()
    # Older v1 code could commit the reservation before charging model_calls.
    # Charge conservatively for every such record, not just confirmed responses.
    charged=int(out.execute("SELECT value FROM meta WHERE key='model_calls'").fetchone()[0])
    counted=int(out.execute("SELECT COUNT(*) FROM record WHERE status IN ("
        "'MODEL_RESERVED','MODEL_OUTCOME_UNKNOWN_NO_AUTO_RETRY',"
        "'MODEL_DRAFT_PENDING_HUMAN_REVIEW','MODEL_FAILED_NO_AUTO_RETRY')").fetchone()[0])
    with out:
        if charged<counted:
            out.execute("UPDATE meta SET value=? WHERE key='model_calls'",(str(counted),))
        for uid,raw in rows:
            body=json.loads(raw)
            need(type(body) is dict,'RESERVATION_BODY_INVALID')
            body['model_status']='MODEL_OUTCOME_UNKNOWN_NO_AUTO_RETRY'
            body['model_requests']='UNKNOWN_MAY_HAVE_BEEN_SENT'
            body['model_brief_display_allowed']=False
            body['model_outcome_requires_manual_reconciliation']=True
            out.execute('UPDATE record SET status=?,body_json=? WHERE transition_id=?',
                ('MODEL_OUTCOME_UNKNOWN_NO_AUTO_RETRY',canonical(body).decode('utf8'),uid))
    return len(rows)

def process_batch(root,ledger,store,allow_model,model,endpoint,call_limit):
    with closing(validate_store(root,ledger,store)[0]) as out:
        with closing(reader(root,ledger)) as src:
            meta=dict(out.execute('SELECT key,value FROM meta'))
            after=int(meta['watermark'])
            need(after>=0 and int(meta['model_calls'])>=0,'BRIDGE_META_INVALID')
            need(highest(src)>=after,'SOURCE_TRANSITIONS_REGRESSED')
            rows=select_after(src,after)
            for rawrow in rows:
                uid=rawrow[0]
                # Any missing or late evidence BLOCKS the checkpoint; no fabricated claim.
                src.execute('BEGIN')
                try:item=check_transition(src,rawrow)
                finally:src.execute('ROLLBACK')
                eligible=item['current']=='GATEWAY_MODBUS_READ_FAILURE_ASSOCIATED_WITH_DATA_STALENESS'
                digest=hashlib.sha256(canonical(item)).hexdigest()
                # Atomic commit: durable record + watermark + reserved request
                # quota. A network request is NEVER made before this commits.
                with out:
                    count=int(out.execute("SELECT value FROM meta WHERE key='model_calls'").fetchone()[0])
                    need(count>=0,'MODEL_CALL_COUNTER_INVALID')
                    should_call=eligible and allow_model and count<call_limit
                    status=('MODEL_RESERVED' if should_call else
                            'MODEL_BUDGET_EXHAUSTED_RULE_ONLY' if eligible and allow_model else
                            'MODEL_DISABLED_RULE_ONLY' if eligible else 'MODEL_NOT_REQUIRED')
                    body=processed_item(item,status)
                    if should_call:
                        body['model_requests']='RESERVED_MAY_SEND_ONCE'
                    out.execute('INSERT INTO record VALUES (?,?,?,?,?,?)',
                        (uid,item['at_ms'],item['device_id'],status,digest,canonical(body).decode('utf8')))
                    out.execute("UPDATE meta SET value=? WHERE key='watermark'",(str(uid),))
                    if should_call:
                        out.execute("UPDATE meta SET value=? WHERE key='model_calls'",(str(count+1),))
                if should_call:
                    # Exceptions due to process termination are deliberately not
                    # caught: the reserved state is reconciled at next startup.
                    try:
                        result=model_attempt(item,model,endpoint)
                        body.update(result)
                        status='MODEL_DRAFT_PENDING_HUMAN_REVIEW'
                    except Exception as exc:
                        status='MODEL_FAILED_NO_AUTO_RETRY'
                        body['model_failure_code']=str(exc)[:100] if isinstance(exc,Blocked) else type(exc).__name__
                    body['model_status']=status
                    body['model_requests']=1
                    with out:
                        out.execute('UPDATE record SET status=?,body_json=? WHERE transition_id=?',
                                    (status,canonical(body).decode('utf8'),uid))
                print(f'D3_EVENT_BRIDGE_TRANSITION={uid} STATUS={status}',flush=True)
            return len(rows)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=['inspect','init','watch','status','recover'])
    p.add_argument('--root',type=Path,default=Path.home()/'projects/edgeguard')
    p.add_argument('--ledger',type=Path,required=True)
    p.add_argument('--store',type=Path)
    p.add_argument('--with-model',action='store_true')
    p.add_argument('--include-existing',action='store_true',
                   help='init only: include pre-init events from a newly owned runtime ledger')
    p.add_argument('--confirm',default='')
    p.add_argument('--model',default='edgeguard-qwen3-4b:2507-q4km')
    p.add_argument('--endpoint',default='http://127.0.0.1:11434/api/chat')
    p.add_argument('--max-seconds',type=int,default=900)
    args=p.parse_args()
    root=args.root.resolve(strict=True);ledger=check_under(root,args.ledger)
    binding_checked(root,ledger)
    with closing(reader(root,ledger)) as db:
        print('D2_SOURCE_SCHEMA=PASS_READONLY; HIGHEST_TRANSITION_ID='+str(highest(db)))
    if args.action=='inspect':
        need(args.store is None and not args.with_model and not args.include_existing,'INSPECT_READONLY_SCOPE')
        print('D3_EVENT_BRIDGE_INSPECT=PASS_READONLY; MODEL_REQUESTS=0');return
    need(args.store is not None,'STORE_REQUIRED')
    store=args.store.absolute()
    if args.action=='init':
        need(not args.with_model and not args.confirm,'INIT_WITH_MODEL_FORBIDDEN')
        init(root,ledger,store,include_existing=args.include_existing);return
    need(not args.include_existing,'INCLUDE_EXISTING_ONLY_FOR_INIT')
    with closing(validate_store(root,ledger,store,readonly=True)[0]) as out:
        meta=dict(out.execute('SELECT key,value FROM meta'))
        if args.action=='status':
            need(not args.with_model and not args.confirm,'STATUS_WITH_MODEL_FORBIDDEN')
            count=out.execute('SELECT COUNT(*) FROM record').fetchone()[0]
            unresolved=out.execute("SELECT COUNT(*) FROM record WHERE status IN ("
                "'MODEL_RESERVED','MODEL_OUTCOME_UNKNOWN_NO_AUTO_RETRY')").fetchone()[0]
            print(f'D3_EVENT_BRIDGE_RECORDS={count} WATERMARK={meta["watermark"]} MODEL_CALLS={meta["model_calls"]} UNRESOLVED={unresolved}')
            print('D3_EVENT_BRIDGE_STATUS=PASS_READONLY');return
    if args.action=='recover':
        # Explicit, bounded, rule-only catchup for a stopped/crashed session.
        # No Gateway/D2 producer/Ollama is started here. Existing store required.
        need(not args.with_model and not args.confirm,'RECOVER_MUST_BE_RULE_ONLY')
        lock=store.parent/'d3_bridge.lock'
        fd=os.open(lock,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
        try:
            try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:raise Blocked('BRIDGE_ALREADY_RUNNING') from None
            with closing(validate_store(root,ledger,store)[0]) as out:
                recovered=reconcile_uncertain_reservations(out)
                from_watermark=int(out.execute("SELECT value FROM meta WHERE key='watermark'").fetchone()[0])
            with closing(reader(root,ledger)) as src:
                upper=highest(src)
            need(upper>=from_watermark,'SOURCE_TRANSITIONS_REGRESSED')
            total=0
            while total<4096:
                with closing(validate_store(root,ledger,store,readonly=True)[0]) as out:
                    cursor=int(out.execute("SELECT value FROM meta WHERE key='watermark'").fetchone()[0])
                if cursor>=upper:break
                count=process_batch(root,ledger,store,False,args.model,args.endpoint,0)
                need(count>0,'RECOVERY_NO_PROGRESS')
                total+=count
            with closing(validate_store(root,ledger,store,readonly=True)[0]) as out:
                cursor=int(out.execute("SELECT value FROM meta WHERE key='watermark'").fetchone()[0])
            print('D3_RECOVERY_RULE_ONLY=PASS' if cursor>=upper else 'D3_RECOVERY_PARTIAL_MORE_EVENTS_REMAIN')
            print('D3_RECOVERY_UNCERTAIN_MODEL_OUTCOMES='+str(recovered))
            print(f'D3_RECOVERY_FROM={from_watermark} SNAPSHOT_UPPER={upper} CURRENT_WATERMARK={cursor} PROCESSED={total}')
            print('MODEL_REQUESTS=0; D2_SOURCE_WRITES=0; GATEWAY_STARTED=NO')
            return
        finally:os.close(fd)
    need(args.action=='watch','ACTION_INVALID')
    need(10<=args.max_seconds<=86400,'WATCH_DURATION_INVALID')
    need(args.with_model or not args.confirm,'CONFIRM_WITHOUT_MODEL')
    if args.with_model:
        need(args.confirm==APPROVAL,'EXPLICIT_MODEL_AUTHORIZATION_REQUIRED')
        adapter().sanitize_endpoint(args.endpoint)
    stop=False
    def handler(*_):
        nonlocal stop
        stop=True
    old={s:signal.getsignal(s) for s in (signal.SIGINT,signal.SIGTERM)}
    for s in old:signal.signal(s,handler)
    # Lock only this output store. Never adopt an unrelated process.
    lock=store.parent/'d3_bridge.lock'
    fd=os.open(lock,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise Blocked('BRIDGE_ALREADY_RUNNING')
        start=time.monotonic()
        with closing(validate_store(root,ledger,store)[0]) as recovery:
            recovered=reconcile_uncertain_reservations(recovery)
        print('D3_RECOVERED_UNKNOWN_MODEL_OUTCOMES='+str(recovered),flush=True)
        print('D3_EVENT_BRIDGE_WATCH=STARTED; SOURCE=EXISTING_D2_LEDGER_ONLY',flush=True)
        print('MODEL_OPTIN='+str(args.with_model).upper()+'; GATEWAY_STARTED=NO; D2_TICK_CALLED=NO',flush=True)
        while not stop and time.monotonic()-start<args.max_seconds:
            process_batch(root,ledger,store,args.with_model,args.model,args.endpoint,3)
            time.sleep(2)
        print('D3_EVENT_BRIDGE_STOP=PASS_BOUNDED',flush=True)
    finally:
        os.close(fd)
        for s,prev in old.items():signal.signal(s,prev)

if __name__=='__main__':
    try:main()
    except (Blocked,sqlite3.Error,OSError,ValueError,KeyError,TypeError) as e:
        print('D3_EVENT_BRIDGE_BLOCKED='+(str(e) if isinstance(e,Blocked) else type(e).__name__),file=sys.stderr)
        sys.exit(2)
