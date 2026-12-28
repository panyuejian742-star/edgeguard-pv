#!/usr/bin/env python3
"""EdgeGuard supervised business-health inspector and offline telemetry acceptance.

This is NOT a run/stop/restart controller. It inspects the currently *recorded*
normal integrated session, only promotes data to live health when the existing
Operator independently verifies a live supervisor. Data freshness is NOT
physical inverter health, and unauthenticated HTTP is NOT TB telemetry proof.
Health and snapshot checks are read-only. Explicit freeze commands create a
new input pair from a pre-send export or sealed offline copy. No external network access.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import hashlib
from http.client import HTTPException
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, build_opener, ProxyHandler, HTTPRedirectHandler

BASE_REL = Path('stage1db/p1-product-candidate')
INTEGRATED = 'EdgeGuard_Integrated_Runtime_20261023'
NORMAL_NAME = 'edgeguard_normal_runtime.py'
LEDGER_NAME = 'd2_live_ledger.sqlite3'
BRIDGE_NAME = 'd3_event_bridge.sqlite3'
DEVICES = ('edgeguard-demo-inverter', 'edgeguard-demo-inverter-B')
READBACK_KEYS = ('sun3_ac_power_w', 'sun3_operating_state', 'edgeguard_health_status')
QUEUE_PROFILES = {'edgeguard': (DEVICES, READBACK_KEYS), 'ab-short': (('A', 'B'), ('W', 'run', 'health'))}
MAX_CAPTURE = 2 * 1024 * 1024
SESSION_RE = re.compile(r'^integrated_\d{8}T\d{6}_\d+$')
SESSION_SCHEMA = 'edgeguard.integrated_session.v1'
BIND_SCHEMA = 'edgeguard.normal_runtime.source_binding.v1'
BRIDGE_SCHEMA = 'edgeguard.d3.event_bridge.v1'
FINISHED = 'PASS_INTEGRATED_BOUNDED_STOP'
STATES = {'STARTING', 'RUNNING', 'STOPPING', FINISHED, 'BLOCKED'}
MAX_REPORT = 16384
MAX_LEDGER = 64 * 1024 * 1024
MAX_STORE = 32 * 1024 * 1024
MAX_JSON = 65536

class Blocked(Exception):
    pass


def need(ok, code):
    if not ok:
        raise Blocked(code)


def guarded(root: Path, path: Path, size: int, *, directory=False):
    root = root.resolve(strict=True)
    path = path.absolute()
    need(path.is_relative_to(root), 'PATH_OUTSIDE_PROJECT')
    for part in path.relative_to(root).parts:
        root = root / part
        need(not root.is_symlink(), 'SYMLINK_PATH_FORBIDDEN')
    if directory:
        need(path.is_dir(), 'DIRECTORY_MISSING')
    else:
        need(path.is_file() and path.stat().st_size <= size, 'FILE_MISSING_OR_OVERSIZE')
    return path


def json_file(root: Path, path: Path, max_size: int):
    path = guarded(root, path, max_size)
    obj = json.loads(path.read_text(encoding='utf-8'))
    need(type(obj) is dict, 'INVALID_JSON_OBJECT')
    return obj


def current_session(root: Path):
    base = guarded(root, root/BASE_REL/INTEGRATED, 0, directory=True)
    sessions = guarded(root, base/'sessions', 0, directory=True)
    candidates = sorted(p for p in sessions.iterdir()
                        if SESSION_RE.fullmatch(p.name) and p.is_dir() and not p.is_symlink())
    need(bool(candidates), 'NO_INTEGRATED_SESSION')
    latest = candidates[-1]
    report = json_file(root, latest/'session.json', MAX_REPORT)
    need(report.get('schema') == SESSION_SCHEMA and report.get('result') in STATES,
         'SESSION_REPORT_SCHEMA_OR_RESULT_INVALID')
    return base, latest, report


def operator_status(root: Path, base: Path, report: dict, selected: Path):
    # Operator itself pins the original manager and proves PID, start time,
    # user, cwd, script identity, live child, and lock ownership.
    need(root.resolve() == (Path.home()/'projects/edgeguard').resolve(),
         'OPERATOR_ROOT_CONTEXT_NOT_SUPPORTED')
    # The existing venv/bin/python is normally a symlink to the system Python.
    # Do not apply source-file no-symlink rules to the known venv interpreter.
    py = root/'stage1db/.venv-modbus312/bin/python'
    need(py.is_file() and py.parent.is_dir(), 'EXISTING_MODBUS_VENV_MISSING')
    operator = guarded(root, base/'edgeguard_operator.py', 256000)
    try:
        result = subprocess.run([str(py), '-B', str(operator), 'status'], cwd=base,
                                capture_output=True, text=True, timeout=9, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return 'OPERATOR_STATUS_UNAVAILABLE'
    if result.returncode:
        return 'OPERATOR_STATUS_BLOCKED'
    pairs={}
    for line in result.stdout.splitlines():
        if line.startswith('EDGEGUARD_') and '=' in line:
            k,v=line.split('=',1)
            need(k not in pairs, 'DUPLICATE_OPERATOR_STATUS_FIELD')
            pairs[k]=v
    if (pairs.get('EDGEGUARD_SESSION') != str(selected) or
        pairs.get('EDGEGUARD_RECORDED_RESULT') != report['result'] or
        pairs.get('EDGEGUARD_SOURCE_LEDGER') != report.get('d2_ledger','UNAVAILABLE')):
        return 'OPERATOR_REPORT_MISMATCH'
    value = pairs.get('EDGEGUARD_LIVE_OWNER')
    return value if value in ('VERIFIED_ACTIVE','NOT_VERIFIED_ACTIVE') else 'OPERATOR_STATUS_INCOMPLETE'


def readonly_sqlite(root: Path, path: Path, limit: int):
    p=guarded(root,path,limit)
    # An existing WAL without SHM must not be implicitly initialized by our
    # read-only connection. SQLite's ro mode can otherwise need writable dirs.
    with p.open('rb') as fh:
        header = fh.read(100)
    need(header.startswith(b'SQLite format 3\x00'), 'INVALID_SQLITE_HEADER')
    haswal = Path(str(p)+'-wal').exists() or header[18:20] == b'\x02\x02'
    if haswal:
        shm = Path(str(p)+'-shm')
        need(shm.is_file() and not shm.is_symlink(), 'WAL_SHM_REQUIRED_FOR_READONLY')
    con=sqlite3.connect(p.as_uri()+'?mode=ro',uri=True,timeout=2)
    con.execute('PRAGMA query_only=ON')
    con.execute('PRAGMA busy_timeout=2000')
    return con


def schema_columns(conn, table, names):
    exists=conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(table,)).fetchone()
    need(exists is not None, 'TABLE_MISSING_'+table)
    cols={r[1] for r in conn.execute('PRAGMA table_info('+table+')')}
    need(set(names).issubset(cols), 'SCHEMA_MISMATCH_'+table)


def read_d2(root: Path, path: Path, now_ms: int, freshness_ms: int):
    with closing(readonly_sqlite(root,path,MAX_LEDGER)) as con:
        con.execute('BEGIN')
        schema_columns(con,'state',('device','verdict','stale','last_read_success_ms','last_read_failure_ms','updated_ms'))
        schema_columns(con,'observation',('device','at_ms','layer','late','observation'))
        schema_columns(con,'transition',('id','device','at_ms'))
        observed={r[0]:r for r in con.execute('SELECT device,verdict,stale,last_read_success_ms,last_read_failure_ms,updated_ms FROM state')}
        need(set(observed)==set(DEVICES), 'D2_DEVICE_SET_CHANGED')
        transitions=con.execute('SELECT COALESCE(MAX(id),0) FROM transition').fetchone()[0]
        latest_transition=con.execute('SELECT id,at_ms FROM transition ORDER BY id DESC LIMIT 1').fetchone()
        items={}
        for dev in DEVICES:
            _,verdict,stale,success,failure,updated = observed[dev]
            obs=con.execute("SELECT at_ms FROM observation WHERE device=? AND layer='FC03' AND late=0 ORDER BY at_ms DESC LIMIT 1",(dev,)).fetchone()
            last_fc03=obs[0] if obs else None
            def valid_ms(t): return type(t) is int and 0<t<=now_ms+5000
            times=[x for x in (success,failure,last_fc03) if x is not None]
            if any(not valid_ms(t) for t in times):
                status='UNKNOWN_BAD_OR_FUTURE_TIMESTAMP'
            elif last_fc03 is None:
                status='UNKNOWN_NO_FC03_OBSERVATIONS'
            elif now_ms-last_fc03>freshness_ms:
                status='COLLECTION_FEED_STALE'
            elif stale not in (0,1,None):
                status='UNKNOWN_STALENESS_FLAG'
            elif stale==1 or (failure is not None and (success is None or failure>=success)):
                status='READ_FAILURE_OR_STALENESS_OBSERVED'
            elif success is not None and now_ms-success<=freshness_ms and (failure is None or success>failure):
                status='RECENT_VALID_COLLECTION_OBSERVED'
            else:
                status='UNKNOWN_NO_RECENT_SUCCESS'
            items[dev]={
                'collection_status':status,'d2_verdict':verdict,
                'last_good_fc03_ms':success,'last_failed_fc03_ms':failure,
                'last_fc03_observation_ms':last_fc03,
                'last_fc03_observation_age_seconds':round((now_ms-last_fc03)/1000,1) if last_fc03 else None,
            }
        con.execute('ROLLBACK')
        return {'devices':items,'transition_watermark':int(transitions),
                'last_transition_at_ms':latest_transition[1] if latest_transition else None}


def read_d3(root: Path, ledger: Path, store: Path, now_ms:int,
            d2: dict, lag_ms: int):
    if not store.is_file():
        if d2['transition_watermark'] == 0:
            return {'state':'NOT_INITIALIZED_NO_D2_TRANSITIONS'}
        return {'state':'D3_MISSING_WITH_D2_TRANSITIONS'}
    binding = json_file(root,ledger.parent/'SOURCE_BINDING.json',MAX_JSON)
    need(binding.get('schema')==BIND_SCHEMA, 'D2_SOURCE_BINDING_SCHEMA_CHANGED')
    binding_sha=hashlib.sha256((ledger.parent/'SOURCE_BINDING.json').read_bytes()).hexdigest()
    with closing(readonly_sqlite(root,store,MAX_STORE)) as con:
        con.execute('BEGIN')
        schema_columns(con,'meta',('key','value'))
        schema_columns(con,'record',('transition_id','status'))
        meta=dict(con.execute('SELECT key,value FROM meta'))
        st=ledger.stat()
        need(meta.get('schema')==BRIDGE_SCHEMA and
             meta.get('source_binding_sha256')==binding_sha and
             meta.get('source_ledger_path')==str(ledger) and
             meta.get('ledger_device')==str(st.st_dev) and
             meta.get('ledger_inode')==str(st.st_ino),
             'D3_SOURCE_BINDING_MISMATCH')
        watermark=int(meta['watermark'])
        last_id=con.execute('SELECT COALESCE(MAX(transition_id),0) FROM record').fetchone()[0]
        unresolved=con.execute("SELECT COUNT(*) FROM record WHERE status IN ('MODEL_RESERVED','MODEL_OUTCOME_UNKNOWN_NO_AUTO_RETRY','MODEL_FAILED_NO_AUTO_RETRY')").fetchone()[0]
        con.execute('ROLLBACK')
    d2wm=d2['transition_watermark']
    need(0<=watermark<=d2wm and 0<=last_id<=d2wm and last_id==watermark,
         'D3_WATERMARK_OR_RECORD_INVALID')
    if watermark==d2wm:
        return {'state':'SYNCED_WATERMARK_AT_SNAPSHOT','d2_watermark':d2wm,
                'd3_watermark':watermark,'model_uncertain_or_failed':unresolved}
    age = now_ms - (d2['last_transition_at_ms'] or now_ms)
    # A newer unprocessed transition could be younger than the latest processed
    # watermark. Use a conservative result unless the latest itself is old.
    if age>=lag_ms:
        status='DIAGNOSIS_LAG_OBSERVED'
    else:
        status='DIAGNOSIS_CATCHUP_WINDOW'
    return {'state':status,'d2_watermark':d2wm,
            'd3_watermark':watermark,'model_uncertain_or_failed':unresolved,
            'latest_transition_age_seconds':round(age/1000,1)}


class RejectRedirects(HTTPRedirectHandler):
    # A local service redirect must never trigger requests to remote hosts.
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def platform_http():
    # Only the known loopback TBCE HTTP target. Never transmit any credentials.
    opener=build_opener(ProxyHandler({}), RejectRedirects())
    request=Request('http://127.0.0.1:18080/login', method='GET',headers={'Accept':'text/html'})
    try:
        with opener.open(request,timeout=2) as resp:
            resp.read(1)
            code=resp.status
    except HTTPError as e:
        code=e.code
    except (URLError,TimeoutError,ConnectionError,OSError,HTTPException):
        return 'PLATFORM_HTTP_UNREACHABLE'
    if 200<=code<400: return 'PLATFORM_HTTP_RESPONDS_NO_TELEMETRY_PROOF'
    if 400<=code<500: return 'PLATFORM_HTTP_RESPONDS_UNEXPECTED_STATUS_NO_TELEMETRY_PROOF'
    return 'PLATFORM_HTTP_ERROR'


def verdict(recorded, owner, d2=None, d3=None, platform='NOT_CHECKED'):
    if recorded==FINISHED:
        return 'HISTORICAL_SESSION_ENDED'
    if recorded=='BLOCKED':
        return 'HISTORICAL_OR_CURRENT_SESSION_BLOCKED'
    if recorded in ('STARTING','STOPPING'):
        return 'TRANSITIONING_NOT_YET_HEALTHY'
    if owner!='VERIFIED_ACTIVE':
        return 'UNKNOWN_NO_VERIFIED_OWNER'
    if d2 is None or d3 is None: return 'UNKNOWN_READ_FAILURE'
    if any(x['collection_status'] in ('COLLECTION_FEED_STALE','READ_FAILURE_OR_STALENESS_OBSERVED') for x in d2['devices'].values()):
        return 'DEGRADED_COLLECTION'
    if any(x['collection_status']!='RECENT_VALID_COLLECTION_OBSERVED' for x in d2['devices'].values()):
        return 'UNKNOWN_COLLECTION'
    if d3['state'] in ('DIAGNOSIS_LAG_OBSERVED','D3_MISSING_WITH_D2_TRANSITIONS'):
        return 'DEGRADED_DIAGNOSIS'
    if d3['state'] not in ('SYNCED_WATERMARK_AT_SNAPSHOT','NOT_INITIALIZED_NO_D2_TRANSITIONS'):
        return 'UNKNOWN_DIAGNOSIS'
    if d3.get('model_uncertain_or_failed',0):return 'DEGRADED_UNRESOLVED_MODEL_OUTCOME'
    if platform in ('PLATFORM_HTTP_UNREACHABLE','PLATFORM_HTTP_ERROR'):
        return 'DEGRADED_PLATFORM_HTTP'
    return 'PARTIAL_READY_NO_PLATFORM_TELEMETRY_CONFIRMATION'


def assess(root: Path, now_ms:int, fresh_s:int, lag_s:int, *, probe=platform_http):
    root = root.resolve(strict=True)
    base,session,report=current_session(root)
    result={'schema':'edgeguard.product.business_health.v1','assessment_scope':'EXISTING_NORMAL_INTEGRATED_RUNTIME_ONLY',
            'read_only':True,'checked_at_utc':datetime.fromtimestamp(now_ms/1000,timezone.utc).isoformat(),
            'session':{'path':str(session),'recorded_result':report['result'],
                       'previous_d3_mode_is_historical':report.get('d3_status')},
            'limits':['SIMULATED_MODBUS_DEVICES','NO_REAL_HARDWARE_HEALTH_PROOF',
                      'NO_AUTHENTICATED_TBCE_TELEMETRY_READBACK','NO_RESTART_OR_STOP_ACTION']}
    owner=operator_status(root,base,report,session)
    result['operator_owner_verification']=owner
    if report['result']!='RUNNING' or owner!='VERIFIED_ACTIVE':
        result['devices']={x:{'collection_status':'NOT_ASSESSED_NO_VERIFIED_ACTIVE_SESSION'} for x in DEVICES}
        result['diagnosis']={'state':'NOT_ASSESSED_NO_VERIFIED_ACTIVE_SESSION'}
        result['platform_http']='NOT_CHECKED_NO_VERIFIED_ACTIVE_SESSION'
        result['business_health']=verdict(report['result'],owner)
        return result
    path=Path(report.get('d2_ledger',''))
    store=Path(report.get('d3_store',''))
    need(path.is_absolute() and store.is_absolute(), 'ACTIVE_SESSION_SOURCE_PATH_MISSING')
    need(path.name==LEDGER_NAME and store.name==BRIDGE_NAME and store.parent==session,
         'ACTIVE_SESSION_SOURCES_NOT_OWNED')
    guarded(root,path,MAX_LEDGER)
    d2=read_d2(root,path,now_ms,fresh_s*1000)
    d3=read_d3(root,path,store,now_ms,d2,lag_s*1000)
    # D2 can change while separate D3 snapshot is read; don't label synced
    # in this case. Only a second read is required; never mutate the ledger.
    d2_again=read_d2(root,path,now_ms,fresh_s*1000)
    if d2_again['transition_watermark'] != d2['transition_watermark']:
        d3={'state':'SOURCE_CHANGED_DURING_READ_RECHECK'}
    plat=probe()
    result['devices']=d2_again['devices']
    result['diagnosis']=d3
    result['platform_http']=plat
    result['business_health']=verdict(report['result'],owner,d2_again,d3,plat)
    return result


def capture_object(pairs):
    result = dict(pairs)
    need(len(result) == len(pairs), 'DUPLICATE_JSON_FIELD')
    return result


def read_capture(path):
    need(path.is_file() and not path.is_symlink(), 'CAPTURE_FILE_REQUIRED')
    with path.open('rb') as stream:
        raw = stream.read(MAX_CAPTURE + 1)
    need(len(raw) <= MAX_CAPTURE, 'CAPTURE_TOO_LARGE')
    doc = json.loads(raw.decode('utf-8'), object_pairs_hook=capture_object, parse_float=Decimal)
    need(type(doc) is dict, 'CAPTURE_NOT_OBJECT')
    return doc, hashlib.sha256(raw).hexdigest()


def point_value(key, value):
    """Normalize the platform's numeric text without converting through float."""
    if key in ('sun3_ac_power_w', 'W'):
        if type(value) not in (int, Decimal, str):
            return None
        text = str(value)
        if len(text) > 64 or not re.fullmatch(r'[+-]?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?', text):
            return None
        number = Decimal(text)
        return number if number.is_finite() else None
    if key in ('sun3_operating_state', 'run') and type(value) is int:
        return str(value)
    return value if type(value) is str and value.strip() else None


def capture_profile(doc):
    name = doc.get('queue_profile', 'edgeguard')
    need(type(name) is str and name in QUEUE_PROFILES, 'INVALID_QUEUE_PROFILE')
    return QUEUE_PROFILES[name]


def capture_window(manifest):
    start, end = manifest.get('start_ms'), manifest.get('end_ms')
    session = manifest.get('session_id')
    need(type(session) is str and session.strip(), 'SESSION_REQUIRED')
    need(type(start) is int and type(end) is int and 0 < start < end, 'INVALID_TIME_RANGE')
    return start, end


def expected_points(manifest):
    devices, keys = capture_profile(manifest)
    start, end = capture_window(manifest)
    points = manifest.get('points')
    need(type(points) is list and points, 'EXPECTED_POINTS_REQUIRED')
    expected = {}
    for point in points:
        need(type(point) is dict, 'INVALID_EXPECTED_POINT')
        device, key, ts = point.get('device'), point.get('key'), point.get('ts')
        need(device in devices and key in keys and type(ts) is int and start <= ts <= end,
             'INVALID_EXPECTED_COORDINATE')
        coord = device, key, ts
        need(coord not in expected, 'DUPLICATE_EXPECTED_POINT')
        expected[coord] = point_value(key, point.get('value'))
        need(expected[coord] is not None, 'INVALID_EXPECTED_VALUE')
    groups = Counter((d, k) for d, k, _ in expected)
    need(len(groups) == len(devices) * len(keys), 'INCOMPLETE_EXPECTED_GROUPS')
    return expected, max(groups.values())


def check_sqlite_copy(path):
    need(path.is_file() and not path.is_symlink() and path.stat().st_nlink == 1,
         'SQLITE_REGULAR_COPY_REQUIRED')
    need(not any(os.path.lexists(str(path) + suffix) for suffix in ('-wal', '-shm', '-journal', '.handoff'))
         and not os.path.lexists(path.with_name('data.db.handoff')),
         'SQLITE_SIDECAR_PRESENT')


def sealed_queue(path, seal_path):
    """Read a bounded file image. SQLite itself never opens the source path."""
    seal, seal_hash = read_capture(seal_path)
    capture_window(seal)
    capture_profile(seal)
    need(seal.get('phase') == 'before_send' and seal.get('rotated') is False and
         all(seal.get(k) is True for k in ('stopped', 'persisted', 'fresh_queue', 'complete')),
         'UNCONFIRMED_SQLITE_QUEUE')
    count, digest = seal.get('expected_rows'), seal.get('sqlite_sha256')
    # Every queue row must contribute a point, and all six groups must stay below 300.
    need(type(count) is int and 0 < count <= len(DEVICES) * len(READBACK_KEYS) * 299,
         'INVALID_SEALED_ROW_COUNT')
    need(type(digest) is str and re.fullmatch('[0-9a-f]{64}', digest), 'SQLITE_DIGEST_REQUIRED')
    check_sqlite_copy(path)
    with path.open('rb') as stream:
        image = stream.read(MAX_CAPTURE + 1)
    need(len(image) <= MAX_CAPTURE, 'CAPTURE_TOO_LARGE')
    need(hashlib.sha256(image).hexdigest() == digest, 'SQLITE_DIGEST_MISMATCH')
    need(len(image) >= 100 and image.startswith(b'SQLite format 3\x00'), 'INVALID_SQLITE_HEADER')
    need(image[18:20] == b'\x01\x01', 'SQLITE_ROLLBACK_SNAPSHOT_REQUIRED')
    size = int.from_bytes(image[16:18], 'big')
    page_size = 65536 if size == 1 else size
    need(page_size * int.from_bytes(image[28:32], 'big') == len(image), 'SQLITE_SIZE_MISMATCH')

    rows = []
    with closing(sqlite3.connect(':memory:')) as db:
        need(hasattr(db, 'deserialize'), 'SQLITE_DESERIALIZE_REQUIRED')
        db.deserialize(image)
        db.execute('PRAGMA query_only=ON')
        db.execute('PRAGMA trusted_schema=OFF')
        schema = db.execute("SELECT name,type FROM sqlite_master WHERE type!='index' ORDER BY name").fetchall()
        queue = [('messages', 'table'), ('sqlite_sequence', 'table')]
        if schema == [('gateway_handoff', 'table'), *queue]:
            # Only the upstream writer's one-slot receipt is permitted alongside the queue.
            # It neither adds messages nor attests that every accepted write was persisted.
            ddl, = db.execute("SELECT sql FROM sqlite_master WHERE name='gateway_handoff'").fetchone()
            need(''.join(ddl.lower().split()) ==
                 'createtablegateway_handoff(slotintegerprimarykeycheck(slot=1),tokentextnotnull)',
                 'SQLITE_RECEIPT_SCHEMA')
            receipt = db.execute('SELECT slot,token FROM gateway_handoff LIMIT 2').fetchall()
            need(len(receipt) == 1 and receipt[0][0] == 1 and type(receipt[0][1]) is str and
                 re.fullmatch('[0-9a-fA-F]{64}', receipt[0][1]), 'SQLITE_RECEIPT_INVALID')
        else:
            need(schema == queue, 'SQLITE_QUEUE_SCHEMA')
        columns = [tuple(row[1:]) for row in db.execute('PRAGMA table_xinfo(messages)')]
        need(columns == [('id', 'INTEGER', 0, None, 1, 0), ('timestamp', 'INTEGER', 1, None, 0, 0),
                         ('message', 'TEXT', 1, None, 0, 0)], 'SQLITE_QUEUE_COLUMNS')
        ddl, = db.execute("SELECT sql FROM sqlite_master WHERE name='messages'").fetchone()
        need(re.search(r'\bAUTOINCREMENT\b', ddl, re.I), 'SQLITE_QUEUE_AUTOINCREMENT')
        need(db.execute('PRAGMA integrity_check').fetchall() == [('ok',)], 'SQLITE_INTEGRITY_FAILED')
        bounds = db.execute('SELECT min(id),max(id),count(*) FROM messages').fetchone()
        sequence = db.execute('SELECT name,seq,typeof(seq) FROM sqlite_sequence').fetchall()
        need(bounds == (1, count, count) and sequence == [('messages', count, 'integer')],
             'SQLITE_BATCH_MISMATCH')
        # SQLite affinities alone do not prevent TEXT timestamps or BLOB payloads.
        for row_id, inserted, text in db.execute('SELECT id,timestamp,message FROM messages ORDER BY id'):
            need(type(inserted) is int and inserted > 0 and type(text) is str, 'INVALID_SQLITE_ROW')
            message = json.loads(text, object_pairs_hook=capture_object, parse_float=Decimal)
            rows.append([row_id, message])
    check_sqlite_copy(path)
    with path.open('rb') as stream:
        need(stream.read(len(image) + 1) == image, 'SQLITE_COPY_CHANGED')
    return dict(seal, first_id=1, last_id=count, rows=rows), digest, seal_hash


def freeze_queue(source, output, *, seal=None):
    """Flatten either a decoded export or a verified, detached queue image."""
    binding = {}
    if seal is None:
        doc, digest = read_capture(source)
    else:
        doc, digest, seal_hash = sealed_queue(source, seal)
        binding = dict(sqlite_sha256=digest, seal_sha256=seal_hash)
    devices, keys = capture_profile(doc)
    need(doc.get('phase') == 'before_send' and doc.get('complete') is True, 'UNCONFIRMED_QUEUE')
    first, last, rows = doc.get('first_id'), doc.get('last_id'), doc.get('rows')
    need(type(first) is int and type(last) is int and 0 < first <= last and
         type(rows) is list and len(rows) == last - first + 1, 'INCOMPLETE_QUEUE_RANGE')
    scope = {key: doc.get(key) for key in ('session_id', 'start_ms', 'end_ms')}
    points = []
    unqueried = 0
    for index, row in enumerate(rows, first):
        need(type(row) is list and len(row) == 2 and type(row[0]) is int and row[0] == index,
             'QUEUE_ID_GAP_OR_REPEAT')
        message = row[1]
        need(type(message) is dict and message.get('deviceName') in devices, 'INVALID_QUEUE_DEVICE')
        telemetry = message.get('telemetry')
        need(type(telemetry) is list and telemetry, 'TELEMETRY_REQUIRED')
        for item in telemetry:
            need(type(item) is dict and type(item.get('ts')) is int, 'PUBLISH_TIMESTAMP_REQUIRED')
            values = item.get('values')
            need(type(values) is dict and values, 'INVALID_QUEUE_VALUES')
            # The source can carry more tags than the three requested by E2E01.
            selected = values.keys() & keys
            need(selected, 'NO_REQUESTED_TELEMETRY')
            if seal is not None:
                need(len(selected) == len(values), 'UNEXPECTED_SQLITE_KEY')
            unqueried += len(values) - len(selected)
            for key in sorted(selected):
                value = values[key]
                if key == keys[0] and type(value) is Decimal:
                    value = str(value)  # preserve numeric precision in the frozen JSON
                points.append(dict(device=message['deviceName'], key=key, ts=item['ts'], value=value))
    manifest = dict(scope, queue_profile=doc.get('queue_profile', 'edgeguard'), queue_sha256=digest,
                    first_id=first, last_id=last, unqueried_values=unqueried, points=points, **binding)
    _, largest_group = expected_points(manifest)
    need(largest_group < 300, 'EXPECTED_WINDOW_TOO_LARGE')
    encoded = (json.dumps(manifest, sort_keys=True, allow_nan=False) + '\n').encode()
    need(len(encoded) <= MAX_CAPTURE, 'CAPTURE_TOO_LARGE')
    fingerprint = hashlib.sha256(encoded).hexdigest()
    template = dict(scope, expected_sha256=fingerprint, agg='NONE', limit=300, complete=False, devices={})
    # Validate everything before creating a new directory. Publish the manifest last.
    output.mkdir(mode=0o700)
    with (output / 'snapshot.json').open('xb') as stream:
        stream.write((json.dumps(template, sort_keys=True) + '\n').encode())
    with (output / 'expected.json').open('xb') as stream:
        stream.write(encoded)
    return dict(verdict='FROZEN', rows=len(rows), expected=len(points), unqueried_values=unqueried,
                queue_sha256=digest, expected_sha256=fingerprint, **binding)


def strict_readback(expected_path, snapshot_path):
    manifest, fingerprint = read_capture(expected_path)
    expected, largest_group = expected_points(manifest)
    snapshot, snapshot_sha = read_capture(snapshot_path)
    start, end = manifest['start_ms'], manifest['end_ms']
    need(snapshot.get('expected_sha256') == fingerprint, 'MANIFEST_HASH_MISMATCH')
    need(snapshot.get('session_id') == manifest['session_id'] and
         all(type(snapshot.get(k)) is int and snapshot[k] == manifest[k] for k in ('start_ms', 'end_ms')),
         'CAPTURE_SCOPE_MISMATCH')
    limit = snapshot.get('limit')
    need(snapshot.get('agg') == 'NONE' and type(limit) is int and 0 < limit <= 300,
         'UNSUPPORTED_QUERY')
    devices = snapshot.get('devices')
    required_devices, _ = capture_profile(manifest)
    need(snapshot.get('complete') is True and type(devices) is dict and set(required_devices) <= devices.keys(),
         'INCOMPLETE_CAPTURE')

    observed = defaultdict(list)
    counts = dict.fromkeys(('rows', 'matched', 'missing', 'extra', 'duplicates', 'conflicts',
                            'wrong', 'nulls', 'invalid', 'outside'), 0)
    examples = []

    def issue(kind, coord, n=1):
        counts[kind] += n
        if len(examples) < 12:
            device, key, ts = coord
            examples.append(dict(issue=kind, device=device, key=key, ts=ts))

    for device, payload in devices.items():
        need(type(payload) is dict, 'INVALID_DEVICE_RESPONSE')
        for key, rows in payload.items():
            need(type(rows) is list, 'INVALID_KEY_RESPONSE')
            # Limit applies per key, before filtering nulls, duplicates or times.
            if len(rows) >= limit:
                return dict(verdict='BLOCKED', reason='QUERY_LIMIT_REACHED',
                            saturated=dict(device=device, key=key, rows=len(rows), limit=limit))
            counts['rows'] += len(rows)
            for row in rows:
                need(type(row) is dict and type(row.get('ts')) is int, 'INVALID_OBSERVED_COORDINATE')
                ts = row['ts']
                if not start <= ts <= end:
                    counts['outside'] += 1
                    continue
                coord = device, key, ts
                value = point_value(key, row.get('value'))
                if value is None:
                    issue('nulls' if 'value' in row and row['value'] is None else 'invalid', coord)
                observed[coord].append(value)
    need(largest_group < limit, 'EXPECTED_WINDOW_TOO_LARGE')

    for coord in sorted(expected.keys() | observed.keys()):
        values = observed.get(coord)
        if not values:
            issue('missing', coord)
            continue
        if len(values) > 1:
            issue('duplicates', coord, len(values) - 1)
        distinct = set(values) - {None}
        if len(distinct) > 1:
            issue('conflicts', coord)
        if coord not in expected:
            issue('extra', coord)
        elif len(distinct) == 1 and None not in values:
            if expected[coord] in distinct:
                counts['matched'] += 1
            else:
                issue('wrong', coord)
    passed = counts['matched'] == len(expected) and not counts['duplicates'] and not counts['extra']
    return dict(verdict='PASS' if passed else 'FAIL', session_id=manifest['session_id'],
                start_ms=start, end_ms=end, expected_sha256=fingerprint, snapshot_sha256=snapshot_sha,
                expected=len(expected), examples=examples, **counts)


def readback_command(args):
    # Deliberately separate from assess(): a historical capture cannot prove live health.
    sqlite_freeze = args.freeze_sqlite or args.seal
    freeze = sqlite_freeze or args.freeze_queue or args.out_dir
    scope = 'OFFLINE_QUEUE_EXPORT' if freeze else 'OFFLINE_REST_SNAPSHOT'
    if sqlite_freeze:
        scope = 'OFFLINE_SQLITE_QUEUE'
    result = {'schema': 'edgeguard.product.readback_quality.v1', 'scope': scope}
    try:
        if freeze:
            need(args.out_dir and not (args.strict_readback or args.expected or args.snapshot),
                 'FREEZE_INPUT_REQUIRED')
            if sqlite_freeze:
                need(args.freeze_sqlite and args.seal and not args.freeze_queue, 'SQLITE_SEAL_REQUIRED')
            else:
                need(args.freeze_queue, 'FREEZE_INPUT_REQUIRED')
            result.update(freeze_queue(args.freeze_sqlite or args.freeze_queue, args.out_dir, seal=args.seal))
        else:
            need(args.strict_readback and args.expected and args.snapshot, 'READBACK_INPUT_REQUIRED')
            result.update(strict_readback(args.expected, args.snapshot))
    except FileExistsError:
        result.update(verdict='BLOCKED', reason='OUTPUT_EXISTS')
    except (Blocked, OSError, ValueError, InvalidOperation, RecursionError, sqlite3.Error) as exc:
        result.update(verdict='BLOCKED', reason=str(exc) if isinstance(exc, Blocked) else 'INVALID_CAPTURE')
    print(json.dumps(result, sort_keys=True))
    return {'FROZEN': 0, 'PASS': 0, 'FAIL': 1, 'BLOCKED': 2}[result['verdict']]


def main():
    p=argparse.ArgumentParser(description='EdgeGuard business health and offline telemetry acceptance')
    p.add_argument('--root',type=Path,default=Path.home()/'projects/edgeguard')
    p.add_argument('--freshness-seconds',type=int,default=60)
    p.add_argument('--diagnosis-lag-seconds',type=int,default=30)
    p.add_argument('--strict-readback', action='store_true', help='Only reconcile two offline captures')
    p.add_argument('--expected', type=Path, help='Frozen sender manifest JSON')
    p.add_argument('--snapshot', type=Path, help='Complete unaggregated REST capture JSON')
    p.add_argument('--freeze-queue', type=Path, help='Pre-send queue export JSON (never a database)')
    p.add_argument('--freeze-sqlite', type=Path, help='Detached pre-send SQLite copy only, no WAL or sidecars')
    p.add_argument('--seal', type=Path, help='Independent JSON receipt for the frozen SQLite copy')
    p.add_argument('--out-dir', type=Path, help='New directory for the frozen manifest and snapshot template')
    a=p.parse_args()
    if a.strict_readback or a.expected or a.snapshot or a.freeze_queue or a.freeze_sqlite or a.seal or a.out_dir:
        return readback_command(a)
    try:
        need(15<=a.freshness_seconds<=600,'FRESHNESS_BOUND_INVALID')
        need(10<=a.diagnosis_lag_seconds<=600,'DIAGNOSIS_LAG_BOUND_INVALID')
        value=assess(a.root,int(time.time()*1000),a.freshness_seconds,a.diagnosis_lag_seconds)
        print(json.dumps(value,ensure_ascii=False,sort_keys=True,indent=2))
    except (Blocked,sqlite3.Error,OSError,ValueError,KeyError,TypeError,
            json.JSONDecodeError,subprocess.SubprocessError) as exc:
        code=str(exc) if isinstance(exc,Blocked) else type(exc).__name__
        print('EDGEGUARD_BUSINESS_HEALTH=BLOCKED_'+code,file=sys.stderr)
        return 2
    return 0


if __name__=='__main__':
    sys.exit(main())
