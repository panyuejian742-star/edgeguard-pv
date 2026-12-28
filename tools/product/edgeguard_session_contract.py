#!/usr/bin/env python3
"""EdgeGuard product-session evidence contract, currently P2-B6 rule-only sessions.

No Gateway, MQTT, ThingsBoard query, HTTP server, LLM, SQLite writes, or file writes.
Reuses installed and SHA-pinned P2B6 Bridge and V2 readonly source validators.
This is a product data contract, NOT a replacement diagnostic or a new run entrypoint.
"""
from __future__ import annotations

import argparse
from contextlib import closing
import hashlib
import importlib
import json
from pathlib import Path
import re
import sqlite3
import sys

BASE = Path('stage1db/p1-product-candidate')
SESSION_RE = re.compile(r'^EdgeGuard_D2_Resident_FC03_\d{8}T\d{6}_\d+$')
BRIDGE_VIEW_SHA = '574f04d7a93321e66956f8254b0b2f2df3feb38cf919d4104e8693039924f901'
BRIDGE_CORE_SHA = '18034e95a9408cc43c07859f43664bdf0b76ffec90aabddf44c111561058cc13'
REVIEW_SHA = 'e555da794a8e243a0ffe161de8c8211e1d33732c6fd90b437d66419cbfd90183'
D3_API_SHA = '79e9e61ffea75dcdfec6887e22d4d8986dd25fcaab761ab47619736788092ac3'
RULE_STATUSES = frozenset({'MODEL_NOT_REQUIRED','MODEL_DISABLED_RULE_ONLY','MODEL_BUDGET_EXHAUSTED_RULE_ONLY'})
REQUIRED_CHECKS = frozenset({
    'a_fc03_good_during_fault','a_fc03_good_during_recovery',
    'a_no_d2_transition_since_fault','a_no_non_good_fc03_in_both_windows',
    'b_fault_fc03_observed','b_fault_rule_transition',
    'b_latest_rule_verdict_recovered','b_recovery_fc03_good_observed',
    'b_recovery_rule_transition_after_clear','b_staleness_rule_transition',
    'tbce_recovery_telemetry_both_devices'
})
DEVICE_A = 'edgeguard-demo-inverter'
DEVICE_B = 'edgeguard-demo-inverter-B'


class Blocked(ValueError):
    pass


def need(condition, code):
    if not condition:
        raise Blocked(code)


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def ensure_regular_under(root: Path, path: Path, limit: int) -> Path:
    root = root.resolve(strict=True)
    absolute = path.absolute()
    need(absolute.is_relative_to(root), 'PATH_OUTSIDE_PROJECT')
    current = root
    for component in absolute.relative_to(root).parts:
        current = current/component
        need(not current.is_symlink(), 'SOURCE_SYMLINK_BLOCKED')
    need(absolute.is_file() and absolute.stat().st_size <= limit, 'SOURCE_MISSING_OR_OVERSIZE')
    return absolute


def load_existing_sources(root: Path):
    folder = root/BASE/'EdgeGuard_D3_Event_Bridge_20261023'
    for name, expected in (
        ('bridge_view.py', BRIDGE_VIEW_SHA),
        ('edgeguard_d3_event_bridge.py', BRIDGE_CORE_SHA),
        ('edgeguard_review.py', REVIEW_SHA),
        ('edgeguard_d3_api.py', D3_API_SHA),
    ):
        path = ensure_regular_under(root, folder/name, 512_000)
        need(sha(path.read_bytes()) == expected, 'SOURCE_PIN_MISMATCH_'+name)
    # Ensure these existing modules, not a global Python package with the same name.
    sys.path.insert(0, str(folder))
    try:
        bridge_view = importlib.import_module('bridge_view')
        bridge = importlib.import_module('edgeguard_d3_event_bridge')
        need(Path(bridge_view.__file__).resolve()==(folder/'bridge_view.py').resolve(), 'VIEW_MODULE_WRONG_SOURCE')
        need(Path(bridge.__file__).resolve()==(folder/'edgeguard_d3_event_bridge.py').resolve(), 'BRIDGE_MODULE_WRONG_SOURCE')
        return bridge_view, bridge
    finally:
        sys.path.pop(0)


def validate_report(report: dict):
    need(type(report) is dict and report.get('schema')=='edgeguard.p2b6.coordinated_session.v1',
         'REPORT_SCHEMA_UNSUPPORTED')
    need(report.get('result')=='PASS_RULE_DIAGNOSIS_LINKED_ONLY','REPORT_NOT_ACCEPTED')
    requirements = {
        'fault_triggered': True, 'fault_control_cleared': True,
        'gateway_shutdown':'CONFIRMED','bridge_shutdown':'CONFIRMED',
        'lock_release':'CONFIRMED','secret_config_removed':True,
        'd3_settlement':'CONFIRMED','model_requests':0,
    }
    for key, expected in requirements.items():
        need(type(report.get(key)) is type(expected) and report[key] == expected,
             'REPORT_CONTROL_NOT_CONFIRMED_'+key)
    need(report.get('d2_drain',{}).get('result')=='PASS','D2_DRAIN_NOT_CONFIRMED')
    guard=report.get('device_guardrails')
    need(type(guard) is dict and guard.get('result')=='PASS_SIMULATED_RULE_EVIDENCE',
         'GUARDRAIL_RESULT_NOT_CONFIRMED')
    checks=guard.get('checks')
    need(type(checks) is dict and REQUIRED_CHECKS.issubset(checks) and
         all(checks[x] is True for x in REQUIRED_CHECKS), 'DEVICE_GUARDRAIL_INCOMPLETE')
    counts=report.get('platform_after_recovery')
    need(type(counts) is dict and all(type(counts.get(x)) is int and counts[x]>0
        for x in (DEVICE_A,DEVICE_B)), 'PLATFORM_RECOVERY_READBACK_NOT_RECORDED')
    for key in ('d2_transition_count','d3_records','d3_watermark'):
        need(type(report.get(key)) is int and report[key]>0, 'REPORT_INVALID_'+key)
    need(report['d2_transition_count']==report['d3_records']==report['d3_watermark'],
         'REPORT_D2_D3_COUNTS_MISMATCH')
    need(report.get('d3_provenance',{}).get('records')==report['d3_records'],
         'REPORT_D3_PROVENANCE_MISMATCH')


def assemble(report: dict, report_sha: str, run_name: str, linked: list[dict],
             rendered: dict) -> dict:
    """Pure product contract: source-bound facts, plus clearly labeled report assertions."""
    validate_report(report)
    need(type(linked) is list and len(linked)==report['d3_records'], 'D3_LINKED_COUNT_MISMATCH')
    need(type(rendered) is dict and rendered.get('count')==len(linked) and
         rendered.get('truncated_to_latest')==30, 'PRESENTATION_COUNT_OR_LIMIT_INVALID')
    need(rendered.get('review_schema') in ('NOT_INITIALIZED','INITIALIZED'),
         'REVIEW_SCHEMA_UNVERIFIED')
    by_id={it.get('transition_id'):it for it in rendered.get('items',[])}
    need(len(by_id)==len(linked),'PRESENTATION_DUPLICATE_ID')
    timeline=[]
    last_id=0
    for rec in linked:
        tid=rec['transition_id']; ui=by_id.get(tid)
        need(type(tid) is int and tid>last_id and type(ui) is dict,
             'RECORD_ORDER_OR_PRESENTATION_MISMATCH')
        last_id=tid
        need(rec['device_id']==DEVICE_B and rec['model_status'] in RULE_STATUSES,
             'RECORD_SCOPE_NOT_RULE_ONLY_B')
        need(ui.get('device_id')==rec['device_id'] and
             ui.get('at_ms')==rec['at_ms'] and ui.get('current')==rec['current'] and
             ui.get('model_status')==rec['model_status'] and
             ui.get('review_state')=='RULE_ONLY' and
             ui.get('review_audit_seq') is None and
             ui.get('physical_root_cause_verified') is False,
             'PRESENTATION_SOURCE_OR_REVIEW_CONFLICT')
        rules=ui.get('claims_verified_by_rules')
        need(type(rules) is list and len(rules)>=1 and
             all(type(c) is dict and c.get('certainty') in ('OBSERVED','ASSOCIATED') and
                 type(c.get('evidence_ids')) is list and
                 bool(c['evidence_ids']) and
                 set(c['evidence_ids']).issubset(set(rec['evidence_ids'])) for c in rules),
             'RULE_CLAIMS_INVALID')
        timeline.append({
            'transition_id':tid, 'at_ms':rec['at_ms'], 'device_id':rec['device_id'],
            'previous':rec['previous'], 'current':rec['current'],
            'model_status':rec['model_status'], 'review_state':'RULE_ONLY',
            'rules':[{k:c[k] for k in ('code','certainty','statement_cn','evidence_ids')}
                     for c in rules],
            'evidence_ids':rec['evidence_ids'],
            'd2_snapshot_sha256_verified':True,
            'physical_root_cause_verified':False,
        })
    expected = report['d3_provenance'].get('transitions')
    need(type(expected) is list and len(expected)==len(timeline), 'REPORT_PROVENANCE_TRANSITIONS_MISSING')
    for a,b in zip(expected,timeline):
        need(a.get('id')==b['transition_id'] and a.get('device')==b['device_id'] and
             a.get('at_ms')==b['at_ms'] and a.get('new_verdict')==b['current'],
             'REPORT_VS_SOURCE_TRANSITIONS_MISMATCH')
    return {
        'schema':'edgeguard.product.session_evidence.v1',
        'session':{
            'id':run_name,'scope':'HISTORICAL_BOUNDED_SIMULATED_FC03',
            'result':report['result'],'result_source_sha256':report_sha,
            'gateway_currently_online_verified':False,
            'model_requests':0,
        },
        'device_outcomes':[
            {'device_id':DEVICE_A,'fault_window':'GOOD_OBSERVED',
             'recovery_window':'GOOD_OBSERVED','source':'SESSION_DEVICE_GUARDRAILS'},
            {'device_id':DEVICE_B,'fault_window':'FC03_ERROR_AND_STALENESS_OBSERVED',
             'recovery_window':'VALID_COLLECTION_RECOVERED','source':'SESSION_AND_D2_D3_EVIDENCE'},
        ],
        'timeline':timeline,
        'platform':{
            'backend':'LOCAL_REAL_THINGSBOARD_CE_WITH_SIMULATED_DEVICES',
            'recovery_window_telemetry_counts_from_completed_run':{
                DEVICE_A:report['platform_after_recovery'][DEVICE_A],
                DEVICE_B:report['platform_after_recovery'][DEVICE_B]},
            'source':'PRIOR_SESSION_REPORT','fresh_platform_query_performed':False,
        },
        'audit':{
            'review_state':'RULE_ONLY_NO_MODEL_DRAFT',
            'review_schema':rendered['review_schema'],
            'human_decision_made_in_this_session':False,
            'model_result_reused_from_historical_frozen_snapshot':False,
        },
        'integrity':{
            'd2_d3_transition_and_snapshot_verified':True,
            'd2_d3_count':len(timeline),
            'gateway_shutdown':report['gateway_shutdown'],
            'bridge_shutdown':report['bridge_shutdown'],
            'd2_drain':report['d2_drain']['result'],
            'd3_settlement':report['d3_settlement'],
            'lock_release':report['lock_release'],
        },
        'limits':[
            'SIMULATED_DEVICE_NOT_PHYSICAL_INVERTER',
            'RULE_ASSOCIATION_NOT_PHYSICAL_ROOT_CAUSE',
            'NO_LIVE_GATEWAY_PROCESS_HEALTH_ASSERTION',
            'NO_NEW_THINGSBOARD_READBACK',
            'NO_REAL_HUMAN_REVIEW_DECISION',
        ],
    }


def read_contract(root: Path, session_dir: Path) -> dict:
    need(root.is_dir() and not root.is_symlink(),'PROJECT_ROOT_INVALID')
    root=root.resolve(strict=True)
    need(SESSION_RE.fullmatch(session_dir.name) is not None,'SESSION_DIRECTORY_NAME_INVALID')
    expected=root/BASE/session_dir.name
    need(session_dir.absolute()==expected,'SESSION_NOT_UNDER_EXPECTED_PRODUCT_ROOT')
    report_path=ensure_regular_under(root,expected/'p2b6_final_result.json',512_000)
    ledger=ensure_regular_under(root,expected/'d2_live_ledger.sqlite3',64*1024*1024)
    store=ensure_regular_under(root,expected/'p2b6_d3/d3_event_bridge.sqlite3',32*1024*1024)
    raw=report_path.read_bytes()
    try: report=json.loads(raw)
    except (ValueError,UnicodeDecodeError) as exc:raise Blocked('REPORT_NOT_VALID_JSON') from exc
    validate_report(report)
    view,bridge=load_existing_sources(root)
    # Validate D3 source-binding identity via the installed, already-used BridgeReader.
    reader=view.BridgeReader(root,ledger,store)
    rendered=reader.list()
    with closing(bridge.validate_store(root,ledger,store,readonly=True)[0]) as out:
        rows=out.execute('SELECT transition_id,at_ms,device_id,status,snapshot_sha256,body_json '
                         'FROM record ORDER BY transition_id').fetchall()
        meta=dict(out.execute('SELECT key,value FROM meta'))
    need(len(rows)==report['d3_records'] and
         int(meta.get('watermark',-1))==len(rows) and
         int(meta.get('model_calls',-1))==0, 'D3_STORE_SETTLEMENT_DIFFERENT')
    linked=[]
    with closing(bridge.reader(root,ledger)) as src:
        origins=src.execute('SELECT id,device,at_ms,old_verdict,new_verdict,'
            'trigger_evidence_id,evidence_refs_json FROM transition ORDER BY id').fetchall()
        need(len(origins)==len(rows),'D2_D3_LIVE_COUNT_CHANGED')
        for (tid,at,device,status,snapshot,body_json),source_row in zip(rows,origins):
            item=bridge.check_transition(src,source_row)
            need((tid,at,device)==(item['transition_id'],item['at_ms'],item['device_id']),
                 'D2_D3_IDENTITY_OR_TIME_DIFFERENT')
            need(snapshot==sha(bridge.canonical(item)), 'D3_SNAPSHOT_SHA_MISMATCH')
            body=json.loads(body_json)
            need(type(body) is dict and body.get('model_status')==status and
                 body.get('transition_id')==tid and body.get('at_ms')==at and
                 body.get('device_id')==device and body.get('physical_root_cause_verified') is False,
                 'D3_BODY_SOURCE_INCONSISTENT')
            linked.append({'transition_id':tid,'device_id':device,'at_ms':at,
                'previous':item['previous'],'current':item['current'],
                'model_status':status,'evidence_ids':item['evidence_ids']})
    return assemble(report,sha(raw),expected.name,linked,rendered)


def main():
    p=argparse.ArgumentParser(description='Read-only historical P2-B6 product-session evidence binding')
    p.add_argument('--root',type=Path,default=Path.home()/'projects/edgeguard')
    p.add_argument('--session-dir',type=Path,required=True)
    a=p.parse_args()
    try:
        payload=read_contract(a.root,a.session_dir)
        print(json.dumps(payload,ensure_ascii=False,indent=2,sort_keys=True))
    except (Blocked,OSError,ValueError,KeyError,TypeError,ImportError,RuntimeError,sqlite3.Error) as exc:
        code=str(exc) if isinstance(exc,Blocked) else type(exc).__name__
        print('EDGEGUARD_PRODUCT_SESSION=BLOCKED_'+code,file=sys.stderr)
        raise SystemExit(2) from None


if __name__=='__main__':
    main()
