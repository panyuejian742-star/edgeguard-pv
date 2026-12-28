#!/usr/bin/env python3
"""EdgeGuard delivery-baseline identity and historical-evidence check; read-only.

No importing any EdgeGuard runtime, Gateway/API startup, sockets, containers, model calls,
SQLite schema changes, file repairs, modifications to frozen evidence or secrets access.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys

MANIFEST = Path(__file__).resolve().parent / 'BASELINE_MANIFEST.json'
SCHEMA = 'edgeguard.product_delivery_baseline.v1'
HEXDIGEST = re.compile(r'^[0-9a-f]{64}$')

class Invalid(Exception):
    pass

def sha256(path: Path) -> str:
    h=hashlib.sha256()
    with path.open('rb') as fd:
        for part in iter(lambda: fd.read(128*1024),b''):
            h.update(part)
    return h.hexdigest()

def read_manifest(path=MANIFEST):
    m=json.loads(path.read_text('utf-8'))
    if m.get('schema') != SCHEMA or not isinstance(m.get('component_files'),dict):
        raise Invalid('MANIFEST_SCHEMA_INVALID')
    for rel,rec in m['component_files'].items():
        p=Path(rel)
        if p.is_absolute() or '..' in p.parts or not p.parts or '\\' in rel or '\x00' in rel:
            raise Invalid('MANIFEST_RELATIVE_PATH_INVALID')
        if not isinstance(rec,dict) or not isinstance(rec.get('sha256'),str) or not HEXDIGEST.fullmatch(rec['sha256']):
            raise Invalid('MANIFEST_DIGEST_INVALID')
    return m

def within_tree_no_links(root:Path, rel:str):
    cur=root
    for p in Path(rel).parts:
        cur=cur/p
        if cur.is_symlink():
            return False
    return True

def verify_sources(root: Path, m: dict):
    problems=[]
    for rel, spec in m['component_files'].items():
        if not within_tree_no_links(root,rel):
            problems.append(('SYMLINK',rel)); continue
        target=root/rel
        try:
            if not target.is_file():
                problems.append(('MISSING',rel))
            elif sha256(target)!=spec['sha256']:
                problems.append(('SHA256_MISMATCH',rel))
        except (OSError,ValueError):
            problems.append(('UNREADABLE',rel))
    return problems

def uri_connect_readonly(p:Path):
    # SQLite read-only uri; PRAGMA query_only=ON; never 'connect' a nonexistent DB.
    con=sqlite3.connect(p.as_uri()+'?mode=ro&immutable=1',uri=True,timeout=1)
    con.execute('PRAGMA query_only=ON')
    return con

def inspect_sqlite(p:Path, kind:str):
    if not p.is_file() or p.is_symlink() or p.stat().st_size>64*1024*1024:
        return {'status':'NOT_CHECKED_MISSING_LINKED_OR_OVERSIZE'}
    # Never read a database with a pending WAL using immutable mode; that could
    # silently omit uncheckpointed records from the reported count.
    if Path(str(p)+'-wal').exists():
        return {'status':'NOT_CHECKED_WAL_REQUIRES_STABLE_SNAPSHOT'}
    try:
        with uri_connect_readonly(p) as con:
            if kind=='d2':
                count=int(con.execute('SELECT COUNT(*) FROM transition').fetchone()[0])
                return {'status':'READONLY_COUNTED','transitions':count}
            count=int(con.execute('SELECT COUNT(*) FROM record').fetchone()[0])
            meta=dict(con.execute('SELECT key,value FROM meta').fetchall())
            tables={r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'review_%'")}
            return {'status':'READONLY_COUNTED','records':count,
                    'review_schema':'PRESENT' if {'review_meta','review_decision','review_audit'}.issubset(tables) else 'NOT_INITIALIZED',
                    'watermark':meta.get('watermark','UNKNOWN'),
                    'source_ledger_path':meta.get('source_ledger_path','UNKNOWN')}
    except (OSError,sqlite3.Error,ValueError):
        return {'status':'READONLY_SQLITE_INSPECTION_UNAVAILABLE'}

def inspect_receipt(root: Path, m: dict):
    rel=m['known_session']
    p=root/rel
    if not within_tree_no_links(root,rel) or not p.is_file():
        return {'status':'HISTORICAL_RECEIPT_NOT_AVAILABLE'}
    try:
        if p.stat().st_size>16384:
            return {'status':'HISTORICAL_RECEIPT_TOO_LARGE'}
        data=json.loads(p.read_text('utf-8'))
        if not isinstance(data,dict) or data.get('schema')!='edgeguard.integrated_session.v1':
            return {'status':'HISTORICAL_RECEIPT_SCHEMA_INVALID'}
        ret={'status':'RECEIPT_READ','recorded_result':str(data.get('result','UNKNOWN')),
             'recorded_version':'PRE_P0' if (
              data.get('d3_bridge_source_sha256')==m['historical_session_original_sources']['bridge'] and
              data.get('normal_source_sha256')==m['historical_session_original_sources']['normal'])
                else 'NOT_RECOGNIZED_AS_KNOWN_HISTORICAL_VERSIONS'}
        for field,kind in (('d2_ledger','d2'),('d3_store','d3')):
            value=data.get(field)
            if not isinstance(value,str):
                ret[kind]={'status':'MISSING_RECEIPT_FIELD'};continue
            source=Path(value)
            if not source.is_absolute() or not source.is_relative_to(root) or not within_tree_no_links(root,str(source.relative_to(root))):
                ret[kind]={'status':'SOURCE_PATH_OUT_OF_ROOT_OR_LINKED'}; continue
            if kind=='d3' and source.parent!=p.parent:
                ret[kind]={'status':'STORE_NOT_OWNED_BY_SESSION'};continue
            ret[kind]=inspect_sqlite(source,kind)
        if ret.get('d3',{}).get('status')=='READONLY_COUNTED':
            # Source path is metadata not an authority independent of the ledger.
            recorded_ledger=data.get('d2_ledger')
            ret['d3_source_path_consistent']=ret['d3']['source_ledger_path']==recorded_ledger
            ret['d3'].pop('source_ledger_path',None)  # avoid unnecessary paths in output
        return ret
    except (OSError,TypeError,ValueError,UnicodeError):
        return {'status':'HISTORICAL_RECEIPT_UNREADABLE_OR_INVALID'}

def check_upstream(repo:Path | None, expected:str):
    if repo is None:
        return 'NOT_CHECKED_REPO_PATH_NOT_PROVIDED'
    if not repo.is_dir():
        return 'BLOCKED_UPSTREAM_REPO_NOT_FOUND'
    try:
        env=os.environ.copy();env['GIT_OPTIONAL_LOCKS']='0';env['GIT_TERMINAL_PROMPT']='0'
        result=subprocess.run(['git','-C',str(repo),'rev-parse','HEAD'],capture_output=True,
                              text=True,timeout=5,check=False,env=env)
        if result.returncode!=0:
            return 'BLOCKED_UPSTREAM_GIT_UNREADABLE'
        return 'MATCH' if result.stdout.strip()==expected else 'BLOCKED_UPSTREAM_COMMIT_MISMATCH'
    except (OSError,subprocess.TimeoutExpired):
        return 'BLOCKED_UPSTREAM_GIT_UNAVAILABLE'

def analyze(root:Path, m:dict, upstream_git:Path|None=None):
    if not root.is_dir() or root.is_symlink():
        raise Invalid('PROJECT_ROOT_INVALID')
    # Verifies the project tree without following symlinks inside configured component paths.
    failures=verify_sources(root,m)
    py=root/m['expected_runtime_venv']
    env='PRESENT' if py.is_file() else 'MISSING'
    receipt=inspect_receipt(root,m)
    upstream=check_upstream(upstream_git,m['upstream']['git_commit_expected'])
    return {
      'schema':SCHEMA,
      'source_pins_total':len(m['component_files']),
      'source_pins_valid':len(m['component_files'])-len(failures),
      'source_failures':[{'reason':code,'file':name} for code,name in failures],
      'venv_python':env,
      'upstream_git':upstream,
      'historical_session':receipt,
      'code_baseline':'PASS_PINNED' if not failures and env=='PRESENT' else 'BLOCKED',
      'unattended_production':'BLOCKED_NOT_YET_VERIFIED',
      'web_review_state':'PINNED_READONLY_PROJECTION_CANDIDATE_NOT_ONSITE_VALIDATED',
      'human_review':'LOCAL_CLI_ONLY;NO_ACTUAL_DECISIONS_IN_KNOWN_SESSION',
      'inspection_side_effects':'NO_GATEWAY_NO_MODEL_NO_HTTP_WRITE_NO_D2_WRITE',
    }

def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root',type=Path,default=Path.home()/'projects/edgeguard')
    ap.add_argument('--upstream-git',type=Path,help='optional existing Git checkout; do not guess or fetch')
    ap.add_argument('--json',action='store_true',help='print only the same redacted status in JSON')
    args=ap.parse_args(argv)
    try:
        m=read_manifest()
        result=analyze(args.root,m,args.upstream_git)
    except (OSError,Invalid,ValueError,json.JSONDecodeError) as exc:
        print('EDGEGUARD_BASELINE_BLOCKED='+str(exc) if isinstance(exc,Invalid)
              else 'EDGEGUARD_BASELINE_BLOCKED='+type(exc).__name__)
        return 2
    if args.json:
        print(json.dumps(result,indent=2,ensure_ascii=False,sort_keys=True))
    else:
        print('EDGEGUARD_BASELINE_SOURCE_PINS='+str(result['source_pins_valid'])+'/'+str(result['source_pins_total']))
        for fail in result['source_failures']:
            print('EDGEGUARD_BASELINE_FILE_BLOCKED='+fail['reason']+' '+fail['file'])
        print('EDGEGUARD_BASELINE_CODE='+result['code_baseline'])
        print('EDGEGUARD_BASELINE_PY_ENV='+result['venv_python'])
        print('EDGEGUARD_UPSTREAM_GIT='+result['upstream_git'])
        receipt=result['historical_session']
        print('EDGEGUARD_HISTORICAL_SESSION='+receipt['status'])
        if receipt['status']=='RECEIPT_READ':
            print('HISTORICAL_RECORDED_RESULT='+receipt['recorded_result'])
            print('HISTORICAL_SOURCE_VERSION='+receipt['recorded_version'])
            print('HISTORICAL_D2='+str(receipt.get('d2',{})))
            print('HISTORICAL_D3='+str(receipt.get('d3',{})))
            if 'd3_source_path_consistent' in receipt:
                print('HISTORICAL_D3_SOURCE_PATH_CONSISTENT='+str(receipt['d3_source_path_consistent']))
        print('EDGEGUARD_WEB_REVIEW='+result['web_review_state'])
        print('EDGEGUARD_RELEASE_CLASS=SUPERVISED_BOUNDED_CANDIDATE')
        print('EDGEGUARD_UNATTENDED_PRODUCTION='+result['unattended_production'])
        print('EDGEGUARD_BASELINE_READONLY=YES;MODEL_REQUESTS=0;D2_WRITES=0;GATEWAY_START=NO')
    # A source mismatch is a hard stop. Original report issues are reported independently,
    # not confused with source identity. This never certifies production readiness.
    return 0 if result['code_baseline']=='PASS_PINNED' and not result['upstream_git'].startswith('BLOCKED') else 2

if __name__=='__main__':
    sys.exit(main())
