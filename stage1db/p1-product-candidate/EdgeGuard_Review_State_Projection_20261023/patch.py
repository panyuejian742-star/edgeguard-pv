#!/usr/bin/env python3
"""Pin-checked, reversible six-file review projection patch; never touches databases."""
from __future__ import annotations
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import sys

BUNDLE = Path(__file__).resolve().parent
PREFIX='stage1db/p1-product-candidate/'
FILES=(
    PREFIX+'EdgeGuard_D3_Event_Bridge_20261023/bridge_view.py',
    PREFIX+'EdgeGuard_Integrated_Runtime_20261023/edgeguard_integrated.py',
    PREFIX+'EdgeGuard_Integrated_Runtime_20261023/edgeguard_operator.py',
    PREFIX+'EdgeGuard_Delivery_Baseline_20261023/BASELINE_MANIFEST.json',
    PREFIX+'EdgeGuard_Delivery_Baseline_20261023/baseline_check.py',
    PREFIX+'EdgeGuard_Delivery_Baseline_20261023/FILE_HASHES.json',
)
CONFIRM='AUTHORIZE_EDGEGUARD_REVIEW_PROJECTION_SIX_FILE_UPDATE'
RESTORE='AUTHORIZE_EDGEGUARD_REVIEW_PROJECTION_ROLLBACK'
class Blocked(Exception): pass

def require(test,code):
    if not test:raise Blocked(code)

def digest_bytes(b):return hashlib.sha256(b).hexdigest()

def digest(p):return digest_bytes(p.read_bytes())

def protected_path(root,rel):
    cur=root
    require(root.is_dir() and not root.is_symlink(),'PROJECT_ROOT_INVALID')
    for part in Path(rel).parts:
        cur=cur/part
        require(not cur.is_symlink(),'SYMLINK_COMPONENT_'+rel)
    require(cur.is_file(),'EXPECTED_SOURCE_MISSING_'+rel)
    return cur

def package_manifest():
    m=json.loads((BUNDLE/'PATCH_MANIFEST.json').read_text('utf8'))
    require(m.get('schema')=='edgeguard.review_projection_patch.v1' and set(m.get('files',{}))==set(FILES),
            'PATCH_MANIFEST_INVALID')
    for rel in FILES:
        target=BUNDLE/'candidate'/rel
        require(target.is_file() and not target.is_symlink(), 'CANDIDATE_FILE_MISSING_'+rel)
        require(digest(target)==m['files'][rel]['after'],'CANDIDATE_SHA_MISMATCH_'+rel)
    return m

def classify(root,m):
    status={}
    for rel in FILES:
        current=digest(protected_path(root,rel))
        values=m['files'][rel]
        if current==values['before']:state='ORIGINAL'
        elif current==values['after']:state='PATCHED'
        else:state='UNRECOGNIZED'
        status[rel]=state
    return status

def inactive(root):
    # A running 18771 view may read modified Python and assets between requests.
    with socket.socket() as sock:
        try:sock.bind(('127.0.0.1',18771))
        except OSError:raise Blocked('CONSOLE_PORT_18771_IN_USE_STOP_VIEW_FIRST') from None
    lock=root/PREFIX/'EdgeGuard_Integrated_Runtime_20261023/integrated_runtime.lock'
    require(lock.is_file() and not lock.is_symlink(),'INTEGRATED_OWNER_LOCK_MISSING')
    fd=os.open(lock,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise Blocked('INTEGRATED_RUNTIME_ACTIVE_STOP_FIRST') from None
        finally:
            try:fcntl.flock(fd,fcntl.LOCK_UN)
            except OSError:pass
    finally:os.close(fd)

def atomic_replace(target,data):
    mode=stat.S_IMODE(target.stat().st_mode)
    temporary=target.with_name(target.name+'.projection-tmp-'+str(os.getpid()))
    fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(data);f.flush();os.fsync(f.fileno())
        os.replace(temporary,target)
    finally:
        temporary.unlink(missing_ok=True)

def preflight(root,m):
    states=classify(root,m)
    for rel,s in states.items():print('PROJECTION_FILE='+s+' '+rel)
    state_values=set(states.values())
    state=('ORIGINAL_SAFE_TO_APPLY' if state_values=={'ORIGINAL'} else
           'PATCHED' if state_values=={'PATCHED'} else
           'MIXED_OR_UNKNOWN_BLOCKED')
    if state=='ORIGINAL_SAFE_TO_APPLY' and (BUNDLE/'backup').exists():
        state='ORIGINAL_RESTORED_AFTER_ROLLBACK' if (BUNDLE/'backup'/'ROLLED_BACK.json').is_file() else 'ORIGINAL_BUT_BACKUP_ALREADY_PRESENT'
    print('EDGEGUARD_PROJECTION_PREFLIGHT='+state)
    print('FROZEN_UPSTREAM_D2_D3_AND_SQLITE_WRITES=NONE')
    return state

def apply(root,m):
    require(preflight(root,m)=='ORIGINAL_SAFE_TO_APPLY','EXACT_ORIGINAL_SOURCE_REQUIRED')
    inactive(root)
    bdir=BUNDLE/'backup'
    bdir.mkdir(mode=0o700,exist_ok=False)
    for i,rel in enumerate(FILES):
        data=protected_path(root,rel).read_bytes()
        require(digest_bytes(data)==m['files'][rel]['before'],'SOURCE_CHANGED_BEFORE_BACKUP')
        dest=bdir/('before_'+str(i)+'.bin')
        fd=os.open(dest,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
    receipt=bdir/'RECEIPT.json'
    fd=os.open(receipt,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w',encoding='utf8') as f:
        json.dump({'schema':m['schema'],'files':m['files'],'paths':list(FILES)},f,sort_keys=True,indent=2)
        f.flush();os.fsync(f.fileno())
    for rel in FILES:
        target=protected_path(root,rel)
        require(digest(target)==m['files'][rel]['before'],'SOURCE_CHANGED_DURING_APPLY_ROLLBACK_REQUIRED')
        atomic_replace(target,(BUNDLE/'candidate'/rel).read_bytes())
        require(digest(target)==m['files'][rel]['after'],'PATCH_VERIFY_FAILED_ROLLBACK_REQUIRED')
    print('EDGEGUARD_PROJECTION_APPLY=PASS_PINNED_SIX_FILES')
    print('FROZEN_GATEWAY_D2_LEDGER_D3_STORE_MODEL_REQUESTS=UNTOUCHED')

def rollback(root,m):
    bdir=BUNDLE/'backup'
    receipt=bdir/'RECEIPT.json'
    require(receipt.is_file() and not receipt.is_symlink(),'ORIGINAL_BACKUP_RECEIPT_MISSING')
    evidence=json.loads(receipt.read_text())
    require(evidence.get('schema')==m['schema'] and evidence.get('paths')==list(FILES)
            and evidence.get('files')==m['files'],'BACKUP_RECEIPT_MISMATCH')
    inactive(root)
    states=classify(root,m)
    require(all(v in ('ORIGINAL','PATCHED') for v in states.values()),'UNKNOWN_TARGET_BLOCKS_ROLLBACK')
    original={}
    for i,rel in enumerate(FILES):
        p=bdir/('before_'+str(i)+'.bin')
        require(p.is_file() and not p.is_symlink(),'ORIGINAL_BACKUP_MISSING')
        blob=p.read_bytes()
        require(digest_bytes(blob)==m['files'][rel]['before'],'ORIGINAL_BACKUP_HASH_MISMATCH')
        original[rel]=blob
    for rel in FILES:
        target=protected_path(root,rel)
        if states[rel]=='PATCHED':atomic_replace(target,original[rel])
        require(digest(target)==m['files'][rel]['before'],'ROLLBACK_VERIFY_FAILED')
    marker=bdir/'ROLLED_BACK.json'
    if not marker.exists():
        fd=os.open(marker,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'w',encoding='utf8') as f:
            json.dump({'result':'ORIGINAL_RESTORED','source_files':len(FILES)},f,sort_keys=True)
            f.flush();os.fsync(f.fileno())
    print('EDGEGUARD_PROJECTION_ROLLBACK=PASS_ORIGINAL_SIX_FILES')
    print('BACKUP_PRESERVED=YES; SQLITE_AND_FROZEN_EVIDENCE_WRITES=NONE')

def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('action',choices=['preflight','apply','rollback'])
    ap.add_argument('--root',type=Path,default=Path.home()/'projects/edgeguard')
    ap.add_argument('--confirm',default='')
    a=ap.parse_args(argv)
    try:
        m=package_manifest()
        root=a.root.absolute()
        if a.action=='preflight':
            state=preflight(root,m)
            return 0 if state in ('ORIGINAL_SAFE_TO_APPLY','PATCHED','ORIGINAL_RESTORED_AFTER_ROLLBACK') else 2
        if a.action=='apply':
            require(a.confirm==CONFIRM,'EXPLICIT_PATCH_APPROVAL_REQUIRED')
            apply(root,m)
        if a.action=='rollback':
            require(a.confirm==RESTORE,'EXPLICIT_ROLLBACK_APPROVAL_REQUIRED')
            rollback(root,m)
        return 0
    except (Blocked,OSError,ValueError,KeyError,json.JSONDecodeError) as e:
        print('EDGEGUARD_PROJECTION_BLOCKED='+(str(e) if isinstance(e,Blocked) else type(e).__name__),file=sys.stderr)
        return 2

if __name__=='__main__':sys.exit(main())
