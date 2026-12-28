#!/usr/bin/env python3
"""One-file, non-overwriting installation into the existing P0 D3 Bridge directory."""
from pathlib import Path
import argparse,hashlib,os,sys
BRIDGE='9e13dcc4cf0f9a9c0c07247924ec04572abe600df520000e281cb9afeb2e10e7'

def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('action',choices=['inspect','install','uninstall'])
    ap.add_argument('--root',type=Path,default=Path.home()/'projects/edgeguard')
    ap.add_argument('--confirm',default='')
    args=ap.parse_args()
    folder=args.root/'stage1db/p1-product-candidate/EdgeGuard_D3_Event_Bridge_20261023'
    original=folder/'edgeguard_d3_event_bridge.py'
    incoming=Path(__file__).resolve().parent/'edgeguard_review.py'
    destination=folder/'edgeguard_review.py'
    if not folder.is_dir() or folder.is_symlink() or not original.is_file() or original.is_symlink():
        raise RuntimeError('BRIDGE_DIR_OR_SOURCE_INVALID')
    if digest(original)!=BRIDGE:raise RuntimeError('P0_BRIDGE_SHA_MISMATCH')
    if not incoming.is_file():raise RuntimeError('CANDIDATE_MISSING')
    h=digest(incoming)
    print('P0_BRIDGE_SHA256='+digest(original))
    print('CANDIDATE_REVIEW_SHA256='+h)
    if args.action=='inspect':
        print('EDGEGUARD_REVIEW_INSTALL_PREFLIGHT='+('ALREADY_PRESENT_SAME' if destination.is_file() and not destination.is_symlink() and digest(destination)==h else 'BLOCKED_EXISTING_FILE' if destination.exists() or destination.is_symlink() else 'SAFE_NEW_FILE_ONLY'))
        return
    if args.action=='install':
        if args.confirm!='AUTHORIZE_EDGEGUARD_ADD_LOCAL_REVIEW_CLI':raise RuntimeError('INSTALL_APPROVAL_REQUIRED')
        if destination.exists() or destination.is_symlink():
            if destination.is_file() and not destination.is_symlink() and digest(destination)==h:
                print('EDGEGUARD_REVIEW_INSTALL=ALREADY_INSTALLED');return
            raise RuntimeError('TARGET_EXISTS_NO_OVERWRITE')
        fd=os.open(destination,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        try:
            with os.fdopen(fd,'wb') as f:
                f.write(incoming.read_bytes());f.flush();os.fsync(f.fileno())
            if digest(destination)!=h:raise RuntimeError('INSTALL_HASH_FAILED')
        except BaseException:
            destination.unlink(missing_ok=True)
            raise
        print('EDGEGUARD_REVIEW_INSTALL=PASS_NEW_FILE_ONLY')
        print('EXISTING_GATEWAY_D2_D3_SOURCES_MODIFIED=NO')
        return
    if args.confirm!='AUTHORIZE_EDGEGUARD_REMOVE_ONLY_REVIEW_CLI':raise RuntimeError('UNINSTALL_APPROVAL_REQUIRED')
    if not destination.is_file() or destination.is_symlink() or digest(destination)!=h:
        raise RuntimeError('NOT_OWNED_REVIEW_FILE_REFUSE_DELETE')
    destination.unlink()
    print('EDGEGUARD_REVIEW_CLI_UNINSTALLED=PASS; REVIEW_DATA_NOT_TOUCHED')

if __name__=='__main__':
    try:main()
    except (RuntimeError,OSError) as e:
        print('EDGEGUARD_REVIEW_INSTALL_BLOCKED='+str(e),file=sys.stderr)
        sys.exit(2)
