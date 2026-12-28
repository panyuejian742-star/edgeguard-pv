#!/usr/bin/env python3
"""EdgeGuard single-command *bounded* integration of already verified components.

Normal real TBCE Gateway+D2 (owned by original runtime), new D2->D3 bridge,
and a read-only D2/D3 interface. Never inject faults. All new outputs are in
an independent session. This is NOT an unattended / production supervisor.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time
from urllib.request import build_opener, ProxyHandler

PROJECT_REL = 'stage1db/p1-product-candidate'
NORMAL_DIR = 'EdgeGuard_Normal_Runtime_20261023'
BRIDGE_DIR = 'EdgeGuard_D3_Event_Bridge_20261023'
NORMAL_SHA = '6a3dcd66e157637f0733044b46a673cb37bb32df39478d13238192e9c239ba29'
BRIDGE_SHA = '18034e95a9408cc43c07859f43664bdf0b76ffec90aabddf44c111561058cc13'
VIEW_SHA = '574f04d7a93321e66956f8254b0b2f2df3feb38cf919d4104e8693039924f901'
NORMAL_CONSOLE_PORT = 18769
D3_CONSOLE_PORT = 18771
TB_CONFIRM = 'AUTHORIZE_EDGEGUARD_NORMAL_TWO_DEVICE_TBCE_RUNTIME_NO_FAULT'
D3_CONFIRM = 'AUTHORIZE_D3_SINGLE_ATTEMPT_LOCAL_LLM_FOR_NEW_D2_EVENTS'
POLL_SECONDS = 0.5
MAX_WAIT_FOR_LEDGER_SECONDS = 180
PY_ENV = 'stage1db/.venv-modbus312/bin/python'


class Blocked(RuntimeError):
    pass


def require(ok: bool, code: str):
    if not ok:
        raise Blocked(code)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as handle:
        for data in iter(lambda: handle.read(128 * 1024), b''):
            h.update(data)
    return h.hexdigest()


def pinned(path: Path, digest: str) -> Path:
    require(path.is_file() and not path.is_symlink(), 'PINNED_FILE_MISSING_' + path.name)
    require(sha256(path) == digest, 'PINNED_SHA_CHANGED_' + path.name)
    return path


def dirs(root: Path):
    require(root.is_dir() and not root.is_symlink(), 'PROJECT_ROOT_INVALID')
    root = root.resolve(strict=True)
    base = root / PROJECT_REL
    package = Path(__file__).resolve(strict=True).parent
    require(base.is_dir() and not base.is_symlink(), 'CANDIDATE_ROOT_MISSING')
    require(package.parent.resolve(strict=True) == base.resolve(strict=True),
            'MANAGER_MUST_BE_IN_EDGEGUARD_CANDIDATE_DIR')
    normal = base / NORMAL_DIR
    bridge = base / BRIDGE_DIR
    require(normal.is_dir() and not normal.is_symlink(), 'NORMAL_RUNTIME_PACKAGE_MISSING')
    require(bridge.is_dir() and not bridge.is_symlink(), 'D3_BRIDGE_PACKAGE_MISSING')
    runner = pinned(normal / 'edgeguard_normal_runtime.py', NORMAL_SHA)
    worker = pinned(bridge / 'edgeguard_d3_event_bridge.py', BRIDGE_SHA)
    viewer = pinned(bridge / 'bridge_view.py', VIEW_SHA)
    require((normal/'normal_runtime.lock').is_file() and not (normal/'normal_runtime.lock').is_symlink(),
            'NORMAL_RUNTIME_LOCK_MISSING')
    py = root/PY_ENV
    require(py.is_file(), 'EXISTING_PY312_ENV_MISSING')  # venv/bin/python normally is a symlink
    return root, base, package, normal, bridge, py, runner, worker, viewer


def unused(port: int):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind(('127.0.0.1',port))
        except OSError:
            raise Blocked('PORT_IN_USE_'+str(port)) from None


def inspection(root: Path):
    root,base,package,normal,bridge,py,runner,worker,viewer=dirs(root)
    # Original static inspection is read-only and validates the frozen dependency tree.
    proc=subprocess.run([str(py), '-B', str(runner), 'inspect', '--root', str(root)],
                        cwd=normal, text=True, capture_output=True, timeout=35)
    require(proc.returncode==0 and 'NORMAL_RUNTIME_INSPECT=PASS_READONLY' in proc.stdout,
            'PINNED_NORMAL_RUNTIME_INSPECT_FAILED')
    unused(NORMAL_CONSOLE_PORT)
    unused(D3_CONSOLE_PORT)
    print('INTEGRATED_SOURCE_CHECK=PASS_PINNED')
    print('INTEGRATED_CONSOLE_PORTS=AVAILABLE_18769_18771')
    print('INTEGRATED_PLAN=NORMAL_TBCE_D2_PLUS_INCREMENTAL_D3_PLUS_18771_VIEW')
    print('HISTORICAL_18770=NOT_TOUCHED')
    print('GATEWAY_STARTED=NO; LLM_REQUESTS=0; D2_TICK_CALLED=NO')
    print('INTEGRATED_INSPECT=PASS_READONLY')
    return root,base,package,normal,bridge,py,runner,worker,viewer


@contextmanager
def owner_lock(path: Path):
    # File is inside this candidate, never within an upstream / frozen ledger.
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW
    fd=os.open(path,flags,0o600)
    try:
        try:
            fcntl.flock(fd,fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Blocked('INTEGRATED_RUNTIME_ALREADY_RUNNING') from None
        yield
    finally:
        os.close(fd)


def write_json(path: Path, data: dict):
    # Session-only output; never replace a frozen source or config.
    tmp=path.with_name(path.name+'.tmp.'+str(os.getpid()))
    fd=os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,'w',encoding='utf-8') as f:
            json.dump(data,f,ensure_ascii=False,sort_keys=True,indent=2)
            f.write('\n')
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp,path)
    finally:
        if tmp.exists():tmp.unlink()


def process(cmd, cwd: Path, *, new_session: bool = True):
    # Runtime needs the terminal's controlling TTY for getpass; setsid() would
    # detach it and could force an unsafe echoing fallback. Watcher/UI use own groups.
    return subprocess.Popen(cmd, cwd=cwd, start_new_session=new_session,
                            stdin=None, stdout=None, stderr=None, close_fds=True)


def owned_stop(proc: subprocess.Popen | None, name: str, timeout: float = 25, *, own_group: bool = True):
    if proc is None:
        return 'NOT_STARTED'
    if proc.poll() is not None:
        return 'EXITED_'+str(proc.returncode)
    # Never send signals to a PID that has ceased to be our owned process group.
    try:
        if own_group:
            require(os.getpgid(proc.pid)==proc.pid,'OWNERSHIP_CHANGED_'+name)
            os.killpg(proc.pid,signal.SIGINT)
        else:
            # The interactive normal runtime shares our terminal group. Signal
            # only the owned child PID, never this terminal's entire group.
            proc.send_signal(signal.SIGINT)
    except ProcessLookupError:
        return 'ALREADY_EXITED'
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        # No SIGKILL or broad pkill. Human inspects residual owned runtime.
        return 'BLOCKED_GRACEFUL_STOP_TIMEOUT_PID_'+str(proc.pid)
    return 'STOPPED_EXIT_'+str(proc.returncode)


def find_new_ledger(base: Path, pid: int, already: set[str]):
    candidates=list(base.glob('EdgeGuard_D2_Resident_Normal_*_'+str(pid)+'/SOURCE_BINDING.json'))
    require(len(candidates)<=2,'TOO_MANY_RUNTIME_BINDING_CANDIDATES')
    for binding in candidates:
        if str(binding) in already:
            continue
        if binding.is_symlink() or binding.parent.is_symlink():
            raise Blocked('NEW_SOURCE_SYMLINK')
        ledger=binding.parent/'d2_live_ledger.sqlite3'
        if ledger.is_file() and not ledger.is_symlink():
            return ledger
    return None


def health(port: int) -> bool:
    # Ignore HTTP(S)_PROXY even if globally configured.
    opener=build_opener(ProxyHandler({}))
    try:
        with opener.open('http://127.0.0.1:'+str(port)+'/healthz',timeout=2) as resp:
            body=json.loads(resp.read(2048))
            return resp.status==200 and body.get('status')=='READY_LIVE_SOURCE_READONLY_PLUS_HISTORICAL_D3'
    except (OSError,TimeoutError,ValueError):
        return False


def bridge_ledger_check(py: Path, bridge: Path, worker: Path, root: Path, ledger: Path):
    proc=subprocess.run([str(py),'-B',str(worker),'inspect','--root',str(root),
                         '--ledger',str(ledger)], cwd=bridge,text=True,
                        capture_output=True, timeout=10)
    require(proc.returncode==0 and 'D3_EVENT_BRIDGE_INSPECT=PASS_READONLY' in proc.stdout,
            'NEW_D2_LEDGER_BINDING_REJECTED')


def init_bridge(py,bridge,worker,root,ledger,store):
    proc=subprocess.run([str(py),'-B',str(worker),'init','--root',str(root),
                         '--ledger',str(ledger),'--store',str(store),'--include-existing'],
                        cwd=bridge,text=True,capture_output=True,timeout=15)
    require(proc.returncode==0 and 'D3_EVENT_BRIDGE_INITIALIZED=PASS' in proc.stdout,
            'D3_BRIDGE_SESSION_INIT_FAILED')
    print(proc.stdout.strip(),flush=True)


@contextmanager
def admission_lock(path: Path):
    """Serialize official RC1 launches including the security audit window."""
    require(not path.is_symlink(), 'STARTUP_ADMISSION_LOCK_SYMLINK')
    fd=os.open(path,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        st=os.fstat(fd)
        require(st.st_uid==os.geteuid() and st.st_nlink==1 and
                (st.st_mode & 0o077)==0, 'STARTUP_ADMISSION_LOCK_PERMISSIONS')
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise Blocked('STARTUP_ADMISSION_BUSY') from None
        yield
    finally:os.close(fd)


def supervised_start_check(root:Path):
    """Run existing fail-closed standalone gate before acquiring integrated lock.

    The gate itself verifies the current pinned product source and historical
    D2/D3. Neither exit code alone nor a non-authoritative status is enough.
    """
    gate=Path.home()/'edgeguard-local-tools/EdgeGuard_RC1_Credential_Recovery_Gate_20261023/edgeguard_rc1_security_gate.py'
    require(gate.is_file() and not gate.is_symlink(), 'RC1_GATE_SOURCE_MISSING_OR_LINKED')
    st=gate.stat()
    require(st.st_uid==os.geteuid() and st.st_nlink==1 and not (st.st_mode&0o022),
            'RC1_GATE_SOURCE_UNTRUSTED_PERMISSIONS')
    try:
        p=subprocess.run([sys.executable,'-B',str(gate),'audit','--root',str(root)],
                         capture_output=True,text=True,timeout=90,check=False)
    except (OSError,subprocess.TimeoutExpired):
        raise Blocked('RC1_SECURITY_AUDIT_UNAVAILABLE') from None
    keys={}
    for line in p.stdout.splitlines():
        if '=' not in line:continue
        k,v=line.split('=',1)
        require(k not in keys,'RC1_AUDIT_DUPLICATE_RESULT_'+k)
        keys[k]=v
    require(p.returncode==0,'RC1_AUDIT_FAILED_CLOSED')
    require(keys.get('EDGEGUARD_SECURITY_SOURCE')=='PASS_PINNED_SECURITY_PREREQUISITES',
            'RC1_GATE_PINNED_SOURCES_NOT_VERIFIED')
    require(keys.get('EDGEGUARD_RUNTIME_LOCKS')=='UNHELD_AT_INSPECTION',
            'RC1_GATE_RUNTIME_LOCKS_NOT_VERIFIED')
    require(keys.get('EDGEGUARD_UNRESOLVED_TOKEN_CONFIG_COUNT')=='0',
            'RC1_GATE_CREDENTIALS_UNRESOLVED')
    require(keys.get('EDGEGUARD_D2_D3_RECOVERY_GATE')=='PASS_READONLY',
            'RC1_GATE_D2_D3_RECOVERY_BLOCKED')
    require(keys.get('EDGEGUARD_SUPERVISED_START_PRECONDITIONS') in (
        'PASS_CONDITIONAL_LOCAL_MQTT_OBSERVATION_ONLY',
        'PASS_CONDITIONAL_OPERATOR_ATTESTATION_ONLY','PASS_READONLY_SNAPSHOT'),
            'RC1_GATE_NOT_APPROVED_FOR_SUPERVISED_START')
    # This is explicitly not proof of provider revocation or unattended safety.
    require(keys.get('EDGEGUARD_UNATTENDED_PRODUCTION')==
            'BLOCKED_NO_ENFORCED_RESTART_OR_SECRET_ROTATION',
            'RC1_GATE_UNEXPECTED_UNATTENDED_RELEASE_CLAIM')
    print('EDGEGUARD_RC1_START_ADMISSION=PASS_SUPERVISED_CONDITIONAL_ONLY',flush=True)


def main_run(root:Path, max_seconds:int, with_model:bool, model_confirm:str):
    # Only this guarded path is intended to start collection in RC1.
    require(60<=max_seconds<=28800,'RUN_DURATION_OUT_OF_RANGE')
    require(not with_model or model_confirm==D3_CONFIRM,'EXPLICIT_D3_MODEL_APPROVAL_REQUIRED')
    require(with_model or not model_confirm,'APPROVAL_WITHOUT_MODEL')
    root=root.resolve(strict=True)
    _,_,package,*_=dirs(root)
    with admission_lock(package/'rc1_startup_admission.lock'):
        supervised_start_check(root)
        return _main_run_after_admission(root,max_seconds,with_model,model_confirm)


def _main_run_after_admission(root:Path, max_seconds:int, with_model:bool, model_confirm:str):
    require(60<=max_seconds<=28800,'RUN_DURATION_OUT_OF_RANGE')
    require(not with_model or model_confirm==D3_CONFIRM,'EXPLICIT_D3_MODEL_APPROVAL_REQUIRED')
    require(with_model or not model_confirm,'APPROVAL_WITHOUT_MODEL')
    root,base,package,normal,bridge,py,runner,worker,viewer=inspection(root)
    stopped=False
    def on_signal(*_):
        nonlocal stopped
        stopped=True
    saved={sig:signal.getsignal(sig) for sig in (signal.SIGINT,signal.SIGTERM)}
    runtime=watcher=view=None
    report=None
    session=None
    try:
        for sig in saved:signal.signal(sig,on_signal)
        with owner_lock(package/'integrated_runtime.lock'):
            timestamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')
            session=package/'sessions'/('integrated_'+timestamp+'_'+str(os.getpid()))
            require(not session.exists(),'SESSION_ALREADY_EXISTS')
            session.mkdir(parents=True,mode=0o700)
            os.chmod(session,0o700)
            report={'schema':'edgeguard.integrated_session.v1','result':'STARTING',
                    'normal_source_sha256':NORMAL_SHA,'d3_bridge_source_sha256':BRIDGE_SHA,
                    'mode':'NORMAL_NO_FAULT','model_opt_in':with_model,
                    'd3_status':'NOT_STARTED','gateway_status':'NOT_STARTED',
                    'max_seconds':max_seconds,'created_at_utc':datetime.now(timezone.utc).isoformat()}
            write_json(session/'session.json',report)
            # Snapshot pre-existing runs so PID reuse cannot bind an older ledger.
            existing={str(p) for p in base.glob('EdgeGuard_D2_Resident_Normal_*/SOURCE_BINDING.json')}
            print('INTEGRATED_SESSION='+str(session),flush=True)
            print('ACCESS_TOKEN=INTERACTIVE_HIDDEN_BY_ORIGINAL_NORMAL_RUNTIME',flush=True)
            runtime=process([str(py),'-B',str(runner),'run','--root',str(root),
                             '--max-seconds',str(max_seconds),'--confirm',TB_CONFIRM],normal,new_session=False)
            report['runtime_pid']=runtime.pid
            report['gateway_status']='ORIGINAL_NORMAL_RUNTIME_STARTED_WAITING_FOR_NEW_LEDGER'
            write_json(session/'session.json',report)
            deadline=time.monotonic()+MAX_WAIT_FOR_LEDGER_SECONDS
            ledger=None
            while time.monotonic()<deadline and not stopped:
                require(runtime.poll() is None,'NORMAL_RUNTIME_EXITED_BEFORE_NEW_D2_LEDGER')
                ledger=find_new_ledger(base,runtime.pid,existing)
                if ledger is not None:break
                time.sleep(POLL_SECONDS)
            require(not stopped,'USER_STOP_BEFORE_LEDGER')
            require(ledger is not None,'NEW_D2_LEDGER_NOT_READY_IN_TIME')
            bridge_ledger_check(py,bridge,worker,root,ledger)
            store=session/'d3_event_bridge.sqlite3'
            init_bridge(py,bridge,worker,root,ledger,store)
            report.update({'d2_ledger':str(ledger),'d3_store':str(store),'d3_status':'INITIALIZED'})
            write_json(session/'session.json',report)
            watchcmd=[str(py),'-B',str(worker),'watch','--root',str(root),
                      '--ledger',str(ledger),'--store',str(store),
                      '--max-seconds',str(min(86400,max_seconds+600))]
            if with_model:
                watchcmd += ['--with-model','--confirm',D3_CONFIRM]
            watcher=process(watchcmd,bridge)
            report['bridge_pid']=watcher.pid
            write_json(session/'session.json',report)
            view=process([str(py),'-B',str(viewer),'--project-root',str(root),
                          '--live-ledger',str(ledger),'--bridge-store',str(store),
                          '--port',str(D3_CONSOLE_PORT)],bridge)
            report['viewer_pid']=view.pid
            write_json(session/'session.json',report)
            view_deadline=time.monotonic()+15
            while time.monotonic()<view_deadline and not stopped:
                require(runtime.poll() is None,'NORMAL_RUNTIME_EXITED_DURING_UI_STARTUP')
                require(watcher.poll() is None,'D3_WATCH_EXITED_DURING_UI_STARTUP')
                require(view.poll() is None,'D3_VIEW_EXITED_DURING_STARTUP')
                if health(D3_CONSOLE_PORT):break
                time.sleep(.3)
            else:raise Blocked('D3_EVENT_VIEW_NOT_READY')
            report['result']='RUNNING'
            report['d3_status']='WATCH_RUNNING_'+('MODEL_OPTIN' if with_model else 'RULE_ONLY')
            write_json(session/'session.json',report)
            print('EDGEGUARD_INTEGRATED_CONSOLE=http://127.0.0.1:18771/',flush=True)
            print('HISTORICAL_CONSOLE_18770=UNCHANGED',flush=True)
            print('NORMAL_GATEWAY_AND_D2=OWNED_BY_PINNED_RUNTIME; FAULT_INJECTION=DISABLED',flush=True)
            print('D3_BRIDGE_MODE='+('EXPLICIT_MODEL_OPTIN' if with_model else 'RULE_ONLY_NO_MODEL_REQUESTS'),flush=True)
            while not stopped:
                if runtime.poll() is not None:break
                require(watcher.poll() is None,'D3_BRIDGE_WATCH_EXITED_EARLY')
                require(view.poll() is None,'D3_EVENT_VIEW_EXITED_EARLY')
                time.sleep(POLL_SECONDS)
            report['result']='STOPPING'
            report['stop_reason']='OPERATOR' if stopped else 'NORMAL_RUNTIME_EXITED'
    except (Blocked, OSError, ValueError, subprocess.SubprocessError) as exc:
        if report is not None:
            report['result']='BLOCKED'
            report['block_reason']=str(exc) if isinstance(exc,Blocked) else type(exc).__name__
        print('EDGEGUARD_INTEGRATED_BLOCKED='+str(exc),file=sys.stderr,flush=True)
    finally:
        # Gateway+producer must stop and D2 drain before bridge and UI are stopped.
        if runtime is not None:
            if runtime.poll() is None:
                runtime_result=owned_stop(runtime,'NORMAL_RUNTIME',timeout=65,own_group=False)
            else:
                runtime_result='EXITED_'+str(runtime.returncode)
        else:runtime_result='NOT_STARTED'
        if watcher is not None:
            bridge_result=owned_stop(watcher,'D3_WATCH',timeout=18)
        else:bridge_result='NOT_STARTED'
        if view is not None:
            view_result=owned_stop(view,'D3_VIEW',timeout=10)
        else:view_result='NOT_STARTED'
        if report is not None and session is not None:
            report['normal_runtime_exit']=runtime_result
            report['bridge_shutdown']=bridge_result
            report['viewer_shutdown']=view_result
            if (report['result']=='STOPPING' and runtime is not None and runtime.poll()==0
                and watcher is not None and watcher.poll()==0 and view is not None and view.poll()==0):
                report['result']='PASS_INTEGRATED_BOUNDED_STOP'
            elif report['result']!='BLOCKED':
                report['result']='BLOCKED'
                report['block_reason']='CHILD_EXIT_OR_SHUTDOWN_REQUIRES_REVIEW'
            report['ended_at_utc']=datetime.now(timezone.utc).isoformat()
            write_json(session/'session.json',report)
            print('INTEGRATED_FINAL_RESULT='+report['result'],flush=True)
            print('INTEGRATED_REPORT='+str(session/'session.json'),flush=True)
        for sig,original in saved.items():signal.signal(sig,original)
    require(report is not None and report['result']=='PASS_INTEGRATED_BOUNDED_STOP',
            'INTEGRATED_RUNTIME_NOT_FULLY_ACCEPTED')



def latest_session(root: Path):
    root,base,package,normal,bridge,py,runner,worker,viewer=dirs(root)
    parent=package/'sessions'
    require(parent.is_dir() and not parent.is_symlink(),'NO_INTEGRATED_SESSIONS')
    sessions=[p for p in parent.glob('integrated_*') if p.is_dir() and not p.is_symlink()
              and (p/'session.json').is_file() and not (p/'session.json').is_symlink()]
    require(bool(sessions),'NO_INTEGRATED_SESSION_REPORTS')
    session=max(sessions,key=lambda p:p.name)
    reportpath=session/'session.json'
    require(reportpath.stat().st_size<=16384,'SESSION_REPORT_OVERSIZE')
    doc=json.loads(reportpath.read_text(encoding='utf-8'))
    require(doc.get('schema')=='edgeguard.integrated_session.v1','SESSION_REPORT_SCHEMA_MISMATCH')
    return root,base,package,normal,bridge,py,runner,worker,viewer,session,doc


def show_status(root: Path):
    *_,session,doc=latest_session(root)
    print('LATEST_INTEGRATED_SESSION='+str(session))
    print('RECORDED_RESULT='+str(doc.get('result','UNKNOWN')))
    print('RECORDED_D3_STATUS='+str(doc.get('d3_status','UNKNOWN')))
    print('RECORDED_STOP_REASON='+str(doc.get('stop_reason','UNKNOWN')))
    print('RECORDED_SOURCE_LEDGER='+str(doc.get('d2_ledger','UNAVAILABLE')))
    print('STATUS_IS_STORED_REPORT_NOT_LIVE_PROCESS_HEALTH=YES')


def view_history(root: Path):
    root,base,package,normal,bridge,py,runner,worker,viewer,session,doc=latest_session(root)
    require(doc.get('result')=='PASS_INTEGRATED_BOUNDED_STOP',
            'LATEST_SESSION_NOT_CONFIRMED_CLEANLY_STOPPED')
    ledger=Path(doc['d2_ledger'])
    store=Path(doc['d3_store'])
    for path in (ledger,store):
        require(path.is_absolute() and path.is_relative_to(base) and
                path.is_file() and not path.is_symlink(),'SESSION_ARCHIVE_SOURCE_INVALID')
    require(store.parent==session,'D3_STORE_NOT_OWNED_BY_SELECTED_SESSION')
    unused(D3_CONSOLE_PORT)
    print('INTEGRATED_ARCHIVED_VIEW=http://127.0.0.1:18771/',flush=True)
    print('ARCHIVED_SOURCE=FROZEN_SESSION_NOT_CURRENT_GATEWAY',flush=True)
    # This process becomes the HTTP-only viewer. No Gateway, D2 tick or model.
    os.execv(str(py),[str(py),'-B',str(viewer),'--project-root',str(root),
                        '--live-ledger',str(ledger),'--bridge-store',str(store),
                        '--port',str(D3_CONSOLE_PORT)])

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('inspect','run','status','view'))
    parser.add_argument('--root',type=Path,default=Path.home()/'projects/edgeguard')
    parser.add_argument('--max-seconds',type=int,default=1800)
    parser.add_argument('--with-model',action='store_true')
    parser.add_argument('--model-confirm',default='')
    parser.add_argument('--confirm',default='')
    opts=parser.parse_args()
    require(60<=opts.max_seconds<=28800,'DURATION_OUT_OF_RANGE')
    if opts.action=='inspect':
        require(not opts.with_model and not opts.model_confirm and not opts.confirm,'INSPECT_IS_READONLY')
        inspection(opts.root)
    elif opts.action=='status':
        require(not opts.with_model and not opts.model_confirm and not opts.confirm,'STATUS_IS_READONLY')
        show_status(opts.root)
    elif opts.action=='view':
        require(not opts.with_model and not opts.model_confirm and not opts.confirm,'VIEW_IS_HTTP_READONLY')
        view_history(opts.root)
    else:
        require(opts.confirm==TB_CONFIRM,'REAL_TBCE_WRITE_APPROVAL_REQUIRED')
        main_run(opts.root,opts.max_seconds,opts.with_model,opts.model_confirm)


if __name__=='__main__':
    try:main()
    except (Blocked,OSError,ValueError,subprocess.SubprocessError) as exc:
        print('EDGEGUARD_INTEGRATED_ERROR='+str(exc) if isinstance(exc,Blocked)
              else 'EDGEGUARD_INTEGRATED_ERROR='+type(exc).__name__,file=sys.stderr)
        sys.exit(2)
