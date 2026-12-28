#!/usr/bin/env python3
"""Normal, bounded EdgeGuard runtime: two simulated SunSpec devices -> real TBCE
Gateway -> pinned D2-Live -> isolated read-only console. No fault injection.

Never auto-start Docker, never touch production credentials, never modify upstream.
This is an opt-in supervised candidate (not a fully unattended production daemon).
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager, redirect_stdout
from datetime import datetime, timezone
import fcntl
import getpass
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import signal
import socket
import sqlite3
import subprocess
import sys
import time
from types import SimpleNamespace
from urllib.request import urlopen

V22_REL='stage1db/p1-product-candidate/EdgeGuard_E2E01_HostNet_V22_Candidate_20261019/tools/e2e01.py'
V22_SHA='5c531704dd627bbec8eda3c1d25c33ee2920da88b50680159bf36ab544b2b877'
A12_REL='stage1db/p1-product-candidate/EdgeGuard_E2E02A_ModbusResponseLoss_ContractFix_V12_20261021/tools/e2e02a.py'
A12_SHA='585314e1688c6a21b4b0cf39c1f40b20f9e890880b79d9f37f98ed93d0da90c9'
D2_REL='stage1db/p1-product-candidate/EdgeGuard_D2_Live_Incremental_Candidate_20261021/tools/d2_live.py'
D2_SHA='399a4b93085d803069e145285f7214800cc3c661347db3106c3a82695b05716b'
CONFIRM='AUTHORIZE_EDGEGUARD_NORMAL_TWO_DEVICE_TBCE_RUNTIME_NO_FAULT'
PORT=18769
BASE='stage1db/p1-product-candidate'
POLL=0.5
HOLDBACK_MS=3000
DRAIN_SECONDS=12
MAX_LOG_BYTES=64*1024*1024
EXPECTED_KEYS={'ingested','processed','late_quarantined','pending'}
SQLITE_ATTEMPTS=3
SQLITE_RETRY_DELAY=0.25

class Blocked(RuntimeError): pass

def need(ok, message):
    if not ok: raise Blocked(message)

def sha(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for buf in iter(lambda:f.read(131072),b''):h.update(buf)
    return h.hexdigest()

def pinned(root,relative,digest):
    p=root/relative
    need(p.is_file() and not p.is_symlink(),'PINNED_SOURCE_MISSING_'+p.name)
    need(sha(p)==digest,'PINNED_SOURCE_SHA_MISMATCH_'+p.name)
    return p

def imported(path,label):
    spec=importlib.util.spec_from_file_location(label,path)
    need(spec is not None and spec.loader is not None,'SOURCE_IMPORT_BLOCKED_'+label)
    m=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m

def checked(root,package,online=False):
    need(root.is_dir() and not root.is_symlink(),'PROJECT_ROOT_INVALID')
    root=root.resolve(strict=True)
    parent=root/BASE
    need(package.resolve().parent==parent.resolve(),'PACKAGE_OUTSIDE_CANDIDATE_ROOT')
    need((package/'normal_runtime.lock').is_file(),'PACKAGE_LOCK_MISSING')
    need(Path(sys.executable).resolve()==(root/'stage1db/.venv-modbus312/bin/python').resolve(),
         'USE_EXISTING_VENV_MODBUS312_PYTHON')
    v22=imported(pinned(root,V22_REL,V22_SHA),'edgeguard_normal_v22')
    a12=imported(pinned(root,A12_REL,A12_SHA),'edgeguard_normal_a12')
    engine_path=pinned(root,D2_REL,D2_SHA)
    # Reuse existing source checks; no execution of the E2E02A fault path.
    v22_check,e201,v19,inputs,state,_=a12.source(root)
    need(v22_check.DEVICE_A=='edgeguard-demo-inverter' and
         v22_check.DEVICE_B=='edgeguard-demo-inverter-B', 'DEVICE_SET_CHANGED')
    need(v22_check.MQTT_HOST=='127.0.0.1' and v22_check.MQTT_PORT==11883 and
         v22_check.HTTP_BASE=='http://127.0.0.1:18080', 'PLATFORM_TARGET_CHANGED')
    need(v22_check.EXPECTED_PORTS == {v22_check.DEVICE_A:25021,v22_check.DEVICE_B:25022},
         'MODBUS_TARGET_CHANGED')
    need(callable(getattr(v22,'build_gateway_class',None)), 'REAL_GATEWAY_LAUNCHER_MISSING')
    if online:
        v22._docker_running(v22.PG_CONTAINER)
        v22._docker_running(v22.TB_CONTAINER)
        v22.gateway_identity()
    return v22,a12,e201,v19,inputs,state,engine_path

def port_available(port):
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1',port))

def output_path(root,now=None):
    if now is None:now=datetime.now(timezone.utc)
    # Unique independent output, no mutation of any historic frozen ledger.
    return root/BASE/('EdgeGuard_D2_Resident_Normal_'+now.strftime('%Y%m%dT%H%M%S')+'_'+str(os.getpid()))

def no_suppression(demo):
    for device in (demo.modbus,demo.modbus_b):
        sup=getattr(device,'suppress',None)
        need(sup is not None and callable(getattr(sup,'is_set',None)), 'SUPPRESSION_OBSERVER_MISSING')
        need(not sup.is_set(),'UNEXPECTED_MODBUS_RESPONSE_SUPPRESSION')

def sqlite_step(stage,operation,*,retry=True):
    attempts=SQLITE_ATTEMPTS if retry else 1
    for attempt in range(1,attempts+1):
        try:return operation()
        except sqlite3.OperationalError as error:
            code=getattr(error,'sqlite_errorcode',None)
            name=getattr(error,'sqlite_errorname','SQLITE_UNKNOWN')
            if code is None or (code & 0xff)!=sqlite3.SQLITE_BUSY or attempt==attempts:
                raise Blocked(stage+'_'+name) from error
            # Each operation has closed its connections before a fresh attempt.
            print(f'NORMAL_SQLITE_RETRY={stage}:{name}:{attempt}',flush=True)
            time.sleep(SQLITE_RETRY_DELAY)

def source_ends(run):
    fc=run/'fc03_gateway_events.jsonl'
    journal=run/'alarm_journal.sqlite3'
    need(fc.is_file() and journal.is_file() and not fc.is_symlink() and not journal.is_symlink(),
         'SOURCE_FILES_NOT_READY')
    need(fc.stat().st_size<=MAX_LOG_BYTES and journal.stat().st_size<=MAX_LOG_BYTES,
         'INPUT_GROWTH_LIMIT')
    def read_end():
        con=sqlite3.connect(journal.as_uri()+'?mode=ro',uri=True,timeout=2)
        try:
            con.execute('PRAGMA query_only=ON')
            mx=con.execute('SELECT COALESCE(MAX(id),0) FROM journal').fetchone()[0]
        finally:con.close()
        return fc.stat().st_size,mx
    return sqlite_step('ALARM_JOURNAL_END',read_end)

def shadow_state(out):
    db=out/'d2_live_ledger.sqlite3'
    need(db.is_file() and not db.is_symlink(),'D2_LEDGER_NOT_READY')
    def read_state():
        con=sqlite3.connect(db.as_uri()+'?mode=ro',uri=True,timeout=2)
        try:
            con.execute('PRAGMA query_only=ON')
            return {'states':dict(con.execute('SELECT device,verdict FROM state')),
                    'cursor':tuple(con.execute('SELECT fc03_offset,journal_id FROM cursor WHERE id=1').fetchone()),
                    'pending':con.execute('SELECT COUNT(*) FROM pending').fetchone()[0],
                    'late':con.execute('SELECT COALESCE(SUM(late),0) FROM observation').fetchone()[0]}
        finally:con.close()
    return sqlite_step('D2_READ_STATE',read_state)

def tick(engine,root,run,out,create):
    attempted=False
    def ingest():
        nonlocal attempted
        if attempted:
            # A read after COMMIT can also report BUSY. Check the durable
            # quarantine before retrying from the cursor in that case.
            need(shadow_state(out)['late']==0,'LATE_QUARANTINE_REQUIRES_REVIEW')
        attempted=True
        with redirect_stdout(io.StringIO()):
            return engine.tick(root,run,out,int(time.time()*1000),HOLDBACK_MS,create=create)
    # Resume from the durable cursor after rollback or commit. Creation itself
    # can leave a new directory behind and must never be replayed.
    result=sqlite_step('D2_CREATE' if create else 'D2_TICK',ingest,retry=not create)
    need(type(result) is dict and EXPECTED_KEYS.issubset(result), 'D2_RESULT_MALFORMED')
    need(all(type(result[k]) is int and result[k]>=0 for k in EXPECTED_KEYS), 'D2_COUNTER_INVALID')
    need(result['late_quarantined']==0,'LATE_QUARANTINE_REQUIRES_REVIEW')
    return result

def drain_after_stop(tick_fn,read_state,read_ends,seconds=DRAIN_SECONDS):
    """One bounded post-producer drain; never creates or edits old ledgers."""
    deadline=time.monotonic()+seconds
    stable=0
    last_ends=None
    while time.monotonic()<deadline:
        result=tick_fn()
        state=read_state()
        ends=read_ends()
        need(state['late']==0,'D2_LATE_OBSERVATIONS_STOP_DRAIN')
        complete=(state['cursor']==ends and state['pending']==0)
        if complete and last_ends==ends and result['ingested']==0 and result['processed']==0:
            stable+=1
        else:stable=0
        if stable>=1:return {'result':'PASS','source_ends':ends,'final_cursor':state['cursor'],
                             'pending':state['pending'],'late':state['late']}
        last_ends=ends
        time.sleep(POLL)
    raise Blocked('D2_BOUNDED_DRAIN_NOT_COMPLETE')

@contextmanager
def owned_locks(v22,root,package,state):
    # All active Gateway orchestrators must coordinate through these inherited locks.
    locks=[state/'instance.lock',root/BASE/'EdgeGuard_E2E01_HostNet_V22_Candidate_20261019/e2e01_instance.lock',
           root/BASE/'EdgeGuard_E2E02A_ModbusResponseLoss_ContractFix_V12_20261021/e2e02a_instance.lock',
           package/'normal_runtime.lock']
    with ExitStack() as stack:
        for lock in locks:
            stack.enter_context(v22.lock(lock))
        yield

def stop_console(proc):
    if proc is None or proc.poll() is not None:return
    try:
        if os.getpgid(proc.pid)==proc.pid:os.killpg(proc.pid,signal.SIGTERM)
        else:raise Blocked('CONSOLE_PROCESS_GROUP_UNEXPECTED')
    except ProcessLookupError:return
    try:proc.wait(timeout=4)
    except subprocess.TimeoutExpired:
        need(os.getpgid(proc.pid)==proc.pid,'CONSOLE_PROCESS_GROUP_UNEXPECTED')
        os.killpg(proc.pid,signal.SIGKILL)
        proc.wait(timeout=3)

def start_console(root,package,ledger,run):
    log=run/'normal_console.log'
    cmd=[sys.executable,'-B',str(package/'run_online_console.py'),
         '--project-root',str(root),'--live-ledger',str(ledger),'--port',str(PORT)]
    with log.open('wb') as fd:
        proc=subprocess.Popen(cmd,cwd=package,stdin=subprocess.DEVNULL,
                              stdout=fd,stderr=subprocess.STDOUT,start_new_session=True)
    try:
        deadline=time.monotonic()+12
        while time.monotonic()<deadline:
            need(proc.poll() is None,'CONSOLE_EXITED_AT_STARTUP')
            try:
                with urlopen('http://127.0.0.1:'+str(PORT)+'/healthz',timeout=1) as res:
                    if res.status==200:
                        body=json.loads(res.read(2048))
                        if body.get('status')=='READY_LIVE_SOURCE_READONLY_PLUS_HISTORICAL_D3':return proc
            except (OSError,TimeoutError):pass
            time.sleep(.25)
        raise Blocked('CONSOLE_NOT_READY_WITHIN_12S')
    except BaseException:
        stop_console(proc)
        raise

def exclusive_json(path,doc):
    raw=(json.dumps(doc,ensure_ascii=False,sort_keys=True,indent=2)+'\n').encode()
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())

def require_integrated_launcher(root):
    """Fail closed for direct legacy Normal Runtime launches.

    The Integrated parent has already run the pinned RC1 gate and owns the
    integrated runtime lock. This check is only an operational ownership check,
    not an adversarial same-UID trust boundary.
    """
    proc=Path('/proc')/str(os.getppid())
    expected=root/BASE/'EdgeGuard_Integrated_Runtime_20261023/edgeguard_integrated.py'
    need(expected.is_file() and not expected.is_symlink(), 'INTEGRATED_PARENT_SOURCE_MISSING')
    try:
        need(proc.stat().st_uid==os.geteuid(), 'INTEGRATED_PARENT_UID_MISMATCH')
        argv=[x.decode('utf-8','replace') for x in (proc/'cmdline').read_bytes().split(b'\0') if x]
        parent_cwd=Path(os.readlink(proc/'cwd'))
        script=[]
        for arg in argv[1:]:
            if arg.endswith('.py'):
                p=Path(arg)
                script.append(p if p.is_absolute() else parent_cwd/p)
        need(len(script)==1 and script[0].resolve(strict=True)==expected.resolve(strict=True)
             and 'run' in argv, 'INTEGRATED_PARENT_NOT_VERIFIED')
        # The parent must actually own the integrated launch session lock.
        lock=expected.parent/'integrated_runtime.lock'
        need(lock.is_file() and not lock.is_symlink(), 'INTEGRATED_PARENT_LOCK_MISSING')
        fd=os.open(lock,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:pass
            else:
                fcntl.flock(fd,fcntl.LOCK_UN)
                raise Blocked('INTEGRATED_PARENT_LOCK_NOT_HELD')
        finally:os.close(fd)
    except (OSError,ValueError) as e:
        raise Blocked('INTEGRATED_PARENT_INSPECTION_UNAVAILABLE') from e


def run(root,package,max_seconds):
    # Must precede getpass, mutable session creation, and all Gateway starts.
    require_integrated_launcher(root)
    v22,a12,e201,v19,inputs,state,engine_path=checked(root,package,online=False)
    need(60<=max_seconds<=28800,'DURATION_OUTSIDE_60_TO_28800_SECONDS')
    stop_requested=False
    def stop_handler(*_):
        nonlocal stop_requested
        stop_requested=True
    original={s:signal.getsignal(s) for s in (signal.SIGINT,signal.SIGTERM)}
    for s in original:signal.signal(s,stop_handler)
    try:
        with owned_locks(v22,root,package,state):
            # No side effects until the following strict environmental gate passes.
            checked(root,package,online=True)
            v22.port_probe()
            port_available(PORT)
            with socket.create_connection((v22.MQTT_HOST,v22.MQTT_PORT),timeout=4):pass
            gateway_token=getpass.getpass('Local ThingsBoard Gateway access token (hidden): ')
            need(bool(gateway_token),'GATEWAY_TOKEN_REQUIRED')
            v22.credential_matches(gateway_token)
            print('GATEWAY_TOKEN_VERIFIED=PASS',flush=True)
            demo=None
            console=None
            run_dir=None
            out=None
            started=None
            tick_count=0
            report={'schema':'edgeguard.normal_runtime.session.v1','mode':'NORMAL_NO_FAULT',
                    'result':'BLOCKED','gateway_started':False,'console_started':False,
                    'fault_injections':0,'model_requests':0,'expected_devices':[v22.DEVICE_A,v22.DEVICE_B],
                    'd2_source_sha256':D2_SHA,'duration_limit_seconds':max_seconds,
                    'started_at_utc':datetime.now(timezone.utc).isoformat()}
            error=None
            try:
                need(not stop_requested,'INTERRUPTED_BEFORE_START')
                RealDual=v22.build_gateway_class(e201,v19)
                demo=RealDual(root,SimpleNamespace(root=root,auto=False,self_test=False))
                run_dir=demo.run_dir
                need(run_dir.parent.resolve()==(root/'stage1db/edgeguard-v1_9/runs').resolve(),
                     'UNEXPECTED_RUN_DIRECTORY')
                need(not run_dir.is_symlink(),'RUN_DIRECTORY_IS_SYMLINK')
                report['run_dir']=str(run_dir)
                need(demo.modbus.port==25021 and demo.modbus_b.port==25022,'MODBUS_PORTS_CHANGED')
                v22.validate_modbus(run_dir/'config/modbus.json')
                config=run_dir/'config/tb_gateway.json'
                data=json.loads(config.read_text(encoding='utf-8'))
                v22.private_cfg(config,v22.gateway_config(data,gateway_token,run_dir))
                del gateway_token,data
                out=output_path(root)
                need(not out.exists() and not out.is_symlink(),'OUTPUT_ALREADY_EXISTS')
                report['d2_output']=str(out)
                engine=imported(engine_path,'edgeguard_normal_d2')
                need(callable(getattr(engine,'tick',None)),'PINNED_D2_TICK_MISSING')
                launcher=e201.load(inputs['launcher'],'edgeguard_normal_fc03_launcher')
                with launcher.instrument_gateway_subprocess(v19,run_dir,inputs['probe'].parent) as (probe,calls):
                    no_suppression(demo)
                    demo.start()
                    report['gateway_started']=True
                    need(calls['gateway']==1,'REAL_GATEWAY_NOT_LAUNCHED_EXACTLY_ONCE')
                ready_deadline=time.monotonic()+12
                while time.monotonic()<ready_deadline:
                    need(demo.gateway is not None and demo.gateway.poll() is None,'GATEWAY_EXITED_EARLY')
                    if demo.gateway_log.is_file() and 'EDGEGUARD_FC03_GATEWAY_READ_INSTRUMENTED' in demo.gateway_log.read_text(errors='replace'):
                        break
                    time.sleep(.25)
                else:raise Blocked('FC03_INSTRUMENTATION_NOT_READY')
                a12.wait_ready(demo,e201,v19,probe)
                need(not stop_requested,'STOP_REQUESTED_DURING_STARTUP')
                no_suppression(demo)
                print('NORMAL_GATEWAY_BOTH_DEVICES_READY=PASS',flush=True)
                started=time.monotonic()
                metrics_start_ms=int(time.time()*1000)
                report['collection_started_ms']=metrics_start_ms
                first_tick=tick(engine,root,run_dir,out,create=True)
                tick_count=1
                need((out/'d2_live_ledger.sqlite3').is_file(),'D2_LEDGER_NOT_CREATED')
                exclusive_json(out/'SOURCE_BINDING.json', {
                    'schema':'edgeguard.normal_runtime.source_binding.v1',
                    'source_run':str(run_dir),
                    'd2_engine_sha256':D2_SHA,
                    'mode':'NORMAL_TWO_DEVICE_REAL_TBCE_NO_FAULT',
                    'started_at_utc':report['started_at_utc'],
                    'd3_scope':'FROZEN_HISTORICAL_ONLY'
                })
                report['d2_first_tick']=first_tick
                console=start_console(root,package,out/'d2_live_ledger.sqlite3',run_dir)
                report['console_started']=True
                print('EDGEGUARD_NORMAL_CONSOLE=http://127.0.0.1:'+str(PORT)+'/',flush=True)
                print('D3=FROZEN_HISTORICAL_ONLY; D2=NEW_RUNTIME_EVENTS; FAULT_INJECTION=DISABLED',flush=True)
                while not stop_requested and time.monotonic()-started<max_seconds:
                    need(demo.gateway.poll() is None,'GATEWAY_EXITED_DURING_NORMAL_RUN')
                    need(demo.modbus.error is None and demo.modbus_b.error is None,'SUNSPEC_SIMULATOR_EXITED')
                    need(console.poll() is None,'CONSOLE_EXITED_DURING_NORMAL_RUN')
                    no_suppression(demo)
                    source_ends(run_dir)
                    age=time.time()-(run_dir/'fc03_gateway_events.jsonl').stat().st_mtime
                    need(-5<=age<=30,'FC03_SOURCE_STOPPED_UPDATING')
                    stats=tick(engine,root,run_dir,out,create=False)
                    tick_count+=1
                    if 'platform_fresh_rows' not in report and time.monotonic()-started>=20:
                        counts=v22.fresh_counts(metrics_start_ms,int(time.time()*1000))
                        need(all(counts.get(dev,0)>0 for dev in v22.EXPECTED_PORTS),
                             'TBCE_FRESH_TELEMETRY_MISSING')
                        report['platform_fresh_rows']=counts
                        print('TBCE_REAL_TELEMETRY_READBACK=PASS',flush=True)
                    if tick_count==2 or tick_count%40==0:
                        print('NORMAL_D2_TICK='+str(tick_count)+' CURSOR='+str(shadow_state(out)['cursor'])+
                              ' PENDING='+str(stats['pending']),flush=True)
                    time.sleep(POLL)
                report['stop_reason']='OPERATOR' if stop_requested else 'DURATION_LIMIT'
                print('NORMAL_RUNTIME_STOP_REQUESTED='+report['stop_reason'],flush=True)
                report['result']='STOPPING'
            except BaseException as e:
                error=e
                report['failure_type']=type(e).__name__
                report['failure_code']=str(e) if isinstance(e,Blocked) else 'UNEXPECTED_RUNTIME_ERROR'
                print('NORMAL_RUNTIME_BLOCKED='+report['failure_code'],flush=True)
            finally:
                report['ticks']=tick_count
                if started is not None:
                    report['collection_elapsed_seconds']=round(time.monotonic()-started,3)
                # Owned API first, Gateway producer second, D2 tail drain last.
                try:stop_console(console)
                except BaseException:
                    report['console_shutdown']='BLOCKED'
                else:report['console_shutdown']='CONFIRMED' if console is not None else 'NOT_STARTED'
                if demo is not None:
                    try:
                        demo.shutdown()
                        need(demo.gateway is None or demo.gateway.poll() is not None,'OWNED_GATEWAY_NOT_STOPPED')
                        report['gateway_shutdown']='CONFIRMED'
                    except BaseException as e:
                        report['gateway_shutdown']='BLOCKED_'+type(e).__name__
                    # Drain after producer shutdown, only if an output was successfully created.
                    if out is not None and (out/'d2_live_ledger.sqlite3').is_file() and report.get('gateway_shutdown')=='CONFIRMED':
                        try:
                            engine=imported(engine_path,'edgeguard_normal_drain_d2')
                            report['drain']=drain_after_stop(
                                lambda:tick(engine,root,run_dir,out,create=False),
                                lambda:shadow_state(out),lambda:source_ends(run_dir))
                        except BaseException as e:
                            report['drain']={'result':'BLOCKED','error_type':type(e).__name__}
                            if isinstance(e,Blocked):report['drain']['failure_code']=str(e)
                    try:
                        v22.redact_config(run_dir)
                        report['private_token_config_removed']=True
                    except BaseException:
                        report['private_token_config_removed']=False
                    report['run_end_utc']=datetime.now(timezone.utc).isoformat()
                    report['result']=('PASS_NORMAL_RUNTIME_STOPPED' if error is None and
                        report.get('gateway_shutdown')=='CONFIRMED' and
                        report.get('console_shutdown')=='CONFIRMED' and
                        report.get('private_token_config_removed') is True and
                        report.get('drain',{}).get('result')=='PASS' and
                        report.get('platform_fresh_rows') is not None else 'BLOCKED')
                    try:exclusive_json(run_dir/'normal_runtime_result.json',report)
                    except BaseException:
                        print('NORMAL_RUNTIME_AUDIT_WRITE_FAILED',flush=True)
                        report['result']='BLOCKED'
                    print('EDGEGUARD_NORMAL_RUNTIME_RESULT='+str(report['result']),flush=True)
                    print('NORMAL_RUNTIME_AUDIT='+str(run_dir/'normal_runtime_result.json'),flush=True)
                else:report['result']='BLOCKED'
            need(report['result']=='PASS_NORMAL_RUNTIME_STOPPED','NORMAL_RUNTIME_NOT_FULLY_ACCEPTED')
    finally:
        for s,h in original.items():signal.signal(s,h)

def main():
    p=argparse.ArgumentParser(description='EdgeGuard normal-runtime candidate; never inject faults')
    p.add_argument('action',choices=['inspect','run'])
    p.add_argument('--root',type=Path,default=Path.home()/'projects/edgeguard')
    p.add_argument('--max-seconds',type=int,default=900)
    p.add_argument('--confirm',default='')
    args=p.parse_args()
    pkg=Path(__file__).resolve().parent
    root=args.root.resolve(strict=True)
    need(60<=args.max_seconds<=28800,'DURATION_OUTSIDE_60_TO_28800_SECONDS')
    if args.action=='inspect':
        checked(root,pkg,online=False)
        print('NORMAL_RUNTIME_SOURCES=PASS_PINNED')
        print('NORMAL_RUNTIME_PLAN=TWO_DEVICE_REAL_TBCE_D2_WITH_CONSOLE_NO_FAULT')
        print('GATEWAY_STARTED=NO; MODEL_REQUESTS=0; FILE_WRITES=0')
        print('NORMAL_RUNTIME_INSPECT=PASS_READONLY')
        return
    need(args.confirm==CONFIRM,'EXPLICIT_REAL_PLATFORM_RUN_CONFIRMATION_REQUIRED')
    run(root,pkg,args.max_seconds)

if __name__=='__main__':
    try:main()
    except (Blocked,OSError,ValueError,RuntimeError,sqlite3.Error,subprocess.SubprocessError) as e:
        msg=str(e) if isinstance(e,Blocked) else type(e).__name__
        print('EDGEGUARD_NORMAL_RUNTIME_BLOCKED='+msg,file=sys.stderr,flush=True)
        raise SystemExit(2)
