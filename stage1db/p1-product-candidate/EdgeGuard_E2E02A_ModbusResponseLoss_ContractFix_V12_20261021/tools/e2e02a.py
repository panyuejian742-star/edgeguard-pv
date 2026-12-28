#!/usr/bin/env python3
"""EdgeGuard E2E-02A: one-shot *real Gateway* Modbus RESPONSE suppression.

Baseline: frozen successful E2E01 HostNet V2.2 and unmodified TB IoT Gateway 3.8.5.
Fault: suppress B's FC03 replies; B's TCP listener remains active (NOT a hard disconnect).
A remains healthy. No mock MQTT broker and no alarm sender. Never touches P13B/G2.
Nothing connects/sends or starts processes on preflight and contract-test.
"""
from __future__ import annotations
import argparse, ast
from contextlib import ExitStack
from datetime import datetime, timezone
import getpass, hashlib, importlib.util, json, os, pathlib, socket, subprocess, sys, time
from types import SimpleNamespace

Path = pathlib.Path
CANDIDATE = 'EdgeGuard_E2E02A_ModbusResponseLoss_ContractFix_V12_20261021'
BASE_REL = 'stage1db/p1-product-candidate/EdgeGuard_E2E01_HostNet_V22_Candidate_20261019/tools/e2e01.py'
BASE_SHA = '5c531704dd627bbec8eda3c1d25c33ee2920da88b50680159bf36ab544b2b877'
FREEZE_REL = 'stage1db/edgeguard-v1_9/runs/demo_44al_w5g/e2e01_real_tbce_result.json'
FREEZE_SHA = 'd897dc9b318a090613d759e1453f1bda59a80dc5c08bf70168b2244a6e6c2190'
SCHEMA = 'edgeguard.e2e02a.modbus_response_suppression.real_tbce_approval.v1'
CONFIRM = 'AUTHORIZE_E2E02A_B_ONLY_RESPONSE_SUPPRESSION_REAL_GATEWAY'
CLAIM = 'E2E02A_RUN_CLAIM.json'
APPROVAL = 'E2E02A_REAL_WRITE_APPROVAL.json'
OUTCOME = 'E2E02A_RUN_RESULT.json'
BASELINE_S = 12
FAULT_S = 24
RECOVER_S = 26
READINESS_S = 45
GATEWAY_MARKER_S = 12

class Blocked(RuntimeError): pass

def need(ok, why):
    if not ok: raise Blocked(why)

def file_sha(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for data in iter(lambda:f.read(65536),b''): h.update(data)
    return h.hexdigest()

def load_module(path):
    spec=importlib.util.spec_from_file_location('edgeguard_e202a_frozen_v22',path)
    need(spec is not None and spec.loader is not None,'V22_IMPORT_UNAVAILABLE')
    m=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m

def read_freeze(root):
    path=root/FREEZE_REL
    need(path.is_file() and not path.is_symlink(),'E2E01_FREEZE_REPORT_MISSING')
    need(file_sha(path)==FREEZE_SHA,'E2E01_FREEZE_HASH_CHANGED')
    report=json.loads(path.read_text(encoding='utf-8'))
    need(report.get('result')=='PASS' and report.get('gateway_shutdown')=='CONFIRMED' and report.get('private_gateway_config_removed') is True, 'E2E01_FREEZE_NOT_VERIFIED')
    for device in ('edgeguard-demo-inverter','edgeguard-demo-inverter-B'):
        need(int(report.get('fc03_success',{}).get(device,0))>=2,'E2E01_FC03_MISSING')
        need(int(report.get('pg_fresh_rows',{}).get(device,0))>0,'E2E01_PG_MISSING')
        need(bool(report.get('platform_child_ids',{}).get(device)),'E2E01_DEVICE_MISSING')
    return report

def source(root):
    root=root.resolve(strict=True)
    code=root/BASE_REL
    need(code.is_file() and not code.is_symlink(),'V22_EXECUTOR_MISSING')
    need(file_sha(code)==BASE_SHA,'V22_EXECUTOR_HASH_CHANGED')
    frozen=read_freeze(root)
    v22=load_module(code)
    # All existing immutable source, Gateway Git SHA, runtime-status checks.
    e201,v19,inputs,state=v22.checked(root)
    v22.predecessor_claim_check(root)
    v22.predecessor_v21_record_check(root)
    v22.host_s3_check_environment(root,v19.verify(root)['s3'])
    v22.need(v22.verify_hostnet_network(),'HOST_NETWORK_INVALID')
    v22.need((code.parent.parent/'E2E01_V22_RUN_RESULT.json').is_file(),'V22_RESULT_MISSING')
    v22_record=json.loads((code.parent.parent/'E2E01_V22_RUN_RESULT.json').read_text())
    need(v22_record.get('result')=='PASS','V22_BASELINE_NOT_PASS')
    return v22,e201,v19,inputs,state,frozen

def approval_target(v22):
    return dict(schema=SCHEMA,approved=True,
                scenario='B_FC03_RESPONSE_SUPPRESSION_NOT_TCP_DISCONNECT',
                control_device=v22.DEVICE_A, fault_device=v22.DEVICE_B,
                gateway=v22.GW, mqtt_host=v22.MQTT_HOST,mqtt_port=v22.MQTT_PORT,
                tb_http=v22.HTTP_BASE, baseline_s=BASELINE_S, fault_s=FAULT_S,
                recovery_s=RECOVER_S, auto_retry=False,
                scope='ONE_REAL_ORIGINAL_GATEWAY_TBCE_NO_UPSTREAM_EDIT_NO_P13B_WRITES')

def approved(pkg,v22):
    path=pkg/APPROVAL
    need(path.is_file() and not path.is_symlink(),'REAL_FAULT_INJECTION_APPROVAL_NOT_PRESENT')
    doc=json.loads(path.read_text(encoding='utf-8'))
    need(doc==approval_target(v22),'APPROVAL_SCOPE_INVALID')
    return file_sha(path)

def save_exclusive(path,doc):
    raw=(json.dumps(doc,indent=2,sort_keys=True,ensure_ascii=False)+'\n').encode()
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:
        f.write(raw);f.flush();os.fsync(f.fileno())
    return file_sha(path)

def mark_claim(pkg,approval_hash):
    path=pkg/CLAIM
    need(not path.exists() and not path.is_symlink(),'E202A_ALREADY_CLAIMED_NO_RERUN')
    return save_exclusive(path,dict(schema='edgeguard.e2e02a.claim.v1',
        approval_sha256=approval_hash,claimed_utc=datetime.now(timezone.utc).isoformat(),
        run_limit=1, automatic_retry=False))

def now_ms():return time.time_ns()//1_000_000

def count_samples(snapshot,name,key):
    """Contract enforcement without confusing physical register reads and TS rows."""
    return int(snapshot.get(name,{}).get(key,0))

def delta_counts(before,after,device):
    b=before.get(device,{})
    a=after.get(device,{})
    return {'good':int(a.get('good',0))-int(b.get('good',0)),
            'bad':int(a.get('bad',0))-int(b.get('bad',0))}

def healthy_watch(state):
    return state is not None and state.get('stale') is False

def unhealthy_watch(state):
    return state is not None and state.get('stale') is True

def classify(baseline,fault,recovered,watch_fault,watch_recovered,platform_baseline,platform_recovery):
    """Strict enough for proof. Never derive message loss ratio from FC03 vs PG."""
    a,b='edgeguard-demo-inverter','edgeguard-demo-inverter-B'
    dloss_a=delta_counts(baseline,fault,a)
    dloss_b=delta_counts(baseline,fault,b)
    drec_a=delta_counts(fault,recovered,a)
    drec_b=delta_counts(fault,recovered,b)
    check={
      'A_STAYS_FC03_HEALTHY_DURING_B_FAULT': dloss_a['good']>=2 and dloss_a['bad']==0,
      'B_FC03_RESPONSE_FAILURE_OBSERVED': dloss_b['bad']>=1,
      'B_STALE_WHILE_A_HEALTHY': unhealthy_watch(watch_fault.get(b)) and healthy_watch(watch_fault.get(a)),
      'A_STAYS_FC03_HEALTHY_AFTER_B_RECOVERY': drec_a['good']>=2 and drec_a['bad']==0,
      'B_FC03_RECOVERED_WITHOUT_GATEWAY_RESTART': drec_b['good']>=2,
      'B_WATCHDOG_RECOVERED_AND_A_HEALTHY': healthy_watch(watch_recovered.get(b)) and healthy_watch(watch_recovered.get(a)),
      'PLATFORM_BEFORE_FAULT_BOTH_POWER_VISIBLE': all(int(platform_baseline.get(n,{}).get('sun3_ac_power_w',0))>0 for n in (a,b)),
      'PLATFORM_AFTER_RECOVERY_BOTH_POWER_VISIBLE': all(int(platform_recovery.get(n,{}).get('sun3_ac_power_w',0))>0 for n in (a,b))
    }
    return check, {'B_fault_bad_fc03':dloss_b['bad'], 'A_fault_good_fc03':dloss_a['good'],
                   'B_recovery_good_fc03':drec_b['good'],'A_recovery_good_fc03':drec_a['good']}

def read_watch(v19,db,names):
    out={}
    for name in names:
        # read_status() is read-only and returns source journal's own watchdog state.
        watch,events,_=v19.read_status(db,name)
        out[name]=watch
    return out

def phase_wait(demo,e201,v19,probe,seconds,interval=.5):
    started=time.monotonic()
    while time.monotonic()-started < seconds:
        need(demo.gateway is not None and demo.gateway.poll() is None,'GATEWAY_STOPPED_DURING_PHASE')
        need(demo.modbus.error is None and demo.modbus_b.error is None,'SIMULATOR_ERROR')
        time.sleep(interval)
    return e201.probe_counts(probe)

def wait_ready(demo,e201,v19,probe):
    deadline=time.monotonic()+READINESS_S
    while time.monotonic()<deadline:
        need(demo.gateway.poll() is None, 'GATEWAY_EXITED_DURING_STARTUP')
        need(demo.modbus.error is None and demo.modbus_b.error is None,'SIMULATOR_START_FAILED')
        counts=e201.probe_counts(probe)
        if all(counts.get(d,{}).get('good',0)>=2 for d in ('edgeguard-demo-inverter','edgeguard-demo-inverter-B')):
            return counts
        time.sleep(.35)
    raise Blocked('FC03_BOTH_NOT_READY_WITHIN_45S')

def rest_segment(v22,jwt,ids,start,end):
    need(int(start)>0 and int(end)>int(start),'TIME_SEGMENT_BAD')
    return v22.api_readback(jwt,ids,int(start),int(end))

def run(root,pkg,v22,e201,v19,inputs,state,approval_hash):
    v22._docker_running(v22.PG_CONTAINER)
    v22._docker_running(v22.TB_CONTAINER)
    # V22 shared runtime lock, V22 own candidate lock, E202A own lock.
    with ExitStack() as stack:
        for file in (state/'instance.lock', (root/BASE_REL).parent.parent/'e2e01_instance.lock',pkg/'e2e02a_instance.lock'):
            stack.enter_context(v22.lock(file))
        v22.port_probe()
        v22.gateway_identity()
        gateway_token=getpass.getpass('ThingsBoard Gateway device Access Token (hidden): ')
        need(gateway_token,'GATEWAY_TOKEN_MISSING')
        v22.credential_matches(gateway_token)
        print('GATEWAY_TOKEN_MATCH=PASS',flush=True)
        user=input('ThingsBoard tenant email: ').strip()
        password=getpass.getpass('ThingsBoard tenant password (hidden): ')
        jwt=v22.tenant_jwt(user,password)
        del user,password
        print('TENANT_REST_LOGIN=PASS',flush=True)
        with socket.create_connection((v22.MQTT_HOST,v22.MQTT_PORT),timeout=4): pass
        # Consume the attempt only after credentials and local services are verified.
        # From here, the run may cause real side effects: do not retry automatically.
        mark_claim(pkg,approval_hash)
        print('E202A_CLAIM=CREATED_ONCE',flush=True)
        demo=None;run_dir=None
        report={
         'schema':'edgeguard.e2e02a.real_gateway_fault_evidence.v1',
         'result':'BLOCKED', 'failure':None,
         'scenario':'B_FC03_RESPONSE_SUPPRESSION_NOT_TCP_DISCONNECT',
         'baseline_e2e01_sha256':FREEZE_SHA,'v22_source_sha256':BASE_SHA,
         'approval_sha256':approval_hash,
         'run_started_ms':now_ms(),
         'gateway_source_modified':False,'mock_platform_started':False,
         'separate_alarm_sender_started':False,
         'ground_truth':[],'checkpoints':{},'platform':{},'criteria':{},'metrics':{},
        }
        try:
            RealDual=v22.build_gateway_class(e201,v19)
            demo=RealDual(root,SimpleNamespace(root=root,auto=False,self_test=False))
            run_dir=demo.run_dir
            need(run_dir.resolve().is_relative_to((root/'stage1db/edgeguard-v1_9/runs').resolve()),'RUN_OUTSIDE_EXPECTED_DIR')
            v22.validate_modbus(run_dir/'config/modbus.json')
            cfg=run_dir/'config/tb_gateway.json'
            obj=json.loads(cfg.read_text(encoding='utf-8'))
            v22.private_cfg(cfg,v22.gateway_config(obj,gateway_token,run_dir))
            del obj,gateway_token
            print('E202A_REAL_RUN_DIR='+str(run_dir),flush=True)
            launcher=e201.load(inputs['launcher'],'e202a_frozen_fc03_launcher')
            with launcher.instrument_gateway_subprocess(v19,run_dir,inputs['probe'].parent) as (probe,calls):
                demo.start()
                need(calls['gateway']==1,'GATEWAY_COUNT_NOT_ONE')
            report['gateway_pid']=demo.gateway.pid
            marker='EDGEGUARD_FC03_GATEWAY_READ_INSTRUMENTED'
            deadline=time.monotonic()+GATEWAY_MARKER_S
            while time.monotonic()<deadline:
                need(demo.gateway.poll() is None,'GATEWAY_EXIT_BEFORE_PROBE_READY')
                if demo.gateway_log.is_file() and marker in demo.gateway_log.read_text(errors='replace'):
                    break
                time.sleep(.25)
            else:raise Blocked('FC03_PROBE_NOT_LOADED')
            print('E202A_GATEWAY_PROBE=PASS',flush=True)
            counts_ready=wait_ready(demo,e201,v19,probe)
            print('E202A_BOTH_FC03_READY=PASS',flush=True)
            # Baseline windows are separate and tied to real platform timestamp bounds.
            t0=now_ms()
            before=phase_wait(demo,e201,v19,probe,BASELINE_S)
            t1=now_ms()
            ids=v22.child_ids()
            platform_baseline=rest_segment(v22,jwt,ids,t0-1500,t1+1500)
            report['checkpoints']['baseline']={'start_ms':t0,'end_ms':t1,'fc03':before,
             'watchdog':read_watch(v19,demo.db,v22.EXPECTED_PORTS),'platform_rest_counts':platform_baseline}
            need(all(platform_baseline.get(n,{}).get('sun3_ac_power_w',0)>0 for n in v22.EXPECTED_PORTS),
                 'NO_REAL_PLATFORM_BASELINE')
            # Fault: B responds to TCP connections but suppresses Modbus replies. This is NOT port down.
            fault_started=now_ms()
            report['ground_truth'].append({'device':v22.DEVICE_B,'action':'SUPPRESS_MODBUS_RESPONSES',
             'timestamp_ms':fault_started,'method':'ControllableSunSpecDevice.suppress.set',
             'fault_type':'FC03_RESPONSE_LOSS_NOT_HARD_TCP_DISCONNECT'})
            demo.modbus_b.suppress.set()
            print('E202A_INJECT=B_RESPONSE_SUPPRESSION_ON',flush=True)
            bad_watch_seen=None
            deadline=time.monotonic()+FAULT_S
            while time.monotonic()<deadline:
                need(demo.gateway.poll() is None,'GATEWAY_DIED_DURING_FAULT')
                need(demo.modbus.error is None and demo.modbus_b.error is None,'SIMULATOR_ERROR_DURING_FAULT')
                watch=read_watch(v19,demo.db,v22.EXPECTED_PORTS)
                if bad_watch_seen is None and unhealthy_watch(watch.get(v22.DEVICE_B)):
                    bad_watch_seen=now_ms()
                time.sleep(.5)
            fault_ended=now_ms()
            fault=e201.probe_counts(probe)
            fault_watch=read_watch(v19,demo.db,v22.EXPECTED_PORTS)
            report['checkpoints']['fault']={'start_ms':fault_started,'end_ms':fault_ended,
                'fc03':fault,'watchdog':fault_watch,'first_b_stale_ms':bad_watch_seen}
            print('E202A_B_FC03_BAD_DELTA='+str(delta_counts(before,fault,v22.DEVICE_B)['bad']),flush=True)
            # Always restore the controlled suppression before checking the recovery window.
            restore_at=now_ms()
            demo.modbus_b.suppress.clear()
            report['ground_truth'].append({'device':v22.DEVICE_B,'action':'RESTORE_MODBUS_RESPONSES',
                 'timestamp_ms':restore_at,'method':'ControllableSunSpecDevice.suppress.clear'})
            print('E202A_INJECT=B_RESPONSE_SUPPRESSION_OFF',flush=True)
            first_b_good_ms=None; first_b_fresh_ms=None; watchdog_recovered_at=None
            deadline=time.monotonic()+RECOVER_S
            original_good=fault.get(v22.DEVICE_B,{}).get('good',0)
            while time.monotonic()<deadline:
                need(demo.gateway.poll() is None,'GATEWAY_DIED_DURING_RECOVERY')
                need(demo.modbus.error is None and demo.modbus_b.error is None,'SIMULATOR_ERROR_DURING_RECOVERY')
                cnt=e201.probe_counts(probe)
                if first_b_good_ms is None and cnt.get(v22.DEVICE_B,{}).get('good',0)>original_good:
                    first_b_good_ms=now_ms()
                watch=read_watch(v19,demo.db,v22.EXPECTED_PORTS)
                if watchdog_recovered_at is None and healthy_watch(watch.get(v22.DEVICE_B)):
                    watchdog_recovered_at=now_ms()
                time.sleep(.5)
            recovery_end=now_ms()
            recovered=e201.probe_counts(probe)
            recovery_watch=read_watch(v19,demo.db,v22.EXPECTED_PORTS)
            # DB & REST readback are application evidence; the B phase should have resumed physical power samples.
            pg_recovery=v22.fresh_counts(restore_at-1000,recovery_end+2500)
            recovery_platform=rest_segment(v22,jwt,ids,restore_at-1000,recovery_end+2500)
            report['checkpoints']['recovery']={'start_ms':restore_at,'end_ms':recovery_end,
             'fc03':recovered,'watchdog':recovery_watch, 'platform_rest_counts':recovery_platform,
             'pg_fresh_rows':pg_recovery}
            checks,metrics=classify(before,fault,recovered,fault_watch,recovery_watch,
                                     platform_baseline,recovery_platform)
            checks['POSTGRES_BOTH_RECOVERED']=all(pg_recovery.get(n,0)>0 for n in v22.EXPECTED_PORTS)
            report['criteria']=checks
            report['metrics']=metrics | {
                'fault_stale_detection_ms': (bad_watch_seen-fault_started if bad_watch_seen is not None else None),
                'recovery_first_good_fc03_ms':(first_b_good_ms-restore_at if first_b_good_ms is not None else None),
                'recovery_watchdog_healthy_ms':(watchdog_recovered_at-restore_at if watchdog_recovered_at is not None else None),
                # REST values recorded as counts; no fabricated first arrival timestamp.
            }
            need(all(checks.values()),'FAULT_RECOVERY_CRITERIA_FAILED')
            report['result']='PASS'
            print('E202A_B_RESPONSE_LOSS_RECOVERY=PASS_REAL_TBCE',flush=True)
        except BaseException as exc:
            # Record only type + curated message, never raw HTTP replies or Gateway secret config.
            report['failure']=f'{type(exc).__name__}: {exc}'
            print('E202A_RUN_BLOCKED='+report['failure'],flush=True)
        finally:
            if demo is not None:
                try:
                    demo.modbus_b.suppress.clear()
                    demo.modbus.suppress.clear()
                    demo.shutdown()
                    report['gateway_shutdown']='CONFIRMED'
                except BaseException as exc:
                    report['gateway_shutdown']='NOT_CONFIRMED'
                    report['shutdown_error_type']=type(exc).__name__
                    report['result']='BLOCKED'
                if run_dir is not None:
                    try:
                        v22.redact_config(run_dir)
                        report['private_gateway_config_removed']=True
                    except BaseException as exc:
                        report['private_gateway_config_removed']=False
                        report['redact_error_type']=type(exc).__name__
                        report['result']='BLOCKED'
                    try:
                        path=run_dir/'e2e02a_real_tbce_result.json'
                        save_exclusive(path,report)
                        print('E202A_AUDIT='+str(path),flush=True)
                    except BaseException as exc:
                        print('E202A_AUDIT_WRITE_FAILED='+type(exc).__name__,flush=True)
            # Never auto restart an ambiguous attempt.
        need(report.get('result')=='PASS' and report.get('gateway_shutdown')=='CONFIRMED'
             and report.get('private_gateway_config_removed') is True,
             'E202A_NOT_FULLY_VERIFIED_CHECK_AUDIT')

def write_outcome(pkg,result,error='NONE'):
    if not (pkg/CLAIM).is_file():return
    try:
        save_exclusive(pkg/OUTCOME,{'schema':'edgeguard.e2e02a.run_result.v1',
           'result':result,'error_type':error,'claim_sha256':file_sha(pkg/CLAIM),
           'automatic_retry':False,'recorded_utc':datetime.now(timezone.utc).isoformat()})
        print('E202A_RUN_RESULT='+result,flush=True)
    except FileExistsError:
        print('E202A_RESULT_ALREADY_EXISTS_MANUAL_REVIEW',flush=True)

def preflight(root,pkg):
    v22,e201,v19,inputs,state,frozen=source(root)
    print('E202A_E2E01_FREEZE_SHA256='+FREEZE_SHA)
    print('E202A_V22_FROZEN_EXECUTOR_SHA256='+BASE_SHA)
    print('E202A_FAULT_METHOD=MODBUS_RESPONSE_SUPPRESSION_B_ONLY_NOT_TCP_DISCONNECT')
    print('E202A_A_CONTROL=HEALTHY_UNCHANGED')
    print('E202A_UPSTREAM_EDIT=NONE')
    print('E202A_REAL_APPROVAL='+('PRESENT' if (pkg/APPROVAL).exists() else 'NOT_PRESENT'))
    print('E202A_REAL_RUN_CLAIM='+('PRESENT' if (pkg/CLAIM).exists() else 'NOT_PRESENT'))
    print('GATEWAY_STARTED=NO')
    print('MQTT_SEND=0')
    print('P13B_G2_WRITES=0')
    print('E202A_PREFLIGHT=PASS_READONLY')

def frozen_s6_suppress_contract(root, s6, v19):
    """Read immutable on-disk S6 source; avoid inspect.getsource on dynamic modules.

    v19.verify() already pins the frozen S6 hash. Check it again here, and
    check this is the exact on-disk module that produced the class.
    No simulator constructed, no Gateway started, no network or writes.
    """
    import ast
    source_path = root / 'stage1db/s6-tools/EdgeGuard_V14_DataStale_S6_E2E.py'
    need(source_path.is_file() and not source_path.is_symlink(),
         'S6_FROZEN_SOURCE_MISSING_OR_UNSAFE')
    need(Path(s6.__file__).resolve() == source_path.resolve(strict=True),
         'S6_DYNAMIC_MODULE_SOURCE_PATH_CHANGED')
    need(file_sha(source_path) == v19.S6_SHA, 'S6_FROZEN_SOURCE_HASH_CHANGED')
    tree = ast.parse(source_path.read_text(encoding='utf-8'), filename=str(source_path))
    classes = [n for n in tree.body
               if isinstance(n, ast.ClassDef) and n.name == 'ControllableSunSpecDevice']
    need(len(classes) == 1, 'S6_CONTROLLABLE_CLASS_DEFINITION_MISSING_OR_DUPLICATE')
    uses_suppress = any(
        isinstance(n, ast.Attribute) and n.attr == 'suppress'
        and isinstance(n.value, ast.Name) and n.value.id == 'self'
        for n in ast.walk(classes[0])
    )
    need(uses_suppress, 'S6_RESPONSE_SUPPRESSION_API_MISSING')
    print('E202A_S6_FROZEN_SOURCE_HASH=PASS')
    print('E202A_S6_SUPPRESS_AST_CONTRACT=PASS')


def _call_path(node):
    """Static call target for a pinned source. No eval and no method invocation."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        left=_call_path(node.value)
        return left + '.' + node.attr if left else None
    return None


def _called_paths(node):
    return [_call_path(n.func) for n in ast.walk(node) if isinstance(n,ast.Call)]


def _one_class(tree,name):
    found=[n for n in ast.walk(tree) if isinstance(n,ast.ClassDef) and n.name==name]
    need(len(found)==1,'FROZEN_CLASS_MISSING_OR_DUPLICATED_'+name)
    return found[0]


def _one_method(cls,name):
    found=[n for n in cls.body if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)) and n.name==name]
    need(len(found)==1,'FROZEN_METHOD_MISSING_OR_DUPLICATED_'+name)
    return found[0]


def frozen_dual_b_contract(root,e201,v22):
    """Inspect pinned E201/V22 and E202A code ownership, not unrelated E201 fault scenarios.

    E201 constructs B, V22 launches real A+B, E202A alone suppresses B.
    Both frozen dependency modules are loaded via spec.exec_module without requiring
    sys.modules registration. None of these checks create instances or start a process.
    """
    import ast
    e201_path=root/'stage1db/e2-multidevice-candidate/EdgeGuard_E201_DualDevice_Gateway_Test_v1_2.py'
    need(e201_path.is_file() and not e201_path.is_symlink(),'E201_SOURCE_MISSING_OR_SYMLINK')
    need(Path(e201.__file__).resolve()==e201_path.resolve(strict=True),
         'E201_DYNAMIC_MODULE_SOURCE_PATH_CHANGED')
    need(file_sha(e201_path)==v22.E201_SHA,'E201_FROZEN_SOURCE_SHA_MISMATCH')
    e201_tree=ast.parse(e201_path.read_text(encoding='utf-8'),filename=str(e201_path))
    dual=_one_class(e201_tree,'DualDemo')
    constructor=_one_method(dual,'__init__')
    b_assign=any(isinstance(n,(ast.Assign,ast.AnnAssign)) and
                 any(_call_path(t)=='self.modbus_b' for t in
                     (n.targets if isinstance(n,ast.Assign) else [n.target]))
                 for n in ast.walk(constructor))
    need(b_assign,'E201_B_DEVICE_CREATION_MISSING')
    need('self.modbus_b.start' in _called_paths(_one_method(dual,'start')),
         'E201_B_DEVICE_START_MISSING')
    need('self.modbus_b.close' in _called_paths(_one_method(dual,'shutdown')),
         'E201_B_DEVICE_CLEANUP_MISSING')
    print('E202A_E201_B_DEVICE_LIFECYCLE=PASS_SOURCE_SHA_PINNED')

    v22_path=Path(v22.__file__)
    need(v22_path.is_file() and not v22_path.is_symlink() and file_sha(v22_path)==BASE_SHA,
         'V22_REAL_LAUNCHER_SOURCE_SHA_MISMATCH')
    v22_tree=ast.parse(v22_path.read_text(encoding='utf-8'),filename=str(v22_path))
    realdual=_one_class(v22_tree,'RealDual')
    real_start=set(_called_paths(_one_method(realdual,'start')))
    need({'self.modbus_b.start','self.modbus.start','v19.subprocess.Popen'}.issubset(real_start),
         'V22_REAL_DUAL_START_CONTRACT_MISSING')
    real_stop=set(_called_paths(_one_method(realdual,'shutdown')))
    need({'self.modbus_b.close','self.modbus.close'}.issubset(real_stop),
         'V22_REAL_DUAL_CLEANUP_CONTRACT_MISSING')
    print('E202A_V22_REAL_DUAL_LIFECYCLE=PASS_SOURCE_SHA_PINNED')

    own_path=Path(__file__).resolve(strict=True)
    own_tree=ast.parse(own_path.read_text(encoding='utf-8'),filename=str(own_path))
    methods=_called_paths(next(n for n in own_tree.body if isinstance(n,ast.FunctionDef) and n.name=='run'))
    need(methods.count('demo.modbus_b.suppress.set')==1 and
         methods.count('demo.modbus_b.suppress.clear')>=2 and
         'demo.modbus.suppress.set' not in methods,
         'E202A_B_ONLY_INJECTION_RESTORE_CONTRACT_MISSING')
    print('E202A_B_ONLY_INJECTION_RESTORE=PASS_SOURCE_AST')


def contract_test(root,pkg):
    v22,e201,v19,inputs,state,frozen=source(root)
    need(hasattr(v22.build_gateway_class(e201,v19),'start'),'REAL_DUAL_START_MISSING')
    s6=v19.verify(root)['s6']
    cls=getattr(s6,'ControllableSunSpecDevice',None)
    need(cls is not None and callable(getattr(cls,'start',None)) and callable(getattr(cls,'close',None)),
         'S6_CONTROLLABLE_SIMULATOR_API_MISSING')
    frozen_s6_suppress_contract(root,s6,v19)
    frozen_dual_b_contract(root,e201,v22)
    print('E202A_REAL_E201_SUPPRESS_CONTRACT=PASS_SOURCE_VERIFIED')
    print('E202A_V22_REAL_GATEWAY_CLASS=PASS_CONSTRUCTED_NOT_STARTED')
    print('GATEWAY_STARTED=NO')
    print('E202A_CONTRACT_TEST=PASS_READONLY_NO_NETWORK')

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('action',choices=['preflight','contract-test','run'])
    parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--confirm',default='')
    args=parser.parse_args()
    root=args.root.resolve(strict=True)
    pkg=Path(__file__).resolve().parent.parent
    if args.action=='preflight':preflight(root,pkg);return
    if args.action=='contract-test':contract_test(root,pkg);return
    need(args.confirm==CONFIRM,'EXPLICIT_REAL_FAULT_AUTHORIZATION_REQUIRED')
    v22,e201,v19,inputs,state,freeze=source(root)
    approval_hash=approved(pkg,v22)
    try:
        run(root,pkg,v22,e201,v19,inputs,state,approval_hash)
    except BaseException as exc:
        write_outcome(pkg,'BLOCKED',type(exc).__name__)
        raise
    else:
        write_outcome(pkg,'PASS')

if __name__=='__main__':
    try:main()
    except (Blocked,ValueError,KeyError,TypeError,AssertionError,OSError,
            subprocess.SubprocessError,PermissionError) as exc:
        print('E202A_BLOCKED='+str(exc),file=sys.stderr,flush=True)
        raise SystemExit(2)
