#!/usr/bin/env python3
"""EdgeGuard E2E01 HostNet V2.2 real ThingsBoard CE candidate. No upstream/source edits.

`doctor` / `host-preflight`: entirely local read-only; `run`: requires V2 external per-run approval
file, explicit confirmation, gateway token and tenant login. Writes only fresh
V1.9 run directory / this candidate's run lock / ThingsBoard CE telemetry.
"""
from __future__ import annotations
import argparse
from contextlib import contextmanager
import datetime as dt
import fcntl
import getpass
import hashlib
import importlib.util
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
import urllib.error
import urllib.parse
import urllib.request

ROOT_REL = 'stage1db/e2-multidevice-candidate/EdgeGuard_E201_DualDevice_Gateway_Test_v1_2.py'
V19_REL = 'stage1db/v19-tools/edgeguard_unified_fault_demo.py'
E201_SHA = 'ac8a15b5e8f35dc7818ffc2d94c5bba79ad8b6ef222e1f608673659d8f84a7a7'
V19_SHA = 'da15c1bbd2594f255bfea8fa135bc476a2f549e1631800d924b4f59808147a96'
APPROVAL_SCHEMA = 'edgeguard.e2e01.hostnet_v22.real_tbce_human_approval.v1'
CONFIRM = 'AUTHORIZE_E2E01_HOSTNET_V22_TWO_INVERTER_60S'
DEVICE_A = 'edgeguard-demo-inverter'
DEVICE_B = 'edgeguard-demo-inverter-B'
GW = 'eg-e2e01-tbce-gateway-001'
EXPECTED_PORTS = {DEVICE_A: 25021, DEVICE_B: 25022}
TS_KEYS = ('sun3_ac_power_w', 'sun3_operating_state', 'edgeguard_health_status')
HTTP_BASE = 'http://127.0.0.1:18080'
PG_CONTAINER = 'edgeguard-p13c-tbce-postgres-1'
TB_CONTAINER = 'edgeguard-p13c-tbce-thingsboard-ce-1'
MQTT_HOST, MQTT_PORT = '127.0.0.1', 11883

class Blocked(RuntimeError):
    pass

def need(ok, reason):
    if not ok: raise Blocked(str(reason))

def sha(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for b in iter(lambda:f.read(65536), b''): h.update(b)
    return h.hexdigest()

def load(path,name):
    spec=importlib.util.spec_from_file_location(name,path)
    need(spec is not None and spec.loader is not None, 'LOAD_FAILED_'+name)
    m=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m

def checked(root):
    root=root.resolve(strict=True)
    need((root/'stage1db').is_dir(), 'WRONG_PROJECT_ROOT')
    need((root/'stage1db/edgeguard-v1_9/manifest.json').is_file(), 'V19_FROZEN_BRANCH_MISSING_NO_AUTO_CREATE')
    for rel,expect in ((ROOT_REL,E201_SHA),(V19_REL,V19_SHA)):
        path=root/rel
        need(path.is_file() and not path.is_symlink(), 'FROZEN_SOURCE_MISSING_'+rel)
        need(sha(path)==expect, 'FROZEN_SOURCE_DRIFT_'+rel)
    p=root/'stage1db/.venv-modbus312/bin/python'
    need(p.is_file() and p.resolve()==Path(sys.executable).resolve(), 'RUN_WITH_MODBUS312_PYTHON')
    e201=load(root/ROOT_REL,'e2e01_e201_source')
    sources=e201.verify_sources(root)
    v19=load(root/V19_REL,'e2e01_v19_source')
    v19.verify(root)
    state=root/'stage1db/edgeguard-runtime-state'
    need(state.is_dir() and not state.is_symlink(), 'STATE_DIR_MISSING')
    st=state/'last_runtime.json'
    need(st.is_file() and not st.is_symlink(), 'RUNTIME_STATUS_MISSING')
    data=json.loads(st.read_text(encoding='utf-8'))
    need(data.get('status')=='STOPPED', 'OTHER_RUNTIME_NOT_STOPPED')
    need(not (state/'control.sock').exists(), 'CONTROL_SOCKET_EXISTS')
    return e201,v19,sources,state


def verify_hostnet_network():
    """Validate *routable WSL integration namespace*, not PID-1 namespace equality.

    WSL may disallow readlink(/proc/1/ns/net) even when loopback-mapped
    ThingsBoard services are reachable. Do not use sudo, chmod or bypass other
    frozen S3 checks. This function opens no network sockets and makes no writes.
    Connectivity to local ThingsBoard CE is checked again in the real run path.
    """
    release=Path('/proc/sys/kernel/osrelease').read_text(encoding='utf-8').lower()
    need('microsoft' in release or 'wsl' in release, 'WSL_KERNEL_NOT_CONFIRMED')
    ns=os.readlink('/proc/self/ns/net')
    need(ns.startswith('net:[') and ns.endswith(']') and ns[5:-1].isdigit(),
         'CURRENT_NETWORK_NAMESPACE_UNREADABLE')
    route=subprocess.run(['ip','-4','route','show','default'],
                         capture_output=True,text=True,timeout=6,check=True)
    need(any(line.strip().startswith('default ') for line in route.stdout.splitlines()),
         'WSL_HOST_IPV4_DEFAULT_ROUTE_MISSING')
    lo=subprocess.run(['ip','-4','addr','show','dev','lo'],
                      capture_output=True,text=True,timeout=6,check=True)
    need(any('inet 127.0.0.1/' in line for line in lo.stdout.splitlines()),
         'WSL_HOST_LOOPBACK_IPV4_MISSING')
    return True

def host_s3_check_environment(root,s3):
    """S3 *frozen* content/dependency preflight under WSL HOST network.

    Exact source-aligned S3 checks, except its two legacy sandbox isolation-only
    conditions. We NEVER patch the frozen S3 source file. Host network is
    bounded by the caller's two loopback Modbus ports and local TBCE target.
    The loaded S3 is already SHA-pinned by V1.9.verify(root).
    """
    s3.need(sys.version_info[:3] == (3, 12, 15), 'Python 3.12.15 expected')
    s3.need(Path(sys.prefix).resolve() == (root / 'stage1db/.venv-modbus312').resolve(),
         'must run under separate .venv-modbus312')
    # WSL host-network capability: PID 1's netns link may be restricted.
    # Fail closed if no WSL kernel, default IPv4 route or loopback.
    s3.need(verify_hostnet_network() is True, 'HOST_NETWORK_NAMESPACE_REQUIRED')
    s3.need(s3.git(root, 'rev-parse', 'HEAD') == s3.UPSTREAM_SHA, 'upstream Git SHA differs')
    s3.need(not s3.git(root, 'status', '--porcelain'), 'upstream working directory dirty')
    stage = root / 'stage1db'
    s3.need(s3.digest(stage / 'edgeguard_v11_sunspec_s1_e2e.py') == s3.S1_SHA256,
         'frozen S1 script checksum mismatch')
    s3.need(s3.digest(stage / 'edgeguard_v11_sunspec_s2_e2e.py') == s3.S2_SHA256,
         'frozen S2 script checksum mismatch')
    s3.need(s3.digest(stage / 'gate_b34_gateway_baseline.py') == s3.B34_SHA, 'B3-4 changed')
    s3.need(s3.digest(stage / 'gate_b35_mqtt_connector_e2e.py') == s3.B35_SHA, 'B3-5 changed')
    base = stage / 'runtime/b3/config'
    s3.need(s3.digest(base / 'tb_gateway.json') == s3.CONFIG_SHA, 'baseline config changed')
    s3.need(s3.digest(base / 'logs.json') == s3.LOG_SHA, 'baseline logging config changed')
    v11 = stage / 'edgeguard-v1_1'
    manifest = json.loads((v11 / 'manifest.json').read_text())
    s3.need(manifest.get('upstream_sha') == s3.UPSTREAM_SHA,
         'V1.1 source provenance differs')
    for item, expected in manifest['file_sha256'].items():
        s3.need(s3.digest(v11 / item) == expected,
             'V1.1 file checksum mismatch: ' + item)
    s3.need(not (Path('/tmp/gateway').exists() or Path('/tmp/gateway').is_symlink()),
         '/tmp/gateway may be shared by another service')
    from importlib.metadata import version
    s3.need(version('pymodbus') == '3.9.2', 'pymodbus version differs')
    s3.need(version('pyserial') == '3.5', 'pyserial version differs')
    s3.need(version('pyserial-asyncio') == '0.6', 'pyserial-asyncio version differs')
    preflight_env = {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
                     'HOME': str(stage / 'runtime/b3'), 'LANG': 'C.UTF-8',
                     'PYTHONPATH': str(v11 / 'source'), 'PYTHONNOUSERSITE': '1',
                     'PYTHONDONTWRITEBYTECODE': '1'}
    child = subprocess.run([sys.executable, '-B', '-c',
             'from thingsboard_gateway.connectors.modbus.modbus_connector import AsyncModbusConnector'],
             env=preflight_env, capture_output=True, text=True, timeout=15)
    s3.need(child.returncode == 0, 'Modbus connector import failed: ' + child.stderr[-1800:])
    return base, v11, preflight_env


def consume_v2_run_claim(pkg, approval_sha):
    """O_EXCL one-shot claim. A blocked/failed run consumes its one attempt."""
    path=pkg/'E2E01_V22_RUN_CLAIM.json'
    need(not path.exists() and not path.is_symlink(), 'V22_RUN_ALREADY_CLAIMED_DO_NOT_RERUN')
    doc={'schema':'edgeguard.e2e01.hostnet_v22.run_claim.v1',
         'approval_sha256':approval_sha,
         'claimed_utc':dt.datetime.now(dt.timezone.utc).isoformat(),
         'scope':'ONE_V22_REAL_TWO_DEVICE_60S_ATTEMPT', 'automatic_retry':False}
    raw=(json.dumps(doc,sort_keys=True,indent=2)+'\n').encode()
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:
        f.write(raw);f.flush();os.fsync(f.fileno())
    print('E2E01_V22_RUN_CLAIM=CREATED_ONCE',flush=True)
    return sha(path)

def approved(pkg):
    path=pkg/'E2E01_V22_REAL_WRITE_APPROVAL.json'
    need(path.is_file() and not path.is_symlink(), 'REAL_E2E_WRITE_NOT_AUTHORIZED')
    data=json.loads(path.read_text(encoding='utf-8'))
    target={
        'schema': APPROVAL_SCHEMA,
        'approved': True,
        'duration_seconds':60,
        'gateway':GW,
        'devices':[DEVICE_A,DEVICE_B],
        'mqtt_host':MQTT_HOST,
        'mqtt_port':MQTT_PORT,
        'tb_http': HTTP_BASE,
        'scope':'REAL_GATEWAY_FC03_TO_TBCE_TELEMETRY_ONLY_NO_ALARM_SENDER',
    }
    need(data==target,'APPROVAL_SCOPE_MISMATCH')
    return sha(path)

@contextmanager
def lock(path):
    need(path.is_file() and not path.is_symlink(), 'LOCK_FILE_MISSING_OR_UNSAFE_'+path.name)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        try: fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: raise Blocked('LOCK_ALREADY_HELD_'+path.name)
        yield
    finally:
        try: fcntl.flock(fd,fcntl.LOCK_UN)
        finally: os.close(fd)

def _docker_running(name):
    r=subprocess.run(['docker','inspect','-f','{{.State.Running}}',name],capture_output=True,text=True,timeout=12)
    need(r.returncode==0 and r.stdout.strip()=='true','CONTAINER_STOPPED_'+name)

def pg(sql):
    # No secrets placed on host command line; secrets stay inside DB container.
    cmd=['docker','exec','-i',PG_CONTAINER,'sh','-c',
         'export PGPASSWORD="${POSTGRES_PASSWORD:-}"; '
         'exec psql -X -q -A -t -v ON_ERROR_STOP=1 '
         '-U "${POSTGRES_USER:-postgres}" -d "${POSTGRES_DB:-thingsboard}"']
    r=subprocess.run(cmd,input='BEGIN READ ONLY;\n'+sql+'\nCOMMIT;\n',text=True,
                     capture_output=True,timeout=30)
    need(r.returncode==0, 'POSTGRES_READ_ONLY_QUERY_FAILED')
    return [x.strip() for x in r.stdout.splitlines() if x.strip()]

def credential_matches(token):
    rows=pg("""SELECT credentials_id FROM device_credentials c
              JOIN device d ON d.id=c.device_id
              WHERE d.name='eg-e2e01-tbce-gateway-001'
              AND c.credentials_type='ACCESS_TOKEN';""")
    import hmac
    need(len(rows)==1 and hmac.compare_digest(rows[0],token), 'GATEWAY_TOKEN_MISMATCH')

def gateway_identity():
    # Include both count and JSON gateway flag. Check device has been marked as Gateway in UI.
    rows=pg("""SELECT count(*)::text || '|' ||
               count(*) FILTER(WHERE (COALESCE(additional_info,'{}')::jsonb->>'gateway')='true')::text
               FROM device WHERE name='eg-e2e01-tbce-gateway-001';""")
    need(rows==['1|1'],'TB_GATEWAY_DEVICE_MISSING_OR_NOT_GATEWAY')
    return True

def port_probe():
    for port in (25021,25022):
        s=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        try:
            s.bind(('127.0.0.1',port))
        except OSError as exc:
            raise Blocked(f'MODBUS_PORT_UNAVAILABLE_{port}') from exc
        finally: s.close()

def api(path,token=None,method='GET',body=None):
    url=HTTP_BASE+path
    need(url.startswith(HTTP_BASE+'/api/'), 'INVALID_LOCAL_HTTP_URL')
    headers={'Accept':'application/json'}
    if token:headers['X-Authorization']='Bearer '+token
    if body is not None:headers['Content-Type']='application/json'
    req=urllib.request.Request(url,data=json.dumps(body).encode() if body is not None else None,
                               headers=headers,method=method)
    try:
        with urllib.request.urlopen(req,timeout=9) as f:
            data=f.read(1024*1024)
            need(len(data)<1024*1024,'API_RESPONSE_TOO_LARGE')
            return json.loads(data)
    except (urllib.error.URLError,ValueError,OSError) as exc:
        # Never include the HTTP body or JWT in exceptions.
        raise Blocked('THINGSBOARD_REST_REQUEST_FAILED_'+path.split('?')[0]) from None

def tenant_jwt(user,pwd):
    need(user and pwd, 'MISSING_TENANT_LOGIN')
    response=api('/api/auth/login',method='POST',body={'username':user,'password':pwd})
    token=response.get('token')
    need(isinstance(token,str) and token, 'TENANT_LOGIN_NO_JWT')
    return token

def child_ids():
    lines=pg("""SELECT name || '|' || id::text FROM device
                 WHERE name IN ('edgeguard-demo-inverter','edgeguard-demo-inverter-B')
                 ORDER BY name;""")
    result={}
    for line in lines:
        parts=line.split('|')
        need(len(parts)==2 and parts[0] not in result, 'DUPLICATE_DEVICE')
        result[parts[0]]=parts[1]
    return result

def fresh_counts(start_ms,end_ms):
    need(0<start_ms<end_ms, 'INVALID_TIME_RANGE')
    rows=pg(f"""SELECT d.name || '|' || count(t.ts)::text
                 FROM device d LEFT JOIN ts_kv t ON t.entity_id=d.id
                    AND t.ts BETWEEN {int(start_ms)} AND {int(end_ms)}
                 WHERE d.name IN ('edgeguard-demo-inverter','edgeguard-demo-inverter-B')
                 GROUP BY d.name ORDER BY d.name;""")
    result={}
    for row in rows:
        p=row.split('|')
        need(len(p)==2 and p[0] not in result,'PG_ROWS_INVALID')
        result[p[0]]=int(p[1])
    return result

def parse_rest_readback(payload,start_ms,end_ms):
    need(type(payload) is dict, 'REST_TELEMETRY_INVALID')
    seen={}
    for key in TS_KEYS:
        rows=payload.get(key,[])
        need(type(rows) is list, 'REST_KEY_BAD_'+key)
        fresh=[x for x in rows if type(x) is dict and type(x.get('ts')) is int
               and start_ms<=x['ts']<=end_ms and x.get('value') is not None]
        seen[key]=len(fresh)
    return seen

def api_readback(jwt,ids,start_ms,end_ms):
    need(set(ids)==set(EXPECTED_PORTS),'CHILD_IDS_NOT_BOTH_REGISTERED')
    seen={}
    for name in EXPECTED_PORTS:
        qs=urllib.parse.urlencode({'keys':','.join(TS_KEYS),'startTs':start_ms,'endTs':end_ms,
                                   'agg':'NONE','limit':300})
        payload=api('/api/plugins/telemetry/DEVICE/'+ids[name]+'/values/timeseries?'+qs,token=jwt)
        seen[name]=parse_rest_readback(payload,start_ms,end_ms)
    return seen

def gateway_config(cfg, token, run_dir):
    need(type(cfg)==dict and type(cfg.get('thingsboard'))==dict,'CONFIG_FORMAT')
    tb=cfg['thingsboard']
    need(tb.get('host')=='127.0.0.1' and tb.get('port')==21883,'UNEXPECTED_MOCK_PLATFORM')
    tb['host']=MQTT_HOST
    tb['port']=MQTT_PORT
    tb['qos']=1
    tb['security']={'type':'accessToken','accessToken':token}
    tb['remoteShell']=False
    tb['remoteConfiguration']=False
    cfg['storage']['data_file_path']=str(run_dir/'db')+'/'
    need(len(cfg.get('connectors',[]))==1 and cfg['connectors'][0]['type']=='modbus',
         'UNEXPECTED_CONNECTORS')
    return cfg

def validate_modbus(path):
    obj=json.loads(path.read_text(encoding='utf-8'))
    slaves=obj['master']['slaves']
    need(type(slaves)==list and len(slaves)==2,'NOT_TWO_MODBUS_SLAVES')
    by={d['deviceName']:d for d in slaves}
    need(set(by)==set(EXPECTED_PORTS),'DEVICE_IDENTITY_MISMATCH')
    for name,port in EXPECTED_PORTS.items():
        x=by[name]
        need(x['host']=='127.0.0.1' and x['port']==port and x['unitId']==1
             and x['pollPeriod']==2000 and x['uplink_converter']=='EdgeGuardSunSpecFaultDurableConverter',
             'MODBUS_CONFIG_MISMATCH_'+name)
        tags={v['tag'] for v in x['timeseries']}
        need({'eg_raw_power','eg_raw_state','eg_raw_evt1','eg_raw_temperature'} <= tags,
             'SUNSPEC_TAGS_MISSING_'+name)

def private_cfg(path,obj):
    # Atomic-create private file, may be unlinked during cleanup; do not print contents.
    import json
    need(path.is_file() and not path.is_symlink(), 'GATEWAY_CONFIG_MISSING')
    os.chmod(path,0o600)
    with path.open('w',encoding='utf-8') as f:
        json.dump(obj,f,ensure_ascii=False,indent=2)
        f.write('\n'); f.flush(); os.fsync(f.fileno())

def redact_config(run_dir):
    path=run_dir/'config/tb_gateway.json'
    if path.is_file() and not path.is_symlink():
        # Remove secret-bearing original file; redacted summary has no tokens.
        path.unlink()

def build_gateway_class(e201,v19):
    base=e201.make_demo_class(v19)
    class RealDual(base):
        def __init__(self, root, args):
            # V1.9.Demo.__init__ calls v19.verify(root) and then the returned
            # frozen S3.check_environment. Scoped in-memory substitution changes
            # ONLY the policy of the host-network E2E candidate, never files.
            original_verify=v19.verify
            def host_verify(actual_root):
                deps=original_verify(actual_root)  # all frozen V1.9 checks retained
                frozen_s3=deps['s3']
                frozen_s3.check_environment=lambda r: host_s3_check_environment(r,frozen_s3)
                return deps
            v19.verify=host_verify
            try:
                super().__init__(root,args)
            finally:
                v19.verify=original_verify

        def start(self):
            # IMPORTANT: no Demo.start(): it launches synthetic MQTT platform and alarm sender.
            self.modbus_b.start()
            self.modbus.start()
            source=self.v19/'source'
            service=source/'thingsboard_gateway/gateway/tb_gateway_service.py'
            command=('from pathlib import Path;'
               'import thingsboard_gateway.gateway.tb_gateway_service as gateway;'
               f'assert Path(gateway.__file__).resolve()==Path({str(service)!r}),"wrong source";'
               '__edgeguard_fc03_legacy_intercept="EDGEGUARD_DEMO_GATEWAY_SOURCE_VERIFIED";'
               'print("EDGEGUARD_REAL_TBCE_GATEWAY_SOURCE_VERIFIED",flush=True);'
               'from thingsboard_gateway.gateway.tb_gateway_service import TBGatewayService;'
               f'TBGatewayService({str(self.run_dir/"config/tb_gateway.json")!r})')
            env={'PATH':'/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
               'HOME':str(self.stage/'runtime/b3'),'LANG':'C.UTF-8',
               'PYTHONPATH':str(source),'PYTHONNOUSERSITE':'1',
               'PYTHONDONTWRITEBYTECODE':'1','PYTHONUNBUFFERED':'1',
               'EDGEGUARD_WATCHDOG_DB':str(self.db),
               'EDGEGUARD_WATCHDOG_STALE_MS':'8000','EDGEGUARD_WATCHDOG_CHECK_S':'0.25'}
            with self.gateway_log.open('wb') as out:
                self.gateway=v19.subprocess.Popen([sys.executable,'-B','-u','-c',command],
                    cwd=self.run_dir,env=env,stdin=subprocess.DEVNULL,stdout=out,
                    stderr=subprocess.STDOUT,start_new_session=True)
        def shutdown(self):
            if self.ended:return
            self.ended=True
            try:
                if self.gateway is not None and self.gateway.poll() is None:
                    try:os.killpg(self.gateway.pid,signal.SIGINT)
                    except ProcessLookupError:pass
                    try:self.gateway.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        # Only our recorded child process group; bounded SIGTERM fallback.
                        try:os.killpg(self.gateway.pid,signal.SIGTERM)
                        except ProcessLookupError:pass
                        try:self.gateway.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            # Last resort ONLY for our Popen(start_new_session=True)
                            # child process-group, never a globally matched process.
                            need(os.getpgid(self.gateway.pid)==self.gateway.pid,
                                 'GATEWAY_PGID_UNEXPECTED_MANUAL_CHECK_REQUIRED')
                            os.killpg(self.gateway.pid,signal.SIGKILL)
                            try:self.gateway.wait(timeout=6)
                            except subprocess.TimeoutExpired:
                                raise Blocked('GATEWAY_STILL_ACTIVE_AFTER_SIGKILL_CHECK_PID')
            finally:
                self.modbus.close()
                self.modbus_b.close()
    return RealDual

def check_fc03(e201,probe):
    counts=e201.probe_counts(probe)
    need(all(counts.get(n,{}).get('good',0)>=2 for n in EXPECTED_PORTS),'FC03_BOTH_NOT_CONFIRMED')
    return {n:counts[n]['good'] for n in EXPECTED_PORTS}

def now_ms():return time.time_ns()//1_000_000

def run(root,pkg,approval_sha):
    e201,v19,source,state=checked(root)
    predecessor_claim_check(root)   # V1's consumed claim is immutable evidence
    predecessor_v21_record_check(root) # V2.1 blocked attempt remains immutable
    _docker_running(PG_CONTAINER); _docker_running(TB_CONTAINER)
    # No concurrent EdgeGuard shared runtime; its lock exists from prior tests.
    with lock(state/'instance.lock'), lock(pkg/'e2e01_instance.lock'):
        checked(root)
        port_probe()
        gateway_identity()
        print('TBCE_GATEWAY_IDENTITY=PASS')
        consume_v2_run_claim(pkg, approval_sha)
        tgw=getpass.getpass('ThingsBoard Gateway device Access Token (hidden): ')
        need(tgw, 'EMPTY_GATEWAY_TOKEN')
        credential_matches(tgw)
        print('GATEWAY_TOKEN_MATCH=PASS')
        username=input('ThingsBoard tenant email: ').strip()
        password=getpass.getpass('ThingsBoard tenant password (hidden): ')
        jwt=tenant_jwt(username,password)
        print('TENANT_REST_LOGIN=PASS')
        del password
        for port in (MQTT_PORT,):
            with socket.create_connection((MQTT_HOST,port),timeout=4): pass
        started=now_ms()
        demo=None
        run_dir=None
        report={'result':'BLOCKED','scope':'REAL_GATEWAY_TO_TBCE_TWO_DEVICE_60S',
                'upstream_source_edit':False,'mock_platform_started':False,
                'separate_alarm_sender_started':False, 'approval_sha256':approval_sha,
                'started_ms':started, 'gateway_device':GW,
                'child_devices':list(EXPECTED_PORTS), 'mqtt_port':MQTT_PORT,
                'runner_policy':'E2E01_HOST_NET_V2_S3_CONTENT_CHECKS_RETAINED'}
        problem=None
        try:
            RealDual=build_gateway_class(e201,v19)
            demo=RealDual(root,SimpleNamespace(root=root,auto=False,self_test=False))
            run_dir=demo.run_dir
            need(run_dir.resolve().is_relative_to((root/'stage1db/edgeguard-v1_9/runs').resolve()),
                 'UNSAFE_RUN_DIR')
            need(demo.modbus.port==25021 and demo.modbus_b.port==25022,
                 'UNEXPECTED_SIMULATOR_PORTS')
            validate_modbus(run_dir/'config/modbus.json')
            config_path=run_dir/'config/tb_gateway.json'
            obj=json.loads(config_path.read_text(encoding='utf-8'))
            obj=gateway_config(obj,tgw,run_dir)
            private_cfg(config_path,obj)
            # Credentials no longer needed by orchestrator. Gateway reads the private file.
            del obj,tgw
            print('E2E01_REAL_RUN_DIR='+str(run_dir),flush=True)
            launcher=e201.load(source['launcher'],'e2e01_probe_launcher')
            with launcher.instrument_gateway_subprocess(v19,run_dir,source['probe'].parent) as (probe,calls):
                demo.start()
                need(calls['gateway']==1,'NOT_EXACTLY_ONE_REAL_GATEWAY')
            report['gateway_pid']=demo.gateway.pid
            # Startup logging is asynchronous: do not fail on a transient empty log.
            marker='EDGEGUARD_FC03_GATEWAY_READ_INSTRUMENTED'
            mark_deadline=time.monotonic()+12
            while time.monotonic()<mark_deadline:
                need(demo.gateway.poll() is None,'GATEWAY_EXITED_BEFORE_FC03_INSTRUMENTATION')
                if demo.gateway_log.is_file() and marker in demo.gateway_log.read_text(errors='replace'):
                    break
                time.sleep(.25)
            else:
                raise Blocked('FC03_PROBE_INSTRUMENTATION_MISSING_AFTER_12S')
            print('E2E01_V22_GATEWAY_PROBE_MARKER=PASS',flush=True)
            deadline=time.monotonic()+45
            until=None
            fc03={}
            while time.monotonic()<deadline:
                need(demo.gateway.poll() is None,'GATEWAY_EXITED_DURING_STARTUP')
                need(demo.modbus.error is None and demo.modbus_b.error is None,
                     'MODBUS_SIMULATOR_FAILED')
                counts=e201.probe_counts(probe)
                if all(counts.get(n,{}).get('good',0)>=2 for n in EXPECTED_PORTS):
                    fc03=check_fc03(e201,probe)
                    until=time.monotonic()+60
                    print('E2E01_FC03_BOTH_READY=PASS')
                    break
                time.sleep(.35)
            need(until is not None,'FC03_BOTH_NOT_READY_WITHIN_45S')
            while time.monotonic()<until:
                need(demo.gateway.poll() is None,'GATEWAY_EXITED_DURING_60S')
                need(demo.modbus.error is None and demo.modbus_b.error is None,
                     'MODBUS_SIMULATOR_FAILED_DURING_60S')
                time.sleep(.4)
            ended=now_ms()
            fc03=check_fc03(e201,probe)
            ids=child_ids()
            # Bounded post-window platform visibility grace; no extra manual publishing.
            grace=time.monotonic()+15
            while True:
                probe_end=now_ms()+2000
                ids=child_ids()
                pg_rows=fresh_counts(started-2000,probe_end)
                if set(ids)==set(EXPECTED_PORTS):
                    rest=api_readback(jwt,ids,started-2000,probe_end)
                else:
                    rest={}
                if (all(pg_rows.get(n,0)>0 for n in EXPECTED_PORTS)
                    and all(all(rest[n].get(k,0)>0 for k in TS_KEYS) for n in EXPECTED_PORTS)):
                    break
                if time.monotonic()>=grace:
                    break
                time.sleep(1)
            report.update({'ended_ms':ended,'fc03_success':fc03,
                           'pg_fresh_rows':pg_rows,'rest_fresh_by_key':rest,
                           'platform_child_ids':ids})
            need(all(pg_rows.get(n,0)>0 for n in EXPECTED_PORTS),'PG_BOTH_NOT_PERSISTED')
            need(all(all(rest[n].get(k,0)>0 for k in TS_KEYS) for n in EXPECTED_PORTS),
                 'REST_BOTH_KEYS_NOT_READBACK')
            report['result']='PASS'
            print('REAL_GATEWAY_FC03_TO_TBCE_E2E=PASS_TWO_DEVICES')
        except BaseException as ex:
            problem=f'{type(ex).__name__}: {ex}'
            report['problem']=problem
            print('E2E01_RUN_BLOCKED='+problem,flush=True)
        finally:
            if demo is not None:
                try:
                    demo.shutdown()
                    report['gateway_shutdown']='CONFIRMED'
                except BaseException as ex:
                    report['shutdown_problem']=f'{type(ex).__name__}: {ex}'
                    report['result']='BLOCKED'
                if run_dir is not None:
                    try:
                        redact_config(run_dir)
                        report['private_gateway_config_removed']=True
                    except BaseException as ex:
                        report['redact_problem']=type(ex).__name__
                        report['result']='BLOCKED'
                    # Report contains no credentials, JWTs or passwords.
                    dest=run_dir/'e2e01_real_tbce_result.json'
                    try:
                        with dest.open('x',encoding='utf-8') as file:
                            json.dump(report,file,ensure_ascii=False,indent=2,sort_keys=True)
                            file.write('\n');file.flush();os.fsync(file.fileno())
                        print('E2E01_AUDIT='+str(dest),flush=True)
                    except OSError:
                        print('E2E01_AUDIT_WRITE_FAILED',flush=True)
            # Failed or ambiguous delivery is not silently retried. Only new authorized run.
        need(report['result']=='PASS' and 'shutdown_problem' not in report,
             'E2E01_NOT_FULLY_VERIFIED_CHECK_AUDIT')

def doctor(root,pkg):
    checked(root)
    need((pkg/'e2e01_instance.lock').is_file(),'CANDIDATE_LOCK_MISSING')
    print('E2E01_SOURCE_PROVENANCE=PASS')
    print('SUNSPEC_TWO_SIMULATORS=REUSE_E201_VERIFIED')
    print('REAL_GATEWAY_LAUNCHER=SOURCE_VERIFIED_NOT_STARTED')
    print('PLATFORM_TARGET=127.0.0.1:11883')
    print('REAL_GATEWAY_CREDENTIAL=SEPARATE_REQUIRED')
    print('APPROVAL_FILE='+('PRESENT' if (pkg/'E2E01_V22_REAL_WRITE_APPROVAL.json').exists() else 'NOT_PRESENT'))
    print('E2E01_DOCTOR=PASS_READONLY_NO_NETWORK')
    print('GATEWAY_STARTED=NO')
    print('MQTT_SEND=0')
    print('P13B_QUEUE_WRITES=0')

def platform_check(root,pkg):
    checked(root)
    _docker_running(PG_CONTAINER); _docker_running(TB_CONTAINER)
    gateway_identity()
    print('TBCE_GATEWAY_IDENTITY=PASS_GATEWAY_FLAG')
    children=child_ids()
    print('CHILD_DEVICE_RECORDS='+str(len(children)))
    print('GATEWAY_TOKEN=NOT_READ_OR_PRINTED')
    print('PLATFORM_CHECK=PASS_READONLY')
    print('GATEWAY_STARTED=NO')
    print('MQTT_SEND=0')
    print('SQLITE_WRITES=0')

def predecessor_v21_record_check(root):
    """Read only. Previous V2.1 failed attempt is retained, never reset/reused."""
    path=root/'stage1db/p1-product-candidate/EdgeGuard_E2E01_HostNet_V21_Candidate_20261019'
    claim=path/'E2E01_V21_RUN_CLAIM.json'
    result=path/'E2E01_V21_RUN_RESULT.json'
    need(claim.is_file() and not claim.is_symlink(), 'V21_PRIOR_CLAIM_MISSING')
    need(result.is_file() and not result.is_symlink(), 'V21_PRIOR_RESULT_MISSING')
    c=json.loads(claim.read_text(encoding='utf-8'))
    r=json.loads(result.read_text(encoding='utf-8'))
    need(c.get('schema')=='edgeguard.e2e01.hostnet_v21.run_claim.v1'
         and c.get('automatic_retry') is False,
         'V21_PRIOR_CLAIM_CONTRACT_MISMATCH')
    need(r.get('schema')=='edgeguard.e2e01.hostnet_v21.run_result.v1'
         and r.get('result')=='BLOCKED' and r.get('automatic_retry') is False
         and r.get('run_claim_sha256')==sha(claim),
         'V21_PRIOR_RESULT_CONTRACT_MISMATCH')
    return sha(claim),sha(result)


def probe_contract(root,pkg):
    """Exercise the SHA-pinned REAL frozen FC03 wrapper with a fake Popen.

    Does not create a Gateway process, bind ports, access REST/MQTT or write files.
    A fake log stream is used solely to capture the constructed -c command.
    """
    import io
    from types import SimpleNamespace
    from unittest.mock import patch

    e201, v19, source, state=checked(root)
    prev_claim, prev_result=predecessor_v21_record_check(root)
    launcher=e201.load(source['launcher'],'e2e22_frozen_fc03_launcher_contract')
    need(callable(getattr(launcher,'instrument_gateway_subprocess',None)),
         'FROZEN_FC03_INTERCEPTOR_MISSING')

    observed=[]
    class FakePopen:
        def __init__(self,argv,*args,**kwargs):
            observed.append((argv,kwargs))
            self.pid=555555
        def poll(self):return None
    class FakeModbus:
        def __init__(self):self.starts=0
        def start(self):self.starts+=1
        def close(self):pass
    class StubE201:
        def make_demo_class(self,v):return type('NoPlatformBase',(object,),{})
    fake_v19=SimpleNamespace(subprocess=SimpleNamespace(Popen=FakePopen))
    klass=build_gateway_class(StubE201(),fake_v19)
    demo=klass.__new__(klass)
    demo.modbus=FakeModbus();demo.modbus_b=FakeModbus()
    demo.v19=root/'stage1db/edgeguard-v1_9'
    demo.stage=root/'stage1db'
    demo.db=root/'stage1db/unused-fc03-contract-no-db-open.sqlite3'
    demo.run_dir=Path('/tmp/edgeguard-e2e22-contract-no-create')
    demo.gateway_log=Path('/tmp/edgeguard-e2e22-contract-no-create/gateway.log')
    demo.shipper=None

    # Simulate only the log file open; no data persist or actual process launch.
    with patch.object(Path,'open',side_effect=lambda *a,**kw:io.BytesIO()):
        with launcher.instrument_gateway_subprocess(
            fake_v19,demo.run_dir,source['probe'].parent
        ) as (probe,calls):
            demo.start()
            need(calls['gateway']==1,'FROZEN_FC03_INTERCEPT_DID_NOT_MATCH')
    need(len(observed)==1,'GATEWAY_EXECUTION_COUNT_NOT_ONE')
    argv,kwargs=observed[0]
    need(isinstance(argv,list) and '-c' in argv,'GATEWAY_COMMAND_INVALID')
    command=argv[argv.index('-c')+1]
    need(command.startswith('import edgeguard_fc03_probe;edgeguard_fc03_probe.install();'),
         'FROZEN_FC03_PROBE_NOT_INJECTED')
    need('EDGEGUARD_REAL_TBCE_GATEWAY_SOURCE_VERIFIED' in command,
         'REAL_PLATFORM_MARKER_LOST')
    need('EDGEGUARD_DEMO_GATEWAY_SOURCE_VERIFIED' in command,
         'FROZEN_INTERCEPT_SENTINEL_LOST')
    need(kwargs.get('env',{}).get('EDGEGUARD_FC03_PROBE_PATH')==str(probe),
         'FC03_PROBE_PATH_NOT_ROUTED')
    need(demo.modbus.starts==1 and demo.modbus_b.starts==1,
         'BOTH_SIMULATOR_START_PATHS_NOT_CALLED')
    print('E2E01_V22_FROZEN_LAUNCHER=ACTUAL_SOURCE_HASH_PINNED')
    print('E2E01_V22_FC03_GATEWAY_INTERCEPT_COUNT=1')
    print('E2E01_V22_FC03_PROBE_INJECTION=PASS')
    print('E2E01_V22_REAL_MARKER=RETAINED')
    print('E2E01_V22_LEGACY_MARKER=COMPATIBILITY_ONLY_NOT_LOGGED')
    print('E2E01_V22_V21_CLAIM_PRESERVED_SHA256='+prev_claim)
    print('E2E01_V22_V21_RESULT_PRESERVED_SHA256='+prev_result)
    print('GATEWAY_PROCESS_STARTED=NO')
    print('MODBUS_SERVERS_STARTED=NO_FAKE_START_ONLY')
    print('MQTT_SEND=0')
    print('PROJECT_FILES_MODIFIED=NO')


def predecessor_claim_check(root):
    old=root/'stage1db/p1-product-candidate/EdgeGuard_E2E01_RealTBCE_Candidate_20261019'
    path=old/'E2E01_RUN_CLAIM.json'
    need(path.is_file() and not path.is_symlink(), 'V1_FAILED_ATTEMPT_CLAIM_MISSING_DO_NOT_REUSE')
    data=json.loads(path.read_text(encoding='utf-8'))
    need(data.get('schema')=='edgeguard.e2e01.single_execution_claim.v1'
         and data.get('scope')=='ONE_AUTHORIZED_TWO_INVERTER_E2E_RUN'
         and data.get('automatic_retry') is False, 'V1_CLAIM_CONTRACT_MISMATCH')
    return sha(path)


def host_preflight(root,pkg):
    e201,v19,source,state=checked(root)
    pred=predecessor_claim_check(root)
    v21_claim, v21_result=predecessor_v21_record_check(root)
    deps=v19.verify(root)
    host_s3_check_environment(root,deps['s3'])
    print('E2E01_V1_CLAIM_PRESERVED_SHA256='+pred)
    print('E2E01_V21_CLAIM_PRESERVED_SHA256='+v21_claim)
    print('E2E01_V21_RESULT_PRESERVED_SHA256='+v21_result)
    print('E2E01_V22_HOST_NETWORK_POLICY=PASS_WSL_ROUTABLE_NETNS')
    print('E2E01_V22_S3_FROZEN_CHECKS=PASS_EXCEPT_LEGACY_ISOLATION_CONSTRAINT')
    print('E2E01_V22_SOURCE_UNCHANGED=YES')
    print('REAL_GATEWAY_STARTED=NO')
    print('MQTT_SEND=0')
    print('P13B_QUEUE_WRITES=0')


def record_v2_outcome(pkg,outcome,error_type='NONE'):
    # Records even a pre-run-dir failure; no credentials or exception text.
    claim=pkg/'E2E01_V22_RUN_CLAIM.json'
    if not claim.is_file() or claim.is_symlink():return
    target=pkg/'E2E01_V22_RUN_RESULT.json'
    doc={'schema':'edgeguard.e2e01.hostnet_v22.run_result.v1',
         'run_claim_sha256':sha(claim),'result':outcome,
         'error_type':error_type,'automatic_retry':False,
         'recorded_utc':dt.datetime.now(dt.timezone.utc).isoformat()}
    raw=(json.dumps(doc,sort_keys=True,indent=2)+'\n').encode()
    try:
        fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as f:
            f.write(raw);f.flush();os.fsync(f.fileno())
        print('E2E01_V22_RUN_RESULT='+outcome,flush=True)
    except FileExistsError:
        print('E2E01_V22_RESULT_ALREADY_EXISTS_MANUAL_REVIEW',flush=True)


def main():
    ap=argparse.ArgumentParser(description='E2E01 V2.2 WSL host-network Gateway→TB CE candidate')
    ap.add_argument('action',choices=['doctor','platform-check','host-preflight','probe-contract','run'])
    ap.add_argument('--root',type=Path,required=True)
    ap.add_argument('--confirm',default='')
    a=ap.parse_args()
    pkg=Path(__file__).resolve().parent.parent
    if a.action=='doctor':doctor(a.root,pkg);return
    if a.action=='platform-check':platform_check(a.root,pkg);return
    if a.action=='host-preflight':host_preflight(a.root.resolve(strict=True),pkg);return
    if a.action=='probe-contract':probe_contract(a.root.resolve(strict=True),pkg);return
    need(a.confirm==CONFIRM, 'EXPLICIT_CONFIRM_REQUIRED')
    approval_sha=approved(pkg)
    try:
        run(a.root.resolve(strict=True),pkg,approval_sha)
    except BaseException as ex:
        record_v2_outcome(pkg,'BLOCKED',type(ex).__name__)
        raise
    else:
        record_v2_outcome(pkg,'PASS','NONE')

if __name__=='__main__':
    try:main()
    except (Blocked,ValueError,TypeError,KeyError,AssertionError,OSError,subprocess.SubprocessError) as ex:
        print('E2E01_BLOCKED='+str(ex),file=sys.stderr,flush=True)
        raise SystemExit(2)
