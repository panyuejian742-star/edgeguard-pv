#!/usr/bin/env python3
"""EdgeGuard V1.9 unified durable fault+stale alarm demo, NOT production deploy.

Composition only: builds an isolated V1.9 source from frozen V1.4 and
reuses S6 Modbus simulator, S7 ACK logic and S8 live delivery/ACK peer.
All TCP listeners bind 127.0.0.1 inside an isolated network namespace.
No upstream-source edits, no Docker, no external dependencies beyond existing venv.
"""
from __future__ import annotations

import argparse
from collections import deque
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time

UPSTREAM_SHA = 'c51e032432a1f9fe8fa47af9683e077da98e41c0'
S3_SHA = 'a313da08853766f332935e1d9d4e2179a2742d2247269319d5d2f9d29670bcd3'
S6_SHA = '89a51d5863b6ab5ba08908c529ea95bf69846fd6ccaf2f316fa6eb0913d612be'
S7_SHA = '1e366da5a9c842caea88df6ddc8aee8f454dd11118d56fc98c506af6373505e8'
B34_SHA = '209c3a4ef1eb5c4c3959ce7e10272108ec7d161510999e406a49dd4475229f09'
B35_SHA = 'f2576cfc9da2316672b57488c2d8db0973646f68a27c56daf2109fe8826df7c4'


def require(ok, message):
    if not ok:
        raise RuntimeError('BLOCKED: ' + message)


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    require(spec is not None and spec.loader is not None, 'module unavailable: ' + str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def git(root, *args):
    return subprocess.run(['git', '-C', str(root/'upstream-source'), *args],
                          capture_output=True, text=True, check=True, timeout=12).stdout.strip()


def stamp():
    return datetime.now(timezone.utc).isoformat()


def check_namespace():
    parent = os.environ.get('EDGEGUARD_PARENT_NETNS')
    require(parent, 'EDGEGUARD_PARENT_NETNS not set')
    require(os.readlink('/proc/self/ns/net') != parent, 'network namespace was not isolated')
    for family in ('-4', '-6'):
        result = subprocess.run(['ip', family, 'route', 'show', 'default'], check=True,
                                capture_output=True, text=True, timeout=6)
        require(not result.stdout.strip(), 'a default network route exists')
    print('EDGEGUARD_DEMO_NETWORK_ISOLATION_VERIFIED', flush=True)


def verify(root):
    require(git(root, 'rev-parse', 'HEAD') == UPSTREAM_SHA, 'upstream SHA mismatch')
    require(not git(root, 'status', '--porcelain'), 'upstream source is dirty')
    stage = root/'stage1db'
    to_check = [
        (stage/'edgeguard_v11_sunspec_s3_e2e.py', S3_SHA),
        (stage/'s6-tools/EdgeGuard_V14_DataStale_S6_E2E.py', S6_SHA),
        (stage/'edgeguard-v1_5/sidecar/edgeguard_alarm_outbox.py', S7_SHA),
        (stage/'gate_b34_gateway_baseline.py', B34_SHA),
        (stage/'gate_b35_mqtt_connector_e2e.py', B35_SHA),
    ]
    for path, expected in to_check:
        require(path.is_file() and digest(path) == expected,
                'frozen component checksum mismatch: ' + str(path))
    mod = load(stage/'edgeguard-v1_7/EdgeGuard_V17_Control_CLI.py', 'v17_readonly_doctor')
    provenance = mod.provenance(root)
    require(provenance['upstream_clean'], 'V1.7 provenance failed')
    runtime = stage/'.venv-modbus312/bin/python'
    require(Path(sys.executable).resolve() == runtime.resolve(), 'wrong Python interpreter')
    return {
        'stage': stage, 's3': load(to_check[0][0], 'demo_frozen_s3'),
        's6': load(to_check[1][0], 'demo_frozen_s6'),
        's7': load(to_check[2][0], 'demo_frozen_s7'),
        'b34': load(to_check[3][0], 'demo_frozen_b34'),
        'b35': load(to_check[4][0], 'demo_frozen_b35'),
        's4': load(stage/'edgeguard_v12_sunspec_dynamic_s4v3_e2e.py', 'demo_frozen_s4'),
        's8': load(stage/'s8-tools/EdgeGuard_V16_LiveAlarm_S8_E2E.py', 'demo_frozen_s8'),
        'provenance': provenance,
    }


def prepare_fault_product_branch(root):
    """Create a fresh isolated V1.9 product source branch from frozen V1.4."""
    v14 = root/'stage1db/edgeguard-v1_4'
    dst = root/'stage1db/edgeguard-v1_9'
    require((v14/'manifest.json').is_file(), 'frozen V1.4 manifest missing')
    require((v14/'source/thingsboard_gateway/gateway/tb_gateway_service.py').is_file(),
            'frozen V1.4 source missing')
    package=Path(__file__).resolve().parent
    additions={
       'source/thingsboard_gateway/extensions/modbus/edgeguard_device_fault_journal.py':
           package/'edgeguard_device_fault_journal.py',
       'source/thingsboard_gateway/extensions/modbus/edgeguard_sunspec_fault_durable_converter.py':
           package/'edgeguard_sunspec_fault_durable_converter.py',
       'sidecar/edgeguard_extended_alarm_outbox.py':
           package/'edgeguard_extended_alarm_outbox.py',
    }
    parent_manifest=digest(v14/'manifest.json')
    if dst.exists():
        manifest=json.loads((dst/'manifest.json').read_text())
        require(manifest.get('version') == '1.9'
                and manifest.get('parent_manifest_sha256') == parent_manifest,
                'V1.9 provenance mismatch')
        for relative, original in additions.items():
            require((dst/relative).is_file()
                    and digest(dst/relative)==digest(original)
                    and manifest['added_files'][relative]==digest(original),
                    'V1.9 custom module changed: '+relative)
        require(digest(dst/'source/thingsboard_gateway/gateway/tb_gateway_service.py') ==
                digest(v14/'source/thingsboard_gateway/gateway/tb_gateway_service.py'),
                'V1.9 Gateway service must equal frozen V1.4')
        return dst
    tmp=Path(tempfile.mkdtemp(prefix='.edgeguard-v19-stage-', dir=dst.parent))
    committed=False
    try:
        shutil.copytree(v14/'source',tmp/'source')
        for relative, src in additions.items():
            require(src.is_file(), 'missing packaged module: '+relative)
            to=tmp/relative
            require(not to.exists(), 'cannot overwrite existing module: '+relative)
            to.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(src,to)
        (tmp/'runs').mkdir()
        manifest={'version':'1.9',
          'parent':'stage1db/edgeguard-v1_4',
          'parent_manifest_sha256':parent_manifest,
          'base_service_sha256':digest(v14/'source/thingsboard_gateway/gateway/tb_gateway_service.py'),
          'added_files':{rel:digest(src) for rel,src in additions.items()},
          'change':'Durable device-fault journal + unified QoS1 alarm delivery (controlled demo)',
          'limitations':['Fresh database only; no legacy journal migration',
                         'At-least-once MQTT QoS1 telemetry, not native ThingsBoard Alarm',
                         'Simulator only; not real hardware or ThingsBoard persistence']}
        (tmp/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
        require(not dst.exists(),'V1.9 path appeared concurrently')
        os.replace(tmp,dst)
        committed=True
    finally:
        if not committed and tmp.exists():shutil.rmtree(tmp)
    return dst


def fault_extension_preflight(source):
    expected=source/'thingsboard_gateway/extensions/modbus/edgeguard_sunspec_fault_durable_converter.py'
    env=dict(os.environ, PYTHONPATH=str(source), PYTHONNOUSERSITE='1')
    code=('from pathlib import Path;from inspect import getfile;'
          'from thingsboard_gateway.connectors.modbus.modbus_connector import AsyncModbusConnector;'
          'from thingsboard_gateway.tb_utility.tb_loader import TBModuleLoader;'
          'k=TBModuleLoader.import_module("modbus","EdgeGuardSunSpecFaultDurableConverter");'
          'assert isinstance(k,type) and k.__name__=="EdgeGuardSunSpecFaultDurableConverter";'
          f'assert Path(getfile(k.__init__)).resolve()==Path({str(expected)!r});'
          'print("EDGEGUARD_V19_FAULT_CONVERTER_EXTENSION_LOADER_PASS")')
    proc=subprocess.run([sys.executable,'-B','-c',code],env=env,
                        capture_output=True,text=True,timeout=25)
    require(proc.returncode==0 and
            'EDGEGUARD_V19_FAULT_CONVERTER_EXTENSION_LOADER_PASS' in proc.stdout,
            'extension loader preflight failed: '+proc.stderr[-1600:])
    print('EDGEGUARD_V19_FAULT_CONVERTER_EXTENSION_LOADER_PASS',flush=True)


class DemoPlatform:
    """Minimal MQTT5 test peer: observes gateway telemetry; not a TB platform."""
    def __init__(self, b34, b35, port):
        self.b34, self.b35, self.port = b34, b35, port
        self.stop_event = threading.Event()
        self.lock = threading.RLock()
        self.sock = None
        self.thread = None
        self.client = None
        self.error = None
        self.connack = False
        self.session_limits = False
        self.telemetry = deque(maxlen=300)
        self.packet_events = deque(maxlen=300)

    def start(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(('127.0.0.1', self.port))
        sock.listen(3)
        sock.settimeout(0.3)
        self.sock = sock
        self.thread = threading.Thread(target=self.run, daemon=True, name='demo-platform')
        self.thread.start()

    def run(self):
        try:
            while not self.stop_event.is_set():
                try:
                    conn, _ = self.sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    if self.stop_event.is_set():
                        break
                    raise
                self.client = conn
                try:
                    self.serve(conn)
                finally:
                    self.client = None
        except Exception as exc:
            if not self.stop_event.is_set():
                self.error = f'{type(exc).__name__}: {exc}'

    def serve(self, conn):
        parser = self.b35.BaseServer(self.b34, self.port)
        with conn:
            conn.settimeout(.3)
            while not self.stop_event.is_set():
                try:
                    header, body = self.b34.read_packet(conn)
                except socket.timeout:
                    continue
                except (EOFError, OSError):
                    break
                kind = header >> 4
                if kind == 1:
                    parser.connect_handshake(conn, body)
                    self.connack = True
                elif kind == 8:
                    parser.subscribe_handshake(conn, body)
                elif kind == 3:
                    topic, mid, qos, payload = parser.parse_publish(header, body)
                    data = None
                    try:
                        data = json.loads(payload)
                    except (ValueError, UnicodeError):
                        pass
                    with self.lock:
                        self.packet_events.append({'when': stamp(), 'topic': topic,
                                                   'qos': qos, 'mid': mid})
                        if topic == 'v1/gateway/telemetry' and isinstance(data, dict):
                            for device, entries in data.items():
                                if isinstance(entries, dict):
                                    entries = [entries]
                                if isinstance(entries, list):
                                    for entry in entries:
                                        if isinstance(entry, dict):
                                            vals = entry.get('values', {})
                                            if isinstance(vals, dict):
                                                self.telemetry.append({'when': stamp(),
                                                                       'device': device, 'values': vals})
                    if qos == 1:
                        parser.ack(conn, mid)
                    if topic.startswith('v1/devices/me/rpc/request/') and isinstance(data, dict):
                        if data.get('method') == 'getSessionLimits':
                            rid = topic.rsplit('/', 1)[-1]
                            rsp = json.dumps({'rateLimits': {}, 'gatewayRateLimits': {},
                                'maxInflightMessages': 100, 'maxPayloadSize': 8196},
                                separators=(',', ':')).encode()
                            msg = (self.b34.topic_encode('v1/devices/me/rpc/response/'+rid)
                                   + b'\x00\x01\x00' + rsp)
                            conn.sendall(self.b34.mqtt_packet(0x32, msg))
                            self.session_limits = True
                elif kind == 4:
                    continue
                elif kind == 10:
                    parser.unsubscribe(conn, body)
                elif kind == 12:
                    conn.sendall(self.b34.mqtt_packet(0xD0, b''))
                elif kind == 14:
                    break
                else:
                    raise RuntimeError('unexpected gateway MQTT packet: ' + str(kind))

    def readings(self, device):
        with self.lock:
            return [x for x in self.telemetry if x['device'] == device]

    def close(self):
        self.stop_event.set()
        if self.client:
            try: self.client.shutdown(socket.SHUT_RDWR)
            except OSError: pass
            try: self.client.close()
            except OSError: pass
        if self.sock:
            self.sock.close()
        if self.thread:
            self.thread.join(timeout=2)


def read_status(dbfile, device, s7=None):
    watch, events = None, []
    if dbfile.is_file():
        try:
            with sqlite3.connect(dbfile, timeout=.4) as con:
                con.execute('PRAGMA query_only=ON')
                found = {row[0] for row in con.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'")}
                if 'device_watch' in found:
                    row = con.execute('SELECT last_good_ms,stale FROM device_watch WHERE device=?',
                                      (device,)).fetchone()
                    if row:
                        watch = {'last_good_ms': row[0], 'stale': bool(row[1])}
                if 'journal' in found:
                    events = [r[0] for r in con.execute(
                        'SELECT event FROM journal WHERE device=? ORDER BY id', (device,))]
        except sqlite3.Error:
            pass
    delivery = None
    if dbfile.is_file():
        try:
            # Query-only: never initialize S7 tables from a status refresh.
            with sqlite3.connect(dbfile, timeout=.4) as con:
                con.execute('PRAGMA query_only=ON')
                existing = {row[0] for row in con.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'")}
                if 'journal' in existing:
                    total = con.execute('SELECT COUNT(*) FROM journal').fetchone()[0]
                    acked = (con.execute('SELECT COUNT(*) FROM eg_alarm_delivery '
                                         'WHERE acked_at_ms IS NOT NULL').fetchone()[0]
                             if 'eg_alarm_delivery' in existing else 0)
                    delivery = {'total': total, 'acked': acked,
                                'pending': total - acked}
        except sqlite3.Error:
            pass
    return watch, events, delivery


class Demo:
    def __init__(self, root, args):
        self.root, self.args = root, args
        self.deps = verify(root)
        d = self.deps
        self.stage, self.s3, self.s6, self.s7, self.b34, self.b35 = (
            d['stage'], d['s3'], d['s6'], d['s7'], d['b34'], d['b35'])
        self.s4, self.s8 = d['s4'], d['s8']
        self.s3.check_environment(root)
        self.v19 = prepare_fault_product_branch(root)
        fault_extension_preflight(self.v19/'source')
        runs = self.stage/'edgeguard-v1_9'/'runs'
        runs.mkdir(exist_ok=True)
        self.run_dir = Path(tempfile.mkdtemp(prefix='demo_', dir=runs))
        os.chmod(self.run_dir, 0o700)
        (self.run_dir/'config').mkdir()
        (self.run_dir/'db').mkdir()
        self.db = self.run_dir/'alarm_journal.sqlite3'
        self.device_name = 'edgeguard-demo-inverter'
        self.seq = 20001
        self.modbus = self.s6.ControllableSunSpecDevice(self.s3, self.seq)
        self.broker = DemoPlatform(self.b34, self.b35, self.s3.PORT_MQTT_PLATFORM)
        self.alarm_broker = self.s8.LiveBroker(self.s7)
        self.gateway = None
        self.shipper = None
        self.gateway_log = self.run_dir/'gateway.log'
        self.shipper_log = self.run_dir/'live_sender.log'
        self.ended = False
        self.stop_flag = threading.Event()
        self.acceptance_ok = False
        self.acceptance_steps = []
        self.create_config()

    def create_config(self):
        cfg_dir = self.run_dir/'config'
        baseline = self.stage/'runtime/b3/config'
        cfg = json.loads((baseline/'tb_gateway.json').read_text())
        cfg['connectors'] = [{'type': 'modbus', 'name': 'EdgeGuardDemoModbus',
                              'configuration': 'modbus.json'}]
        cfg['storage']['data_file_path'] = str(self.run_dir/'db')+'/'
        # Keep existing loopback-only platform host and sample credentials.
        require(cfg['thingsboard']['host'] == '127.0.0.1'
                and cfg['thingsboard']['port'] == 21883, 'baseline is not local')
        tags = list(self.s4.TAGS) + [('eg_raw_evt1', 40110, '32uint', 2)]
        fields = [{'tag': name, 'type': typ, 'address': offset,
                   'objectsCount': count, 'functionCode': 3}
                  for name, offset, typ, count in tags]
        device = {'host': '127.0.0.1', 'port': self.s3.PORT_MODBUS,
                  'type': 'tcp', 'method': 'socket', 'unitId': 1,
                  'deviceName': self.device_name, 'deviceType': 'default',
                  'timeout': 3, 'retries': 0, 'pollPeriod': 2000,
                  'byteOrder': 'BIG', 'wordOrder': 'BIG',
                  'connectAttemptTimeMs': 500, 'connectAttemptCount': 2,
                  'uplink_converter': 'EdgeGuardSunSpecFaultDurableConverter',
                  'timeseries': fields, 'attributes': [], 'attributeUpdates': [], 'rpc': []}
        (cfg_dir/'tb_gateway.json').write_text(json.dumps(cfg, indent=2)+'\n')
        (cfg_dir/'modbus.json').write_text(json.dumps({
            'name': 'EdgeGuardDemoModbus', 'id': 'edgeguard-demo',
            'master': {'slaves': [device]}, 'slave': {}}, indent=2)+'\n')
        (cfg_dir/'logs.json').write_bytes((baseline/'logs.json').read_bytes())
        self.truth = {'device': self.device_name, 'model': 103, 'register_base': 40000,
                      'poll_ms': 2000, 'stale_ms': 8000,
                      'alerts': 'SQLite journal + controlled MQTT5 QoS1 ACK',
                      'mode': 'synthetic local-only; no real ThingsBoard, no real hardware'}
        (self.run_dir/'config_summary.json').write_text(json.dumps(self.truth, indent=2)+'\n')
        journal_mod = load(Path(__file__).resolve().parent/'edgeguard_device_fault_journal.py',
                           'v19_fault_journal')
        journal_mod.initialize_new_database(self.db)


    def start(self):
        self.modbus.start()
        self.broker.start()
        self.alarm_broker.start()
        source = self.v19/'source'
        service = source/'thingsboard_gateway/gateway/tb_gateway_service.py'
        command = ('from pathlib import Path;'
                   'import thingsboard_gateway.gateway.tb_gateway_service as gateway;'
                   f'assert Path(gateway.__file__).resolve()==Path({str(service)!r}),"wrong source";'
                   'print("EDGEGUARD_DEMO_GATEWAY_SOURCE_VERIFIED",flush=True);'
                   'from thingsboard_gateway.gateway.tb_gateway_service import TBGatewayService;'
                   f'TBGatewayService({str(self.run_dir/"config/tb_gateway.json")!r})')
        env = {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
               'HOME': str(self.stage/'runtime/b3'), 'LANG': 'C.UTF-8',
               'PYTHONPATH': str(source), 'PYTHONNOUSERSITE': '1',
               'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONUNBUFFERED': '1',
               'EDGEGUARD_WATCHDOG_DB': str(self.db),
               'EDGEGUARD_WATCHDOG_STALE_MS': '8000',
               'EDGEGUARD_WATCHDOG_CHECK_S': '0.25'}
        with self.gateway_log.open('wb') as output:
            self.gateway = subprocess.Popen([sys.executable, '-B', '-u', '-c', command],
                cwd=self.run_dir, env=env, stdin=subprocess.DEVNULL,
                stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
        sidecar = self.stage/'edgeguard-v1_6/sidecar/edgeguard_alarm_live_sender.py'
        outbox = self.v19/'sidecar/edgeguard_extended_alarm_outbox.py'
        with self.shipper_log.open('wb') as output:
            self.shipper = subprocess.Popen([sys.executable, '-B', '-u', str(sidecar),
                '--s7-outbox', str(outbox), '--db', str(self.db), '--port', '21983',
                '--ack-timeout', '1.5', '--poll-interval', '.15', '--retry-delay', '.5'],
                cwd=self.run_dir, env=env, stdin=subprocess.DEVNULL,
                stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
        deadline = time.monotonic()+18
        while time.monotonic()<deadline:
            require(not self.broker.error, 'platform broker: '+str(self.broker.error))
            require(not self.alarm_broker.error, 'alarm broker: '+str(self.alarm_broker.error))
            require(self.gateway.poll() is None, 'Gateway terminated before first telemetry')
            require(self.shipper.poll() is None, 'Alarm sender terminated')
            readings = self.broker.readings(self.device_name)
            watch, _, _ = read_status(self.db, self.device_name, self.s7)
            if (readings and watch and self.broker.connack
                    and self.broker.session_limits):
                print('EDGEGUARD_DEMO_READY', flush=True)
                print('RUN_DIRECTORY=', self.run_dir, flush=True)
                return
            time.sleep(.15)
        raise RuntimeError('BLOCKED: no confirmed initial Modbus -> Gateway -> MQTT sample in 18s')

    def status(self):
        readings = self.broker.readings(self.device_name)
        last = readings[-1]['values'] if readings else None
        watch, events, delivery = read_status(self.db, self.device_name, self.s7)
        result = {
            'gateway_alive': self.gateway is not None and self.gateway.poll() is None,
            'shipper_alive': self.shipper is not None and self.shipper.poll() is None,
            'mqtt_platform_error': self.broker.error,
            'alarm_broker_error': self.alarm_broker.error,
            'modbus_peer_error': self.modbus.error,
            'modbus_silenced': self.modbus.suppress.is_set(),
            'modbus_successful_read_count': sum(e['event']=='holding_registers_read'
                                                 for e in self.modbus.events),
            'gateway_telemetry_samples': len(readings),
            'telemetry_latest': last,
            'watchdog': watch, 'alarm_journal': events,
            'alarm_delivery': delivery,
            'alarm_broker_publish_count': len(self.alarm_broker.pubs()),
            'alarm_broker_puback_count': len(self.alarm_broker.acks()),
            'artifact_path': str(self.run_dir),
        }
        print(json.dumps(result, indent=2, ensure_ascii=False, default=str), flush=True)
        return result

    def command(self, action):
        if action == 'normal':
            reg, _ = self.s3.make_sunspec_inverter_103(self.seq)
            self.modbus.registers = reg
            self.modbus.suppress.clear()
            print('SCENARIO=NORMAL: St=4, Evt1=0', flush=True)
        elif action == 'overtemp':
            reg = dict(self.modbus.registers)
            reg[40108] = 7
            reg[40110] = 0
            reg[40111] = 128
            self.modbus.registers = reg
            self.modbus.suppress.clear()
            print('SCENARIO=OVER_TEMP: St=7, Evt1 bit7', flush=True)
        elif action == 'stale':
            self.modbus.suppress.set()
            print('SCENARIO=NO_VALID_DATA: Modbus responses suppressed; wait >=8s', flush=True)
        elif action == 'resume':
            self.modbus.suppress.clear()
            print('SCENARIO=RECOVER: Modbus responses enabled', flush=True)
        elif action == 'scale':
            self.modbus.registers = self.s4.profile_b(self.s3, self.modbus.registers)
            print('SCENARIO=DYNAMIC_SF: W_SF 0, power 2800W, frequency 50.0Hz', flush=True)
        elif action == 'status':
            self.status()
        elif action == 'events':
            watch, events, delivery = read_status(self.db, self.device_name, self.s7)
            print(json.dumps({'watchdog': watch, 'journal': events,
                              'delivery': delivery, 'ack_events': self.alarm_broker.acks()},
                             indent=2, ensure_ascii=False, default=str), flush=True)
        elif action == 'help':
            print('命令: status | overtemp | normal | stale | resume | scale | events | help | quit', flush=True)
        elif action in ('quit', 'exit', 'stop'):
            self.stop_flag.set()
        else:
            print('未知命令；输入 help 查看', flush=True)

    def wait(self, check, timeout, detail):
        end = time.monotonic()+timeout
        while time.monotonic()<end:
            require(self.gateway.poll() is None, 'Gateway unexpectedly exited')
            require(self.shipper.poll() is None, 'sender unexpectedly exited')
            require(not self.modbus.error and not self.broker.error and not self.alarm_broker.error,
                    'controlled peer exception')
            if check():
                return True
            time.sleep(.12)
        raise RuntimeError('BLOCKED: ' + detail)

    def demo_sequence(self):
        """One deterministic fault exercise for repeatable first-run acceptance."""
        def values():
            data = self.broker.readings(self.device_name)
            return data[-1]['values'] if data else {}
        def events():
            return read_status(self.db, self.device_name, self.s7)[1]
        def delivery():
            return read_status(self.db, self.device_name, self.s7)[2]
        self.command('overtemp')
        self.wait(lambda: values().get('edgeguard_health_status') == 'FAULT'
                  and 'OVER_TEMP' in values().get('edgeguard_fault_codes', []),
                  16, 'over-temperature diagnosis not observed')
        print('DEMO_OVERTEMP_DIAGNOSIS_PASS', flush=True)
        self.acceptance_steps.append('overtemp_detected')
        self.wait(lambda: 'DEVICE_FAULT_RAISED' in events()
                  and delivery() is not None and delivery()['acked'] >= 1,
                  12, 'device fault RAISED not persisted and MQTT-ACKed')
        print('DEMO_DEVICE_FAULT_RAISED_DURABLE_ACK_PASS', flush=True)
        self.command('normal')
        self.wait(lambda: values().get('edgeguard_alarm_transition') == 'CLEARED',
                  16, 'device fault clear not observed')
        self.wait(lambda: 'DEVICE_FAULT_CLEARED' in events()
                  and delivery() is not None and delivery()['acked'] >= 2,
                  12, 'device fault CLEARED not persisted and MQTT-ACKed')
        print('DEMO_DEVICE_FAULT_CLEARED_DURABLE_ACK_PASS', flush=True)
        print('DEMO_OVERTEMP_RECOVERY_PASS', flush=True)
        self.acceptance_steps.append('overtemp_cleared')
        self.command('stale')
        self.wait(lambda: 'DATA_STALE_RAISED' in events(), 25, 'DATA_STALE_RAISED missing')
        self.wait(lambda: delivery() is not None and delivery()['acked'] >= 3,
                  10, 'stale alarm not MQTT-ACKed')
        print('DEMO_STALENESS_ALARM_ACK_PASS', flush=True)
        self.acceptance_steps.append('staleness_raise_acked')
        self.command('resume')
        self.wait(lambda: [e for e in events() if e.startswith('DATA_STALE_')] ==
                  ['DATA_STALE_RAISED','DATA_STALE_CLEARED'],
                  25, 'DATA_STALE_CLEARED missing')
        self.wait(lambda: delivery() is not None and delivery()['acked'] == 4,
                  10, 'recovery alert not MQTT-ACKed')
        print('DEMO_RECOVERY_ALARM_ACK_PASS', flush=True)
        self.acceptance_steps.append('staleness_clear_acked')
        self.command('scale')
        self.wait(lambda: values().get('sun3_ac_power_w') == 2800.0,
                  16, 'runtime dynamic-scale change not observed')
        print('DEMO_DYNAMIC_SCALE_FACTOR_PASS', flush=True)
        self.acceptance_steps.append('scale_factor_changed_live')
        require(events() == ['DEVICE_FAULT_RAISED','DEVICE_FAULT_CLEARED',
                             'DATA_STALE_RAISED','DATA_STALE_CLEARED'],
                'unexpected durable alarm journal sequence')
        require(delivery()['total'] == 4 and delivery()['acked'] == 4
                and delivery()['pending'] == 0, 'durable alarms not fully acknowledged')
        require(len({e['event_id'] for e in self.alarm_broker.pubs()}) == 4,
                'alarm IDs are not unique')
        require(len(self.alarm_broker.pubs()) == 4 and len(self.alarm_broker.acks()) == 4,
                'alarm peer published/ACKed unexpected number of events')
        require(self.modbus.error is None and self.broker.error is None
                and self.alarm_broker.error is None, 'peer error detected')
        self.acceptance_ok = True
        print('EDGEGUARD_V19_UNIFIED_DEVICE_FAULT_AND_STALE_ALARM_E2E_PASS', flush=True)

    def loop(self):
        self.command('help')
        while not self.stop_flag.is_set():
            try:
                text = input('edgeguard> ').strip().lower()
            except (EOFError, KeyboardInterrupt):
                break
            if not text:
                continue
            if text == 'demo':
                try:
                    self.demo_sequence()
                except Exception as exc:
                    print('DEMO_SEQUENCE_BLOCKED=', type(exc).__name__, str(exc), flush=True)
                continue
            try:
                self.command(text)
            except Exception as exc:
                print('DEMO_COMMAND_FAILED=', type(exc).__name__, str(exc), flush=True)

    def shutdown(self):
        if self.ended:
            return
        self.ended = True
        print('EDGEGUARD_DEMO_SHUTDOWN_START', flush=True)
        for proc, sig, label in ((self.shipper, signal.SIGTERM, 'sender'),
                                 (self.gateway, signal.SIGINT, 'gateway')):
            if proc and proc.poll() is None:
                try: os.killpg(proc.pid, sig)
                except ProcessLookupError: pass
                try: proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait(timeout=4)
                print('SHUTDOWN_'+label.upper()+'_RC=', proc.returncode, flush=True)
        self.alarm_broker.close()
        self.broker.close()
        self.modbus.close()
        self.status()
        result = {'completed_utc': stamp(), 'run_dir': str(self.run_dir),
                  'acceptance_ok': self.acceptance_ok,
                  'acceptance_steps': self.acceptance_steps,
                  'alarm_peer_publishes': len(self.alarm_broker.pubs()),
                  'alarm_peer_pubacks': len(self.alarm_broker.acks()),
                  'upstream_unchanged': git(self.root, 'status', '--porcelain') == '',
                  'gateway_log': str(self.gateway_log),
                  'sender_log': str(self.shipper_log),
                  'alarm_db': str(self.db)}
        (self.run_dir/'demo_summary.json').write_text(json.dumps(result, indent=2)+'\n')
        print('DEMO_SUMMARY=', self.run_dir/'demo_summary.json', flush=True)
        print('UPSTREAM_UNCHANGED=', result['upstream_unchanged'], flush=True)


def pure_selftest():
    require((32768 - 65536) == -32768, 'int16 failed')
    require(int.from_bytes(b'\x53\x75', 'big') == 0x5375, 'SunS high magic')
    # A single MQTT5 SUBACK/PUBACK should use matching request message ID.
    require(struct.pack('>H', 25) == b'\x00\x19', 'PUBACK MID encoding')
    mod=load(Path(__file__).resolve().parent/'edgeguard_device_fault_journal.py',
             'edgeguard_v19_fault_journal_selftest')
    mod.selftest()
    print('EDGEGUARD_V19_STATIC_SELFTEST_PASS')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--root', type=Path, required=False)
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('--auto', action='store_true', help='run fault sequence and quit')
    args = parser.parse_args()
    pure_selftest()
    if args.self_test:
        return
    require(args.root is not None, 'missing --root')
    check_namespace()
    demo = None
    try:
        demo = Demo(args.root.resolve(), args)
        demo.start()
        if args.auto:
            demo.demo_sequence()
        else:
            demo.loop()
    finally:
        if demo:
            demo.shutdown()


if __name__ == '__main__':
    try: main()
    except Exception as exc:
        print('EDGEGUARD_DEMO_BLOCKED=', type(exc).__name__, str(exc), file=sys.stderr, flush=True)
        raise SystemExit(2)
