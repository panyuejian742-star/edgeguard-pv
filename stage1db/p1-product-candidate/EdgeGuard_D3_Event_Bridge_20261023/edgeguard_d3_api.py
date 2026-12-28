#!/usr/bin/env python3
"""EdgeGuard D3 historical snapshot read-only API.

Only accesses an explicitly provided, SHA-pinned D3 result JSON file on startup.
No Gateway, ThingsBoard, SQLite, Ollama, MQTT, or external requests.
No writes to source files or audit evidence, and no review-approval endpoint.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import re
from urllib.parse import urlsplit

RESULT_SCHEMA = 'edgeguard.d3.model_result.v0.2'
RESULT_STATUS = 'PASS_STRUCTURED_MODEL_PROPOSAL_NEEDS_HUMAN_REVIEW'
RESULT_SHA256 = 'fc164a127c99ee5c5b8f2b8fed6c043da2f3f9e9f4176f2684ec775f9b0ffa49'
SOURCE_INPUT_SHA256 = '87c59292b36b77ffa398356a45cdcc87f53ef3fa898262fed866c85717071d41'
SOURCE_LEDGER_SHA256 = '8d3ed5b27950f0af4ebf6439a79d344c70dd22a39bdcdd6bfefd2171d3b21d8f'
MODEL = 'edgeguard-qwen3-4b:2507-q4km'
DEVICE_ID = 'edgeguard-demo-inverter-B'  # Confirmed in uploaded candidate's d3_model.py
HEX64 = re.compile(r'^[0-9a-f]{64}$')
ID = 'd3-' + RESULT_SHA256[:16]
MAX_BYTES = 32 * 1024

# This catalog comes from the uploaded, manifest-verified d3_model.py.
CLAIM_CATALOG = (
    ('READ_EXCEPTION_OBSERVED', 'OBSERVED', '已经观察到 B 设备的 Gateway Modbus FC03 读取异常。'),
    ('READ_FAILURE_ASSOCIATED_WITH_STALENESS', 'ASSOCIATED', 'B 设备 Modbus 读取失败与数据过期在观测上相关联；这不等于已确认底层根因。'),
    ('DATA_COLLECTION_RECOVERY_OBSERVED', 'OBSERVED', '已经观察到 B 设备 FC03 采集及有效数据恢复。'),
)
CHECK_CATALOG = {
    'VERIFY_GATEWAY_MODBUS_TIMEOUTS': '核对 Gateway 侧 Modbus 超时、重试及错误处理日志',
    'COLLECT_TCP_CONNECT_EVIDENCE': '补充独立 TCP 连接、断开和重连观测后再判断传输层根因',
    'CORRELATE_MQTT_ACK_AND_DELIVERY': '按消息身份关联 MQTT 发布确认与平台入库情况',
    'COMPARE_CONTROL_DEVICE': '将 A 设备同期采集作为对照检查',
}
REQUIRED_FIELDS = {
    'claim_sha256', 'claims_verified_by_rules', 'gateway_write_allowed',
    'ground_truth_used', 'hardware_control_allowed', 'model',
    'model_brief_unverified', 'model_latency_ms', 'recommended_checks',
    'result', 'safety_notice', 'schema', 'source_input_sha256',
    'source_ledger_sha256', 'transport',
}


class InvalidSnapshot(ValueError):
    pass


def _require(condition: bool, code: str) -> None:
    if not condition:
        raise InvalidSnapshot(code)


def load_snapshot(path: Path) -> dict:
    """Fail closed if bytes, format, safety flags, or rule-backed facts change."""
    _require(path.is_file() and not path.is_symlink(), 'SOURCE_IS_NOT_A_REGULAR_FILE')
    _require(path.stat().st_size <= MAX_BYTES, 'SOURCE_TOO_LARGE')
    raw = path.read_bytes()
    _require(hashlib.sha256(raw).hexdigest() == RESULT_SHA256, 'SOURCE_SHA256_MISMATCH')
    try:
        doc = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise InvalidSnapshot('INVALID_JSON') from e
    _require(type(doc) is dict and set(doc) == REQUIRED_FIELDS, 'UNEXPECTED_RESULT_FIELDS')
    _require(doc['schema'] == RESULT_SCHEMA and doc['result'] == RESULT_STATUS, 'RESULT_STATUS_INVALID')
    _require(doc['source_input_sha256'] == SOURCE_INPUT_SHA256 and
             doc['source_ledger_sha256'] == SOURCE_LEDGER_SHA256, 'SOURCE_BINDING_CHANGED')
    _require(type(doc['claim_sha256']) is str and HEX64.fullmatch(doc['claim_sha256']) is not None,
             'CLAIM_SHA256_FORMAT_INVALID')
    _require(doc['model'] == MODEL and doc['transport'] == 'LOCAL_LOOPBACK_OLLAMA', 'MODEL_BINDING_CHANGED')
    _require(doc['gateway_write_allowed'] is False and doc['hardware_control_allowed'] is False
             and doc['ground_truth_used'] is False, 'SAFETY_FLAGS_INVALID')
    _require(type(doc['model_latency_ms']) is int and doc['model_latency_ms'] >= 0, 'LATENCY_INVALID')
    _require(type(doc['model_brief_unverified']) is str and
             type(doc['safety_notice']) is str, 'MODEL_TEXT_METADATA_INVALID')
    claims = doc['claims_verified_by_rules']
    _require(type(claims) is list and len(claims) == len(CLAIM_CATALOG), 'CLAIM_COUNT_INVALID')
    ids_all = []
    for c, (code, certainty, statement) in zip(claims, CLAIM_CATALOG):
        _require(type(c) is dict and set(c) == {'code','certainty','statement_cn','evidence_ids'},
                 'CLAIM_FIELDS_INVALID')
        _require((c['code'],c['certainty'],c['statement_cn']) == (code,certainty,statement),
                 'CANONICAL_CLAIM_CHANGED')
        refs = c['evidence_ids']
        _require(type(refs) is list and len(refs) >= 1 and all(type(i) is str and HEX64.fullmatch(i) for i in refs)
                 and len(refs) == len(set(refs)), 'INVALID_EVIDENCE_ID')
        ids_all.extend(refs)
    _require(len(ids_all) == 5 and len(ids_all) == len(set(ids_all)), 'EXPECTED_FIVE_DISTINCT_EVIDENCE_IDS')
    checks = doc['recommended_checks']
    _require(type(checks) is list and 1 <= len(checks) <= 4, 'CHECK_COUNT_INVALID')
    seen = set()
    for item in checks:
        _require(type(item) is dict and set(item) == {'code','text_cn'}, 'CHECK_FIELDS_INVALID')
        code = item['code']
        _require(type(code) is str and code not in seen and CHECK_CATALOG.get(code) == item['text_cn'],
                 'CHECK_NOT_APPROVED')
        seen.add(code)
    return doc


class ReadonlyAPI:
    def __init__(self, snapshot: dict):
        self.snapshot = snapshot
        self.claims = [dict(c) for c in snapshot['claims_verified_by_rules']]
        self.evidence_claims = {}
        for c in self.claims:
            for evidence_id in c['evidence_ids']:
                self.evidence_claims.setdefault(evidence_id, []).append(c['code'])

    def respond(self, method: str, request_target: str) -> tuple[int, dict]:
        """Pure routing function: no side effects, files, model calls or networking."""
        if method != 'GET':
            return 405, {'error': {'code':'READ_ONLY','message':'仅允许 GET 查询'}}
        if len(request_target) > 256 or '\\' in request_target or '%' in request_target:
            return 400, {'error': {'code':'INVALID_REQUEST_PATH'}}
        parsed = urlsplit(request_target)
        if parsed.query or parsed.fragment:
            return 400, {'error': {'code':'QUERY_PARAMETERS_NOT_SUPPORTED'}}
        path = parsed.path
        if path == '/healthz':
            return 200, {
                'status': 'READY_HISTORICAL_ONLY',
                'result_file_sha256_verified': True,
                'source_evidence_available': False,
                'claim_file_available': False,
                'model_requests': 0,
                'write_endpoints': False,
            }
        if path == '/api/v1/diagnoses':
            return 200, {'count':1, 'items':[self._summary()]}
        if path == '/api/v1/diagnoses/' + ID:
            return 200, self._detail()
        prefix = '/api/v1/evidence/'
        if path.startswith(prefix):
            ref = path[len(prefix):]
            if not HEX64.fullmatch(ref or '') or ref not in self.evidence_claims:
                return 404, {'error': {'code':'EVIDENCE_REFERENCE_NOT_FOUND'}}
            return 424, {
                'error': {
                    'code':'SOURCE_EVIDENCE_NOT_PROVIDED',
                    'message':'结果中有证据引用，但本次未提供原始账本/证据原件，不能验证证据内容',
                    'evidence_sha256':ref,
                    'referenced_by_claim_codes':self.evidence_claims[ref],
                    'verification':'REFERENCE_ONLY_NOT_VERIFIED',
                }
            }
        return 404, {'error':{'code':'ROUTE_NOT_FOUND'}}

    def _summary(self):
        return {
            'diagnosis_id':ID,
            'device_id':DEVICE_ID,
            'temporal_scope':'HISTORICAL_FROZEN_SNAPSHOT',
            'review_status':'PENDING_REVIEW',
            'source_result_sha256':RESULT_SHA256,
            'evidence_verification':'REFERENCE_ONLY_NOT_VERIFIED',
        }

    def _detail(self):
        # The uploaded unverified model free text is never served as a diagnosis.
        return {
            **self._summary(),
            'model':self.snapshot['model'],
            'model_latency_ms':self.snapshot['model_latency_ms'],
            'claims':self.claims,
            'recommended_checks':self.snapshot['recommended_checks'],
            'summary_cn':' '.join(c['statement_cn'] for c in self.claims),
            'summary_method':'DETERMINISTIC_FROM_RULE_VERIFIED_CLAIMS',
            'model_brief_status':'UNVERIFIED_NOT_DISPLAYED',
            'human_review_required':True,
            'claim_file_verification':'CLAIM_FILE_NOT_PROVIDED',
            'source_binding': {
                'result_sha256':RESULT_SHA256,
                'source_input_sha256':self.snapshot['source_input_sha256'],
                'source_ledger_sha256':self.snapshot['source_ledger_sha256'],
                'claim_sha256':self.snapshot['claim_sha256'],
                'result_file_verification':'VERIFIED_SHA256',
                'underlying_evidence_verification':'REFERENCE_ONLY_NOT_VERIFIED',
            },
            'safety_notice':self.snapshot['safety_notice'],
        }


class Handler(BaseHTTPRequestHandler):
    api = None
    server_version = 'EdgeGuardReadonly/0.1'
    sys_version = ''

    def _reply(self, method):
        status, payload = self.api.respond(method, self.path)
        data = (json.dumps(payload, ensure_ascii=False, separators=(',',':')) + '\n').encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Content-Security-Policy', "default-src 'none'")
        self.send_header('Allow', 'GET')
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self): self._reply('GET')
    def do_POST(self): self._reply('POST')
    def do_PUT(self): self._reply('PUT')
    def do_PATCH(self): self._reply('PATCH')
    def do_DELETE(self): self._reply('DELETE')
    def log_message(self, fmt, *args):
        # No file logging; never log request bodies or source records.
        return


def main():
    parser = argparse.ArgumentParser(description='EdgeGuard historical D3 read-only HTTP API')
    parser.add_argument('--data', type=Path, default=Path(__file__).resolve().parent / 'data/D3_RUN_RESULT.json')
    parser.add_argument('--port', type=int, default=18765)
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error('port must be 1024..65535')
    try:
        snapshot = load_snapshot(args.data)
    except (InvalidSnapshot, OSError) as e:
        parser.exit(2, 'START_BLOCKED: ' + str(e) + '\n')
    api = ReadonlyAPI(snapshot)
    handler = type('SnapshotHandler', (Handler,), {'api':api})
    with HTTPServer(('127.0.0.1',args.port),handler) as server:
        print(f'EDGEGUARD_D3_HISTORICAL_READONLY_READY=http://127.0.0.1:{args.port}',flush=True)
        print(f'DIAGNOSIS_ID={ID}',flush=True)
        print('SOURCE_EVIDENCE=REFERENCE_ONLY_NOT_VERIFIED',flush=True)
        try:
            server.serve_forever(poll_interval=0.2)
        except KeyboardInterrupt:
            pass


if __name__ == '__main__':
    main()
