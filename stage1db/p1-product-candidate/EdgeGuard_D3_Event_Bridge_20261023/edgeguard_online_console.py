#!/usr/bin/env python3
"""Local-only D2 live-ledger viewer + pinned D3 history (never conflates sources).

No D2 ticks, Gateway, model or mutation within this HTTP process. Observed
cursor advance since startup is *not* proof that a Gateway is running.
"""
from __future__ import annotations
import argparse
from http.server import ThreadingHTTPServer
from threading import BoundedSemaphore
from pathlib import Path
import sqlite3
import time
from edgeguard_d3_api import Handler, ReadonlyAPI, load_snapshot, InvalidSnapshot, SOURCE_LEDGER_SHA256
from edgeguard_unified_api import CombinedAPI, LedgerReader, LedgerError

BASE=Path(__file__).resolve().parent
ASSETS={
    '/':('assets/index.html','text/html; charset=utf-8'),
    '/assets/styles.css':('assets/styles.css','text/css; charset=utf-8'),
    '/assets/app.js':('assets/app.js','text/javascript; charset=utf-8'),
}
ALLOWED_DEVICES={'edgeguard-demo-inverter','edgeguard-demo-inverter-B'}

class LocalBoundedHTTPServer(ThreadingHTTPServer):
    """Local-only concurrent service; idle/slow clients cannot hold all routes.

    Bounded to 12 simultaneous request threads, with a 4s per-connection
    socket read timeout. Every request runs in its own daemon thread.
    """
    daemon_threads = True
    block_on_close = False
    request_queue_size = 16

    def __init__(self, *args, **kwargs):
        self._slots = BoundedSemaphore(12)
        super().__init__(*args, **kwargs)

    def get_request(self):
        connection, client = super().get_request()
        connection.settimeout(4)
        return connection, client

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            request.close()
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class OnlineAPI:
    def __init__(self,history:CombinedAPI,live:LedgerReader):
        self.history=history
        self.live=live
        self.initial_cursor=None
        self.last_cursor=None
        self.progress_seen=False
        self.last_progress_at=None

    def state(self):
        value=self.live.read('status')
        cursor=value['cursor']
        current=(cursor['fc03_offset'],cursor['journal_id'])
        if self.initial_cursor is None:self.initial_cursor=current
        if self.last_cursor is not None and current != self.last_cursor:
            if all(a>=b for a,b in zip(current,self.last_cursor)):
                self.progress_seen=True
                self.last_progress_at=time.time()
        self.last_cursor=current
        value['cursor_progress_seen_since_api_start']=self.progress_seen
        value['last_progress_observed_seconds_ago']=(round(time.time()-self.last_progress_at,1)
                if self.last_progress_at is not None else None)
        value['source_activity']='RECENT_LEDGER_CURSOR_ADVANCE' if (self.last_progress_at is not None and
                  time.time()-self.last_progress_at<=30) else 'NO_RECENT_CURSOR_ADVANCE_OBSERVED'
        value['gateway_process_confirmed']=False
        value['model_results_for_live_events_available']=False
        value['d3_result_bound_to_this_ledger']=False
        return value

    def respond(self,method,target):
        if method!='GET':return 405,{'error':{'code':'READ_ONLY'}}
        if len(target)>256 or any(c in target for c in ('%','\\','?','#')):
            return 400,{'error':{'code':'INVALID_REQUEST_PATH'}}
        if target=='/healthz':
            try:
                s=self.state()
            except (LedgerError,sqlite3.Error,OSError):
                return 503,{'status':'LIVE_D2_LEDGER_UNAVAILABLE','model_requests':0,'write_endpoints':False}
            return 200,{'status':'READY_LIVE_SOURCE_READONLY_PLUS_HISTORICAL_D3',
                        'live_source_cursor_activity':s['source_activity'],
                        'continuous_gateway_processing_confirmed':False,
                        'd3_scope':'FROZEN_HISTORICAL_ONLY',
                        'model_requests':0,'write_endpoints':False}
        if target=='/api/v1/live/status':
            try:return 200,self.state()
            except (LedgerError,sqlite3.Error,OSError):
                return 503,{'error':{'code':'LIVE_D2_LEDGER_UNAVAILABLE'}}
        prefix='/api/v1/live/devices/'
        if target.startswith(prefix) and target.endswith('/transitions'):
            device=target[len(prefix):-len('/transitions')]
            if device not in ALLOWED_DEVICES:return 404,{'error':{'code':'DEVICE_NOT_FOUND'}}
            try:return 200,self.live.read('transitions',device=device)
            except (LedgerError,sqlite3.Error,OSError):
                return 503,{'error':{'code':'LIVE_D2_LEDGER_UNAVAILABLE'}}
        prefix='/api/v1/live/evidence/'
        if target.startswith(prefix):
            id=target[len(prefix):]
            if len(id)!=64 or any(c not in '0123456789abcdef' for c in id):
                return 404,{'error':{'code':'EVIDENCE_NOT_FOUND'}}
            try:
                value=self.live.read('evidence',evidence_id=id)
                return (200,value) if value is not None else (404,{'error':{'code':'EVIDENCE_NOT_FOUND'}})
            except (LedgerError,sqlite3.Error,OSError):
                return 503,{'error':{'code':'LIVE_D2_LEDGER_UNAVAILABLE'}}
        # Existing D3 historical endpoints & evidence linkage are frozen.
        return self.history.respond(method,target)

class UIHandler(Handler):
    def do_GET(self):
        entry=ASSETS.get(self.path)
        if entry is None:return super().do_GET()
        filename,mime=entry
        file=BASE/filename
        try:
            if not file.is_file() or file.is_symlink() or file.stat().st_size>250_000:
                raise OSError('missing_asset')
            body=file.read_bytes()
        except OSError:
            self.send_error(503,'UI_ASSET_UNAVAILABLE');return
        self.send_response(200)
        for key,val in [
            ('Content-Type',mime),('Content-Length',str(len(body))),('Cache-Control','no-store'),
            ('X-Content-Type-Options','nosniff'),('X-Frame-Options','DENY'),
            ('Referrer-Policy','no-referrer'),
            ('Content-Security-Policy', "default-src 'none'; script-src 'self'; style-src 'self'; "
             "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")]:
            self.send_header(key,val)
        self.end_headers();self.wfile.write(body)

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--project-root',type=Path,default=Path.home()/'projects/edgeguard')
    p.add_argument('--frozen-ledger',type=Path,required=True)
    p.add_argument('--live-ledger',type=Path,required=True)
    p.add_argument('--port',type=int,default=18768)
    args=p.parse_args()
    if not 1024<=args.port<=65535:p.error('port outside range')
    try:
        root=args.project_root
        frozen=LedgerReader(root,args.frozen_ledger,'frozen',SOURCE_LEDGER_SHA256)
        live=LedgerReader(root,args.live_ledger,'live',None)
        doc=load_snapshot(BASE/'data/D3_RUN_RESULT.json')
        linkage=frozen.linkage(doc)
        if linkage['linkage_result']!='LEDGER_PIN_AND_ALL_REFERENCES_MATCH':
            raise LedgerError('D3_FROZEN_LINKAGE_NOT_VERIFIED')
        if args.frozen_ledger.resolve()==args.live_ledger.resolve():
            raise LedgerError('LIVE_LEDGER_CANNOT_EQUAL_FROZEN_LEDGER')
    except (LedgerError,InvalidSnapshot,OSError,sqlite3.Error,ValueError) as e:
        p.exit(2,'START_BLOCKED='+str(e)+'\n')
    history=CombinedAPI(ReadonlyAPI(doc),frozen)
    UIHandler.api=OnlineAPI(history,live)
    with LocalBoundedHTTPServer(('127.0.0.1',args.port),UIHandler) as server:
        print('EDGEGUARD_D2_ONLINE_READONLY_CONSOLE=http://127.0.0.1:'+str(args.port),flush=True)
        print('LIVE_SOURCE_MODE=EXISTING_D2_LEDGER_ON_DEMAND',flush=True)
        print('D3=FROZEN_HISTORICAL_ONLY; LIVE_D3_INFERENCE=NO',flush=True)
        print('GATEWAY_STARTED=NO; D2_TICK_CALLED=NO; MODEL_REQUESTS=0; HTTP_WRITES=NO',flush=True)
        try:server.serve_forever(poll_interval=0.2)
        except KeyboardInterrupt:pass
if __name__=='__main__':main()
