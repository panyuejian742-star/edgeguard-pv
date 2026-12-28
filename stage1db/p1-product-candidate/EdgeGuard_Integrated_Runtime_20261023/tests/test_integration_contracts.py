#!/usr/bin/env python3
"""Only new supervisor contracts; no Gateway, Docker, Ollama or network send."""
import importlib.util
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import MagicMock, patch

SCRIPT = Path(__file__).resolve().parents[1]/'edgeguard_integrated.py'
spec=importlib.util.spec_from_file_location('edgeguard_integrated_candidate',SCRIPT)
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class Contracts(unittest.TestCase):
    def test_pins_are_real_uploaded_artifacts(self):
        base=SCRIPT.parents[1]
        normal=base/m.NORMAL_DIR/'edgeguard_normal_runtime.py'
        bridge=base/m.BRIDGE_DIR/'edgeguard_d3_event_bridge.py'
        view=base/m.BRIDGE_DIR/'bridge_view.py'
        self.assertEqual(m.sha256(normal),m.NORMAL_SHA)
        self.assertEqual(m.sha256(bridge),m.BRIDGE_SHA)
        self.assertEqual(m.sha256(view),m.VIEW_SHA)

    def test_only_current_owned_runtime_ledger_is_discovered(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d)
            old=base/'EdgeGuard_D2_Resident_Normal_old_111'
            new=base/'EdgeGuard_D2_Resident_Normal_new_222'
            old.mkdir();new.mkdir()
            for root in (old,new):
                (root/'SOURCE_BINDING.json').write_text('{}')
                (root/'d2_live_ledger.sqlite3').write_bytes(b'x')
            existing={str(old/'SOURCE_BINDING.json')}
            self.assertEqual(m.find_new_ledger(base,222,existing), new/'d2_live_ledger.sqlite3')
            self.assertIsNone(m.find_new_ledger(base,111,existing))

    def test_supervisor_lock_rejects_second_owner(self):
        with tempfile.TemporaryDirectory() as d:
            lock=Path(d)/'lock'
            with m.owner_lock(lock):
                with self.assertRaisesRegex(m.Blocked,'ALREADY_RUNNING'):
                    with m.owner_lock(lock): pass

    def test_runtime_shutdown_signals_only_owned_pid(self):
        child=MagicMock()
        child.pid=4455
        child.poll.return_value=None
        child.returncode=0
        with patch.object(m.os,'killpg') as group:
            output=m.owned_stop(child,'NORMAL_RUNTIME',own_group=False)
            self.assertEqual(output,'STOPPED_EXIT_0')
            child.send_signal.assert_called_once_with(m.signal.SIGINT)
            group.assert_not_called()

    def test_port_occupied_blocks_no_kill(self):
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
            s.bind(('127.0.0.1',0));s.listen()
            with self.assertRaisesRegex(m.Blocked,'PORT_IN_USE'):
                m.unused(s.getsockname()[1])

    def test_model_optin_requires_explicit_approval(self):
        with self.assertRaisesRegex(m.Blocked,'EXPLICIT_D3_MODEL_APPROVAL_REQUIRED'):
            m.main_run(Path('/none'),900,True,'')

    def test_session_report_does_not_overwrite_existing_frozen_file(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'session.json'
            m.write_json(path,{'result':'STARTING'})
            m.write_json(path,{'result':'STOPPING'})
            self.assertIn('STOPPING',path.read_text())

class ArchiveContracts(unittest.TestCase):
    def test_status_report_is_labeled_historical(self):
        import io
        with tempfile.TemporaryDirectory() as d:
            session=Path(d)
            doc={'result':'PASS_INTEGRATED_BOUNDED_STOP','schema':'edgeguard.integrated_session.v1'}
            with patch.object(m,'latest_session',return_value=(*([None]*9),session,doc)):
                with patch('sys.stdout',new_callable=io.StringIO) as stdout:
                    m.show_status(Path(d))
                    self.assertIn('STATUS_IS_STORED_REPORT_NOT_LIVE_PROCESS_HEALTH=YES',stdout.getvalue())
    def test_archive_view_rejects_unclean_session(self):
        with tempfile.TemporaryDirectory() as d:
            session=Path(d)
            doc={'result':'BLOCKED','schema':'edgeguard.integrated_session.v1'}
            with patch.object(m,'latest_session',return_value=(*([None]*9),session,doc)):
                with self.assertRaisesRegex(m.Blocked,'NOT_CONFIRMED_CLEANLY_STOPPED'):
                    m.view_history(Path(d))

if __name__=='__main__':unittest.main(verbosity=2)
