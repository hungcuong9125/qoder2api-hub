"""Bridge origin and offline import ownership checks using synthetic state only."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock
from qoder_proxy_slots_gateway import trusted_origin
from qoder_proxy_slots_admin import ProxySlotsAdmin
from qoder_proxy_slots import SlotStore

ROOT = Path(__file__).resolve().parents[1]

class DeploymentReview(unittest.TestCase):
    def test_bridge_origin_requires_exact_configured_value_and_auth(self):
        handler = types.SimpleNamespace(headers={'Origin':'http://localhost:8790', 'Host':'localhost:8790'},
            server=types.SimpleNamespace(server_port=8790), _client_is_loopback=lambda: False)
        with mock.patch.dict(os.environ, {'QD_PANEL_ORIGIN':''}):
            self.assertIsNone(trusted_origin(handler))
        api = ProxySlotsAdmin(None, None)
        api._dispatch = mock.Mock(return_value=(200, {'ok':True}))
        with mock.patch.dict(os.environ, {'QD_PANEL_ORIGIN':'http://localhost:8790'}):
            for origin, authorized, expected in (
                ('http://localhost:8790', True, 200),
                ('http://localhost:8790', False, 401),
                ('http://127.0.0.1:8790', True, 403),
                ('https://hostile.invalid', True, 403), ('null', True, 403)):
                status, _, headers = api.dispatch('GET', '/api/proxy-slots',
                    authorized=authorized, origin=origin, expected_origin=trusted_origin(handler))
                self.assertEqual(status, expected)
                self.assertNotIn('Access-Control-Allow-Origin', headers)
        self.assertEqual(api._dispatch.call_count, 1)

    def test_both_compose_files_use_same_exact_safe_local_origin(self):
        for name in ('docker-compose.yml', 'docker-compose.redis.yml'):
            self.assertIn('QD_PANEL_ORIGIN=${QD_PANEL_ORIGIN:-http://127.0.0.1:8790}',
                          (ROOT/name).read_text())
        self.assertIn('127.0.0.1:8790:8790', (ROOT/'docker-compose.yml').read_text())

    def test_offline_import_refuses_live_owner_before_credential_reader(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, ACCOUNTS_DIR=tmp+'/accounts', QD_LOG_DIR=tmp+'/logs',
                       QD_PROXY_USAGE_DIR=tmp+'/usage')
            owner = SlotStore(env['ACCOUNTS_DIR'])
            try:
                code = '''
import sys
from unittest import mock
import qoder_proxy as P
import qoder_accounts as A
sys.argv = ['qoder_proxy.py', '--import-local-credential', 'never-open-this-fixture', '--credential-realm', 'cn']
with mock.patch.object(A, 'import_local_credential_file') as reader:
    try:
        P.main()
    except SystemExit as exc:
        assert exc.code == 2, exc.code
    else:
        raise AssertionError('offline import accepted live owner')
    reader.assert_not_called()
'''
                run = subprocess.run([sys.executable, '-c', code], cwd=ROOT, env=env,
                                     capture_output=True, text=True, timeout=15)
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertIn('local credential import failed', run.stderr)
            finally: owner.close()
