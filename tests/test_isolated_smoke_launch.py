"""Exercise main() with empty private state and no external network or workers."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CHILD = r'''
from unittest import mock
import qoder_proxy as P
import qoder_accounts as A
import qoder_egress as E
import qoder_keepalive as K
import threading
import sys

def health_only(request, *, purpose, **kw):
    assert purpose == 'health-probe', purpose
    raise OSError('synthetic absent listener')

def serve(server):
    try:
        assert server.server_address[0] == '127.0.0.1'
        assert P.POOL.accounts == []
        assert P.SCHEDULER.enabled is False
        assert P.CREDITS_USAGE_REFRESHER is not None
        print('SMOKE_MAIN_VERIFIED')
    finally:
        server.server_close()
        P.POOL.egress.store.close()

with mock.patch.object(E, 'system_open', side_effect=health_only), \
     mock.patch.object(threading.Thread, 'start', side_effect=AssertionError('background thread')), \
     mock.patch.object(A, 'scan_desktop_credentials', side_effect=AssertionError('credential discovery')), \
     mock.patch.object(P, '_measure_clock_skew', side_effect=AssertionError('clock request')), \
     mock.patch.object(P, 'env_report', return_value={'container':False,'proxy':False,'accounts_writable':True,'identity_cached':False,'traffic_guard':False}), \
     mock.patch.object(K, 'enabled', return_value=True), \
     mock.patch.object(P, 'serve_http_server', side_effect=serve), \
     mock.patch('socket.create_connection', side_effect=AssertionError('unexpected connection')):
    P.main()
'''

class IsolatedSmokeLaunch(unittest.TestCase):
    def invoke(self, extra=()):
        with tempfile.TemporaryDirectory() as root:
            env = dict(os.environ)
            env.update(ACCOUNTS_DIR=root+'/accounts', QD_LOG_DIR=root+'/logs',
                       QD_PROXY_USAGE_DIR=root+'/usage', API_KEY='synthetic-only',
                       QD_SESSION_CACHE='memory')
            for key in ('QD_CN_VPC_ENDPOINT', 'QD_SESSION_REDIS_URL'):
                env.pop(key, None)
            return subprocess.run([sys.executable, '-c', CHILD, '--isolated-smoke',
                '--accounts-dir',root+'/accounts','--usage-dir',root+'/usage',
                '--host','127.0.0.1','--port','0', *extra], cwd=ROOT, env=env,
                capture_output=True, text=True, timeout=30)
    def test_actual_main_suppresses_workers_discovery_clock_and_warmup(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn('SMOKE_MAIN_VERIFIED', result.stdout)
    def test_operator_api_blocks_compile_without_execution(self):
        import re
        document = (ROOT/'docs/proxy-slots-real-e2e-api.md').read_text()
        fence = chr(96) * 3
        blocks = re.findall(fence + r'python\n(.*?)' + fence, document, re.S)
        self.assertEqual(len(blocks), 5)
        for index, code in enumerate(blocks):
            compile(code, 'operator-api-block-%d' % index, 'exec')

    def test_non_loopback_rejected_before_startup(self):
        result = self.invoke(['--host','0.0.0.0'])
        self.assertEqual(result.returncode, 2)
        self.assertIn('--isolated-smoke requires loopback', result.stderr)
    def test_default_live_accounts_directory_rejected(self):
        result = self.invoke(['--accounts-dir',str(ROOT/'accounts')])
        self.assertEqual(result.returncode, 2)
        self.assertIn('--isolated-smoke requires loopback', result.stderr)

if __name__ == '__main__': unittest.main()
