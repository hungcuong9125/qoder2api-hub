"""Real Handler HTTP integration, isolated synthetic storage; no upstream calls."""
import os, sys, tempfile, threading, http.server, http.client, json
from unittest import mock
sys.path.insert(0, os.path.dirname(__file__))
from _suite_head import bootstrap, check, finish
TMP = tempfile.TemporaryDirectory()
os.environ.update(ACCOUNTS_DIR=TMP.name+'/accounts', QD_PROXY_USAGE_DIR=TMP.name+'/usage', QD_LOG_DIR=TMP.name+'/logs')
os.environ.pop('QD_PANEL_ORIGIN', None)
P, A = bootstrap()
# qoder_proxy's module default is source-relative until main() configures it.
P.ACCOUNTS_DIR = os.environ['ACCOUNTS_DIR']
import qoder_settings as S
P.POOL = A.AccountPool(P.ACCOUNTS_DIR)
P.POOL.add(A.Account({'uid':'fixture-account','accessToken':'synthetic-only'}))
S.set_panel_password(P.ACCOUNTS_DIR, 'fixture-password')
P.PANEL = S.PanelSessions(lambda: P.ACCOUNTS_DIR)
token = P.PANEL.create()
class H(P.Handler):
    def log_message(self, *args): pass
srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H)
thread = threading.Thread(target=srv.serve_forever, daemon=True)
thread.start()
base = '/api/proxy-slots'
def req(method='GET', path=base, body=None, headers=None):
    conn = http.client.HTTPConnection('127.0.0.1', srv.server_port, timeout=4)
    conn.request(method, path, json.dumps(body) if body is not None else None, headers or {})
    r = conn.getresponse(); raw = r.read(); result = (r.status, raw, r.getheader('Access-Control-Allow-Origin'))
    conn.close(); return result
try:
    for method in ('GET','POST','PATCH','DELETE','OPTIONS'):
        r = req(method)
        check(method+' needs panel session and has no CORS', r[0] == 401 and r[2] is None)
    check('query token rejected', req(path=base+'?token='+token)[0] == 401)
    check('API key only rejected', req(headers={'Authorization':'Bearer fixture-key'})[0] == 401)
    auth = {'X-Panel-Token':token}
    check('hostile origin rejected with valid token', req(headers=dict(auth, Origin='https://evil.invalid'))[0] == 403)
    check('null origin rejected', req(headers=dict(auth, Origin='null'))[0] == 403)
    check('spoofed Host is not trusted', req(headers=dict(auth, Origin='https://evil.invalid', Host='evil.invalid'))[0] == 403)
    check('preflight not CORS enabled', req('OPTIONS', headers=auth)[2] is None)
    same = dict(auth, Origin='http://127.0.0.1:'+str(srv.server_port))
    r = req(headers=same); data = json.loads(r[1])
    check('authorized list includes preview and account revision', r[0] == 200 and data['releaseApproved'] is False and data['accounts'][0]['egressRevision'] == 0)
    create = {'revision':data['revision'],'name':'<img src=x>','endpoint':{'scheme':'socks5h','host':'127.0.0.1','port':1080},'authAction':'replace','auth':{'username':'secret-user','password':'secret-pass'}}
    r = req('POST', body=create, headers=same); data = json.loads(r[1]); sid = data['slots'][0]['id']
    check('create reachable, credentials redacted', r[0] == 201 and b'secret-pass' not in r[1] and b'secret-user' not in r[1])
    r = req('POST', base+'/bind', {'uid':'fixture-account','accountRevision':0,'egress':{'mode':'slot','slotId':sid}}, same)
    check('binding persists through actual handler', r[0] == 200 and P.POOL.get('fixture-account').egress['slotId'] == sid, r)
    check('stale binding rejected', req('POST', base+'/bind', {'uid':'fixture-account','accountRevision':0,'egress':{'mode':'direct'}}, same)[0] == 409)
    check('referenced delete rejected', req('DELETE', base+'/'+sid, {'revision':data['revision']}, same)[0] == 409)
    check('patch reachable', req('PATCH', base+'/'+sid, {'revision':data['revision'],'enabled':False}, same)[0] == 200)
    check('disabled slot probe rejected before network', req('POST', base+'/'+sid+'/test', {'revision':data['revision']+1}, same)[0] == 400)
    check('oversized body rejected', req('POST', body={'x':'a'*17000}, headers=same)[0] == 400)
    check('asset served with no CORS', req(path='/proxy-slots.js')[0] == 200 and req(path='/proxy-slots.js')[2] is None)
    check('asset traversal not served', req(path='/proxy-slots.js/../.egress/slots.json')[0] != 200)
    page = req(path='/dashboard')
    check('dashboard contains visible manager and script', page[0] == 200 and b'openProxySlots()' in page[1] and b'src="/proxy-slots.js"' in page[1])
finally:
    srv.shutdown(); srv.server_close(); thread.join(3)
    P.POOL.egress.store.close()
    TMP.cleanup()
finish()
