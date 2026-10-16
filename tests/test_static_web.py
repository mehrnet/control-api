import asyncio
import json
from pathlib import Path

from o3_controller.app import create_app
from o3_controller.config import PanelConfig, Settings


def test_panel_polling_keeps_registry_rows_and_commits_responses_atomically():
    javascript = (Path(__file__).parents[1]/'web/assets/app.js').read_text()

    assert "function panelRows()" in javascript
    assert "(state.registry||[]).filter(x=>!x.deleted)" in javascript
    assert "let generation=++loadGeneration" in javascript
    assert "if(generation!==loadGeneration||!workspaceRequestCurrent(request))return null" in javascript
    assert "state=nextState" in javascript
    assert javascript.index("state=nextState") > javascript.index("nextState.route_assignments=")


def test_monitored_subscription_uses_skipped_as_display_copy_only():
    javascript = (Path(__file__).parents[1]/'web/assets/app.js').read_text()

    assert "state:'Skipped'" in javascript
    assert "probePanelMetric('Skipped',ignored||'—')" in javascript
    assert "state:'Ignored'" not in javascript
    assert "probePanelMetric('Ignored'" not in javascript
    assert "==='ignored'" in javascript


def test_static_web_serving_and_api_boundaries(tmp_path, monkeypatch):
    web = tmp_path/'web'
    (web/'assets').mkdir(parents=True)
    (web/'index.html').write_text('<html>Dashboard</html>')
    (web/'login.html').write_text('<html>Login</html>')
    (web/'assets/app.js').write_text('window.ready=true;')
    (tmp_path/'secret.js').write_text('SECRET')
    (web/'assets/escape.js').symlink_to(tmp_path/'secret.js')
    monkeypatch.setenv('O3_WEB_ROOT',str(web))
    settings = Settings(root_uuid='00000000-0000-4000-8000-000000000123',
        database_path=tmp_path/'db.sqlite3',scan_interval_seconds=0,
        panels=(PanelConfig(id='panel',name='Panel',base_url='https://panel.example'),),
        public_url='https://test',controller_cidrs='127.0.0.1/32',
        account_id='7av4zn3',account_secret='A'*43)
    app = create_app(settings)
    cookies = {}
    async def request(method, path, body=None, accept='text/html'):
        encoded = json.dumps(body).encode() if body is not None else b''
        headers = [(b'accept',accept.encode())]
        if body is not None:
            headers.append((b'content-type',b'application/json'))
        if cookies:
            headers.append((b'cookie','; '.join(f'{k}={v}' for k,v in cookies.items()).encode()))
        scope = {'type':'http','asgi':{'version':'3.0'},'http_version':'1.1','method':method,
            'scheme':'https','path':path,'raw_path':path.encode(),'query_string':b'',
            'root_path':'','headers':headers,'client':('127.0.0.1',1),'server':('test',443)}
        sent=[]; received=False
        async def receive():
            nonlocal received
            if not received:
                received=True; return {'type':'http.request','body':encoded,'more_body':False}
            return {'type':'http.disconnect'}
        async def send(message): sent.append(message)
        await app(scope,receive,send)
        start=next(m for m in sent if m['type']=='http.response.start')
        response_headers={k.decode().lower():v.decode() for k,v in start['headers']}
        if 'set-cookie' in response_headers:
            value=response_headers['set-cookie'].split(';',1)[0].split('=',1)
            cookies[value[0]]=value[1]
        return start['status'],response_headers,b''.join(m.get('body',b'') for m in sent if m['type']=='http.response.body')
    async def check():
        assert (await request('GET','/'))[2] == b'<html>Login</html>'
        status,headers,_ = await request('GET','/assets/app.js')
        assert status == 200 and 'javascript' in headers['content-type']
        assert (await request('GET','/assets/escape.js'))[0] == 404
        assert (await request('GET','/assets/missing.js'))[0] == 404
        assert (await request('GET','/api/v1/missing'))[0] == 404
        assert (await request('GET','/agent/missing'))[0] == 404
        assert (await request('GET','/app/api/v1/domain-providers',accept='application/json'))[0] == 401
        login = await request('POST','/auth/login',{'account_id':'7av4zn3','account_secret':'A'*43})
        assert login[0] == 200 and json.loads(login[2])['redirect'] == '/'
        assert (await request('GET','/'))[2] == b'<html>Dashboard</html>'
        assert (await request('GET','/domains'))[2] == b'<html>Dashboard</html>'
        assert (await request('GET','/panels/abc123/'))[2] == b'<html>Dashboard</html>'
        assert (await request('GET','/domains/abc123/'))[2] == b'<html>Dashboard</html>'
        assert (await request('GET','/servers/abc123/'))[2] == b'<html>Dashboard</html>'
        assert (await request('GET','/index.html'))[2] == b'<html>Dashboard</html>'
        assert (await request('GET','/.env'))[0] == 404
        assert (await request('GET','/app/api/v1/missing',accept='application/json'))[0] == 404
        assert (await request('GET','/app/api/v1/domain-providers',accept='application/json'))[0] == 200
        status,_,body = await request('GET','/app/api/v1/panels/panel/contract',accept='application/json')
        assert status == 200
        contract = json.loads(body)
        assert contract['panel_id'] == 'panel' and contract['version'] == 2
        assert contract['permissions']['authoritative'] is False
        status,_,body = await request(
            'PUT','/app/api/v1/hosts/panel/host-1/managed',{'managed': True},
            accept='application/json',
        )
        assert status == 403
        assert 'does not grant host updates' in json.loads(body)['detail']
    asyncio.run(check())
