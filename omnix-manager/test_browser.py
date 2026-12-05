"""Browser QA on disposable fixtures, never on the production engine."""
import json
import tempfile
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit
from flask import g
from playwright.sync_api import sync_playwright
import app

ORIGIN='https://example.org'
def main():
    with tempfile.TemporaryDirectory() as d, ExitStack() as stack:
        p=Path(d)
        (p/'origin').write_text(ORIGIN)
        (p/'operations.json').write_text(json.dumps({'enabled':True,'host':'default','application':'app','terminate':True,'terminate_all':True}))
        def fake_api(path='/v1/vhosts'):
            return {'/v1/vhosts':['default'],'/v1/vhosts/default/apps':['app'],'/v1/vhosts/default/apps/app/streams':['live01','live02'],'/v1/stats/current/vhosts/default/apps/app':{'totalConnections':17,'maxTotalConnections':32,'totalBytesIn':1000000000,'totalBytesOut':3000000000,'connections':{'webrtc':10,'llhls':7}},'/v1/vhosts/default/apps/app/streams/live01':{'name':'live01'},'/v1/stats/current/vhosts/default/apps/app/streams/live01':{'totalConnections':1}}.get(path,[])
        def fake_auth():
            g.username='admin'
            g.role='owner'
            return True
        for name,value in {'ETC':p,'BASE':p,'AUTHDB':p/'auth.sqlite3','ANALYTICS':p/'metrics.sqlite3','LIBRARY':p/'published-recordings','api_get':fake_api,'authenticated':fake_auth,'cert_status':lambda:{},'player_ready':lambda:False}.items():
            stack.enter_context(patch.object(app,name,value))
        stack.enter_context(patch.dict(app.app.config,{'SECRET_KEY':b'browser-fixture-only','TESTING':True}))
        client=app.app.test_client()
        with client.session_transaction() as sess:
            sess['csrf']='test-csrf';sess['sid']='a'*43
        def serve(route):
            url=urlsplit(route.request.url)
            if url.hostname!='example.org':
                route.abort();return
            if route.request.method not in ('GET','HEAD'):
                raise AssertionError('Browser QA must not send mutations')
            response=client.open(url.path+('?' + url.query if url.query else ''),method=route.request.method,base_url=ORIGIN)
            route.fulfill(status=response.status_code,headers={k:v for k,v in response.headers.items() if k.lower() not in ('set-cookie','content-length')},body=response.get_data())
        with sync_playwright() as pw:
            browser=pw.chromium.launch(headless=True)
            for width,height,lang in ((1440,900,'en'),(390,844,'th')):
                with client.session_transaction() as sess: sess['lang']=lang
                page=browser.new_page(viewport={'width':width,'height':height})
                page.route('**/*',serve)
                errors=[]
                page.on('pageerror',lambda error:errors.append(str(error)))
                response=page.goto(ORIGIN+'/manager/?page=dashboard')
                assert response.status==200
                assert page.locator('.usage-kpi').count()==5
                assert page.locator('.usage-kpi strong').all_inner_texts()==['2','17','32','1.000','3.000']
                assert page.locator('#cores').count()==0
                assert page.locator('.usage-protocol').count()==2
                assert page.get_by_role('link',name='Statistics',exact=True).count()==2
                page.get_by_role('link',name='Statistics',exact=True).first.click()
                assert 'page=detail' in page.url
                page.goto(ORIGIN+'/manager/?page=monitor')
                assert page.locator('#cores').count()==1
                assert page.locator('.usage-kpi').count()==0
                page.goto(ORIGIN+'/manager/?page=dashboard')
                assert page.locator('aside h4').count()==4
                assert all(page.locator('aside h4').nth(i).is_visible() for i in range(4))
                assert float(page.locator('aside h4').first.evaluate("e=>getComputedStyle(e).fontSize").removesuffix('px'))>=14
                links=[link.get_attribute('href') for link in page.locator('aside a').all()]
                for link in links:
                    page.locator('aside a[href="'+link+'"]').click()
                    page.wait_for_url(ORIGIN+link)
                    assert page.locator('aside a[aria-current=page]').get_attribute('href')==link,link
                    assert page.locator('main h1').is_visible(),link
                    visible=page.locator('body').inner_text()
                    import re
                    assert not re.search(r'\bOME\b|OvenMediaEngine|OvenPlayer',visible,re.I),(link,'legacy visible engine branding')
                    assert 'PiStream' in visible,link
                    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth + 2'),(width,link,'horizontal document overflow')
                page.locator('aside a[href="/manager/?page=engine-control"]').click()
                assert page.locator('.stop-disclosure').count()==2
                first=page.locator('.stop-disclosure').first
                assert not first.locator('form').is_visible()
                first.locator('summary').click()
                assert first.locator('form').is_visible()
                first.locator('input[name=confirm_name]').fill('live01')
                first.locator('input[name=password]').fill('fixture-password')
                first.locator('input[name=confirm]').check()
                assert first.locator('button.danger').is_visible()
                assert first.locator('button.danger').is_enabled()
                assert first.locator('form').evaluate('e=>e.checkValidity()')
                assert not errors,errors
                print(f'PASS Chromium {width}x{height} {lang}: {len(links)} menu clicks, headings, active links, overflow, engine form')
                page.close()
            browser.close()

if __name__=='__main__': main()
