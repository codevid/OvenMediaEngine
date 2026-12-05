import unittest
from unittest.mock import patch
from pathlib import Path
import tempfile
from werkzeug.security import generate_password_hash
import app
import control

class SecurityTests(unittest.TestCase):
    def test_bounds(self):
        for bad in ('nan','inf','0','11','3.5'):
            with self.assertRaises(ValueError):
                app.validate({'segment':bad,'chunk':'0.5','count':'3'})
            with self.assertRaises(ValueError):
                control.validated({'segment':bad,'chunk':'0.5','count':'3'})
    def test_good(self):
        self.assertEqual(app.validate({'segment':'3','chunk':'0.5','count':'3'}),{'segment':3,'chunk':0.5,'count':3})
    def test_xml_entity(self):
        with self.assertRaises(ValueError):
            control.parse(b'<!DOCTYPE Server [<!ENTITY x "test">]><Server version="8"/>')
    def test_schema(self):
        with self.assertRaises(ValueError):
            control.parse(b'<Server version="7"/>')
    def test_auth_and_csrf(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            (p/'password.hash').write_text(generate_password_hash('test-only-password'))
            (p/'origin').write_text('https://example.org')
            with patch.object(app,'ETC',p), patch.object(app,'AUTHDB',p/'sessions.sqlite3'), patch.dict(app.app.config,{'SECRET_KEY':b'test-key-only'}):
                client=app.app.test_client()
                base='https://example.org'
                self.assertEqual(client.get('/manager/',base_url=base).status_code,303)
                self.assertEqual(client.get('/manager/metrics',base_url=base).status_code,401)
                self.assertEqual(client.post('/manager/login',base_url=base).status_code,403)
                login_page=client.get('/manager/login',base_url=base)
                self.assertEqual(login_page.status_code,200)
                self.assertEqual(login_page.headers['Referrer-Policy'],'same-origin')
                with client.session_transaction() as sess: csrf=sess['csrf']
                data={'csrf':csrf,'username':'admin','password':'test-only-password'}
                self.assertEqual(client.get('/manager/login',base_url=base).status_code,200)
                self.assertEqual(client.post('/manager/login',base_url=base,headers={'Origin':'null'},data=data).status_code,403)
                self.assertEqual(client.post('/manager/login',base_url=base,data=data).status_code,403)
                self.assertEqual(client.post('/manager/login',base_url=base,headers={'Origin':'https://evil.example'},data=data).status_code,403)
                response=client.post('/manager/login',base_url=base,headers={'Origin':base},data=data)
                self.assertEqual(response.status_code,303)
                self.assertIn('HttpOnly',response.headers['Set-Cookie'])
                self.assertIn('Secure',response.headers['Set-Cookie'])
                with client.session_transaction() as sess: csrf=sess['csrf']
                self.assertEqual(client.post('/manager/draft',base_url=base,headers={'Origin':base},data={'csrf':'wrong'}).status_code,403)
                self.assertEqual(client.post('/manager/logout',base_url=base,headers={'Origin':base},data={'csrf':csrf}).status_code,303)
                self.assertEqual(client.get('/manager/metrics',base_url=base).status_code,401)
    def test_totp(self):
        self.assertEqual(app.totp_match('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ','287082',59),1)
        self.assertIsNone(app.totp_match('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ','not-a-code',59))
    def test_stream_paths(self):
        self.assertEqual(app.stream_path('default','app','test'),'/v1/vhosts/default/apps/app/streams/test')
        for bad in ('../other','..','a/b','a?b','a%2fb','https://example.org'):
            with self.assertRaises(ValueError):
                app.stream_path('default','app',bad)
    def test_stream_stats_filter(self):
        with patch.object(app,'api_get',side_effect=[['default'],['app'],['test'],{'name':'test','sourceUrl':'rtsp://secret'}, {'totalConnections':3,'connections':{'webrtc':2,'unknown':8},'secret':'hidden'}]):
            info,stats=app.stream_details('default','app','test')
            self.assertEqual(info,{'name':'test'})
            self.assertEqual(stats,{'totalConnections':3,'connections':{'webrtc':2}})
    def test_media_profile(self):
        from xml.etree import ElementTree as ET
        root=ET.fromstring(app.media_profile('balanced',30))
        self.assertEqual(root.findtext('OutputStreamName'),'${OriginStreamName}_balanced')
        self.assertEqual(len(root.findall('Encodes/Video')),2)
        names={n.text for n in root.findall('Encodes/*/Name')}
        for rendition in root.findall('Playlist/Rendition'):
            self.assertIn(rendition.findtext('Video'),names)
            self.assertIn(rendition.findtext('Audio'),names)
        for preset,fps in [('invalid',30),('mobile',999),('../x',25)]:
            with self.assertRaises(ValueError): app.media_profile(preset,fps)
    def test_expert_plan(self):
        form={'segment':'3','chunk':'0.5','count':'3'}
        sha='a'*64
        self.assertEqual(app.expert_plan(form,{'sha256':sha}),{'segment':3,'chunk':0.5,'count':3,'sha256':sha})
        for bad in ('','../etc/passwd','g'*64,123):
            with self.assertRaises(ValueError):
                app.expert_plan(form,{'sha256':bad})
        with self.assertRaises(ValueError):
            app.expert_plan(dict(form,chunk='nan'),{'sha256':sha})
    def test_private_ai_config(self):
        import json
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            cfg={'host':'192.168.1.20','port':11434,'model':'qwen3:8b','mode':'ollama'}
            with patch.object(app,'ETC',p):
                (p/'local-ai.json').write_text(json.dumps(cfg))
                self.assertEqual(app.ai_config(),('192.168.1.20',11434,'qwen3:8b','ollama'))
                for host in ('8.8.8.8','169.254.169.254','example.org','::1'):
                    (p/'local-ai.json').write_text(json.dumps(dict(cfg,host=host)))
                    with self.assertRaises(ValueError): app.ai_config()
    def test_report_bounds(self):
        for days in (0,2,91,-1):
            with self.assertRaises(ValueError): app.report_rows(days)
    def test_record_policy(self):
        with patch.object(app,'operations_policy',return_value={'enabled':True,'host':'default','application':'app','recording':True}):
            self.assertTrue(app.allowed_operation('default','app','recording'))
            self.assertFalse(app.allowed_operation('default','other','recording'))
            self.assertFalse(app.allowed_operation('default','app','push'))
        with patch.object(app,'operations_policy',return_value={}):
            self.assertFalse(app.allowed_operation('default','app','recording'))
    def test_record_filter(self):
        rid='omx-'+'a'*32
        self.assertEqual(app.recording_rows([{'id':rid,'stream':{'name':'live'},'state':'recording','filePath':'secret'},{'id':'external'}]),[{'id':rid,'stream':'live','state':'recording'}])
        self.assertEqual(app.recording_rows({'id':rid}),[])
    def test_brand_validation(self):
        self.assertEqual(app.validate_brand({'name':'  Omnix  ','subtitle':'ระบบสตรีมมิง'}),{'name':'Omnix','subtitle':'ระบบสตรีมมิง'})
        for name in ('','x'*61,'bad\nname'):
            with self.assertRaises(ValueError): app.validate_brand({'name':name,'subtitle':'Test'})
    def test_audit_database(self):
        with tempfile.TemporaryDirectory() as d:
            with patch.object(app,'AUTHDB',Path(d)/'audit.sqlite3'):
                app.audit('branding_updated')
                app.audit('invalid event')
                self.assertEqual([r['event'] for r in app.audit_rows()],['branding_updated'])
    def test_rc11_role_permissions(self):
        for role in ('owner','admin','operator','viewer'):
            self.assertTrue(app.page_allowed(role,'dashboard'))
            self.assertTrue(app.route_allowed(role,'/manager/logout'))
        for role in ('admin','operator','viewer'):
            self.assertFalse(app.route_allowed(role,'/manager/users'))
            self.assertFalse(app.page_allowed(role,'users'))
        self.assertFalse(app.route_allowed('viewer','/manager/record-action'))
        self.assertFalse(app.route_allowed('operator','/manager/draft'))
        self.assertTrue(app.route_allowed('operator','/manager/record-action'))
        self.assertFalse(app.route_allowed('unknown','/manager/'))
    def test_rc11_account_validation(self):
        app.valid_account('operator01','a'*16,'operator')
        for username,password,role in [('admin','a'*16,'viewer'),('test','a'*16,'owner'),('../bad','a'*16,'viewer'),('test','short','admin')]:
            with self.assertRaises(ValueError): app.valid_account(username,password,role)
    def test_rc12_playback_urls(self):
        self.assertEqual(app.playback_urls('https://example.org','app','live'),{'llhls':'https://example.org:3334/app/live/llhls.m3u8','webrtc':'wss://example.org:3334/app/live'})
        for origin in ('http://example.org','https://example.org/path','https://evil.example;'):
            with self.assertRaises(ValueError): app.playback_urls(origin,'app','live')
        with self.assertRaises(ValueError): app.playback_urls('https://example.org','app','../live')
    def test_rc12_inventory(self):
        with patch.object(app,'api_get',side_effect=[['default'],['app'],['s'+str(i) for i in range(20)]]):
            self.assertEqual(len(app.playback_inventory('default','app','https://example.org')),20)
    def test_rc12_player_permissions(self):
        for role in ('owner','admin','operator','viewer'):
            self.assertTrue(app.route_allowed(role,'/manager/player/control.js'))
        self.assertFalse(app.route_allowed('unknown','/manager/player/control.js'))
    def test_rc14_png(self):
        import struct,zlib
        def chunk(tag,data):
            return struct.pack('>I',len(data))+tag+data+struct.pack('>I',zlib.crc32(tag+data)&0xffffffff)
        raw=bytes.fromhex('89504e470d0a1a0a')+chunk(b'IHDR',struct.pack('>IIBBBBB',1,1,8,2,0,0,0))+chunk(b'IDAT',zlib.compress(bytes([0,255,0,0])))+chunk(b'IEND',b'')
        self.assertEqual(app.validate_png(raw,'logo'),raw)
        for bad in (raw+b'extra',raw[:-1],b'<svg/>',raw[:30]+bytes([0])+raw[31:]):
            with self.assertRaises(ValueError): app.validate_png(bad,'logo')
    def test_rc14_account_permissions(self):
        for role in ('owner','admin','operator','viewer'):
            self.assertTrue(app.page_allowed(role,'account'))
            self.assertTrue(app.route_allowed(role,'/manager/revoke-sessions'))
        for role in ('admin','operator','viewer'):
            self.assertFalse(app.route_allowed(role,'/manager/brand-upload'))
    def test_rc16_mfa_replay(self):
        with tempfile.TemporaryDirectory() as d, patch.object(app,'AUTHDB',Path(d)/'auth.sqlite3'):
            secret='GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'
            recovery='a'*32
            with app.db() as c:
                app.mfa_tables(c)
                c.execute('INSERT INTO user_mfa VALUES (?,?,?)',('viewer01',secret,0))
                c.execute('INSERT INTO recovery_codes VALUES (?,?)',('viewer01',app.digest_session(recovery)))
                with patch.object(app,'totp_match',return_value=1):
                    self.assertTrue(app.consume_user_mfa(c,'viewer01',secret,0,'287082'))
                    self.assertFalse(app.consume_user_mfa(c,'viewer01',secret,0,'287082'))
                self.assertFalse(app.consume_user_mfa(c,'other',secret,1,recovery))
                self.assertTrue(app.consume_user_mfa(c,'viewer01',secret,1,recovery))
                self.assertFalse(app.consume_user_mfa(c,'viewer01',secret,1,recovery))
    def test_rc16_login_mfa_required(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            ph=generate_password_hash('test-only-password')
            (p/'password.hash').write_text(ph)
            (p/'origin').write_text('https://example.org')
            with patch.object(app,'ETC',p),patch.object(app,'AUTHDB',p/'auth.sqlite3'),patch.dict(app.app.config,{'SECRET_KEY':b'test-key-only'}):
                with app.db() as c:
                    app.account_tables(c);app.mfa_tables(c)
                    c.execute('INSERT INTO accounts VALUES (?,?,?,?,?)',('viewer01',ph,'viewer',1,1))
                    c.execute('INSERT INTO user_mfa VALUES (?,?,?)',('viewer01','GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',0))
                    c.execute('INSERT INTO recovery_codes VALUES (?,?)',('viewer01',app.digest_session('b'*32)))
                client=app.app.test_client()
                base='https://example.org'
                self.assertEqual(client.get('/manager/login',base_url=base).status_code,200)
                with client.session_transaction() as sess: csrf=sess['csrf']
                data={'username':'viewer01','password':'test-only-password','csrf':csrf}
                self.assertEqual(client.post('/manager/login',base_url=base,headers={'Origin':base},data=data).status_code,401)
                self.assertEqual(client.post('/manager/login',base_url=base,headers={'Origin':base},data=dict(data,otp='b'*32)).status_code,303)
                with client.session_transaction() as sess: csrf=sess['csrf']
                self.assertEqual(client.post('/manager/logout',base_url=base,headers={'Origin':base},data={'csrf':csrf}).status_code,303)
                client.get('/manager/login',base_url=base)
                with client.session_transaction() as sess: csrf=sess['csrf']
                self.assertEqual(client.post('/manager/login',base_url=base,headers={'Origin':base},data=dict(data,csrf=csrf,otp='b'*32)).status_code,401)
    def test_rc16_session_permissions(self):
        for role in ('owner','admin','operator','viewer'):
            self.assertTrue(app.route_allowed(role,'/manager/mfa'))
            self.assertTrue(app.route_allowed(role,'/manager/session-revoke'))
        self.assertFalse(app.route_allowed('unknown','/manager/mfa'))
    def test_rc16_owner_web_mfa(self):
        import re
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            (p/'password.hash').write_text(generate_password_hash('test-only-password'))
            (p/'origin').write_text('https://example.org')
            with patch.object(app,'ETC',p),patch.object(app,'AUTHDB',p/'auth.sqlite3'),patch.dict(app.app.config,{'SECRET_KEY':b'test-key-only'}):
                client=app.app.test_client()
                base='https://example.org'
                def login(otp=''):
                    client.get('/manager/login',base_url=base)
                    with client.session_transaction() as sess: csrf=sess['csrf']
                    return client.post('/manager/login',base_url=base,headers={'Origin':base},data={'username':'admin','password':'test-only-password','csrf':csrf,'otp':otp})
                def action(name,otp=''):
                    with client.session_transaction() as sess: csrf=sess['csrf']
                    return client.post('/manager/mfa',base_url=base,headers={'Origin':base},data={'action':name,'password':'test-only-password','csrf':csrf,'otp':otp})
                self.assertEqual(login().status_code,303)
                self.assertIn(b'Enroll MFA',client.get('/manager/?page=account',base_url=base).data)
                self.assertEqual(client.get('/manager/mfa-qr',base_url=base).status_code,404)
                self.assertEqual(action('begin').status_code,200)
                qr=client.get('/manager/mfa-qr',base_url=base)
                self.assertEqual(qr.status_code,200)
                self.assertEqual(qr.mimetype,'image/png')
                self.assertTrue(qr.data.startswith(bytes.fromhex('89504e470d0a1a0a')))
                self.assertEqual(qr.headers['Cache-Control'],'no-store')
                self.assertEqual(client.get('/manager/mfa-qr',base_url=base,headers={'Sec-Fetch-Site':'cross-site'}).status_code,403)
                other=app.app.test_client()
                self.assertEqual(other.get('/manager/mfa-qr',base_url=base).status_code,401)
                other.get('/manager/login',base_url=base)
                with other.session_transaction() as sess: other_csrf=sess['csrf']
                self.assertEqual(other.post('/manager/login',base_url=base,headers={'Origin':base},data={'username':'admin','password':'test-only-password','csrf':other_csrf}).status_code,303)
                self.assertEqual(other.get('/manager/mfa-qr',base_url=base).status_code,404)
                with patch.object(app,'totp_match',return_value=123):
                    response=action('confirm','123456')
                self.assertEqual(response.status_code,200)
                codes=re.findall(r'[a-f0-9]{32}',response.get_data(as_text=True))
                self.assertEqual(len(codes),8)
                self.assertEqual(client.get('/manager/mfa-qr',base_url=base).status_code,401)
                self.assertEqual(client.get('/manager/metrics',base_url=base).status_code,401)
                self.assertEqual(login().status_code,401)
                self.assertEqual(login(codes[0]).status_code,303)
                self.assertEqual(action('disable',codes[1]).status_code,303)
                self.assertEqual(login().status_code,303)
                (p/'totp.secret').write_text('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ')
                self.assertEqual(action('begin').status_code,409)
    def test_rc16_mfa_transaction_initialization(self):
        with tempfile.TemporaryDirectory() as d, patch.object(app,'AUTHDB',Path(d)/'auth.sqlite3'):
            with app.db() as c:
                app.account_tables(c)
                app.mfa_tables(c)
                self.assertFalse(c.in_transaction)
                c.execute('BEGIN IMMEDIATE')
                self.assertEqual(app.owner_revision(c),0)
                c.execute('INSERT INTO owner_revision VALUES (1,1)')
            with app.db() as c:
                app.mfa_tables(c)
                self.assertFalse(c.in_transaction)
                c.execute('BEGIN IMMEDIATE')
                self.assertEqual(app.owner_revision(c),1)
    def test_rc16_malformed_totp_secret(self):
        self.assertIsNone(app.totp_match('invalid!','123456',59))
    def test_rc16_qr_payload(self):
        from urllib.parse import urlsplit,parse_qs,unquote
        secret='A'*32
        uri=urlsplit(app.mfa_uri('admin',secret))
        self.assertEqual(uri.scheme,'otpauth')
        self.assertEqual(uri.netloc,'totp')
        self.assertEqual(unquote(uri.path),'/Omnix GoStream:admin')
        self.assertEqual(parse_qs(uri.query),{'secret':[secret],'issuer':['Omnix GoStream'],'algorithm':['SHA1'],'digits':['6'],'period':['30']})
        for username,key in (('../admin',secret),('admin','invalid!')):
            with self.assertRaises(ValueError): app.mfa_uri(username,key)
        from PIL import Image
        import io
        with Image.open(io.BytesIO(app.mfa_png('admin',secret))) as im:
            self.assertEqual(im.format,'PNG')
            self.assertEqual(im.width,im.height)
            im.verify()
    def test_rc18_recording_ranges(self):
        for value,want in (('',(0,99,False)),('bytes=0-9',(0,9,True)),('bytes=90-999',(90,99,True)),('bytes=-10',(90,99,True)),('bytes=50-', (50,99,True))):
            self.assertEqual(app.recording_range(value,100),want)
        for value in ('bytes=100-','bytes=10-9','bytes=-0','bytes=0-1,5-9','items=0-9','bytes=-'):
            with self.assertRaises(ValueError): app.recording_range(value,100)
    def test_rc18_recording_media_response(self):
        import io
        with app.app.test_request_context('/manager/recording-media?name=test.mp4',headers={'Range':'bytes=2-5'}):
            with patch.object(app,'open_recording',return_value=(io.BytesIO(b'0123456789'),10)):
                response=app.recording_media()
                self.assertEqual(response.status_code,206)
                self.assertEqual(response.headers['Content-Range'],'bytes 2-5/10')
                self.assertEqual(response.get_data(),b'2345')
                response.close()
        with app.app.test_request_context('/manager/recording-media?name=test.mp4',headers={'Range':'bytes=99-'}):
            with patch.object(app,'open_recording',return_value=(io.BytesIO(b'0123456789'),10)):
                response=app.recording_media()
                self.assertEqual(response.status_code,416)
                self.assertEqual(response.headers['Content-Range'],'bytes */10')
    def test_rc18_recording_permissions(self):
        for role in ('viewer','operator','unknown'):
            self.assertFalse(app.route_allowed(role,'/manager/recording-media'))
            self.assertFalse(app.route_allowed(role,'/manager/recording-play'))
        for role in ('owner','admin'):
            self.assertTrue(app.route_allowed(role,'/manager/recording-media'))
            self.assertTrue(app.route_allowed(role,'/manager/recording-play'))
        for name in ('../secret.mp4','/etc/passwd','test.mp4/other','test.html'):
            self.assertFalse(app.library_name(name))
        self.assertTrue(app.library_name('test-01.mp4'))
    def test_rc19_sqlite_backup(self):
        import maintenance,sqlite3
        with tempfile.TemporaryDirectory() as d:
            src=Path(d)/'source.db';dst=Path(d)/'backup.db'
            with sqlite3.connect(src) as c:
                c.execute('CREATE TABLE sessions (id INTEGER PRIMARY KEY)')
                c.execute('INSERT INTO sessions VALUES (1)')
            maintenance.copy_db(src,dst,('sessions',))
            maintenance.check_db(dst,('sessions',))
            self.assertEqual(dst.stat().st_mode & 0o777,0o600)
            self.assertEqual(len(maintenance.sha256(dst)),64)
            with sqlite3.connect(dst) as c:
                self.assertEqual(c.execute('SELECT id FROM sessions').fetchall(),[(1,)])
            with self.assertRaises(ValueError): maintenance.check_db(dst,('nonexistent',))
    def test_rc19_backup_corruption(self):
        import maintenance,sqlite3
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'broken.db';p.write_bytes(b'not a database')
            with self.assertRaises(sqlite3.DatabaseError): maintenance.check_db(p,('sessions',))
    def test_v1_engine_stop_policy(self):
        from flask import g
        from werkzeug.exceptions import Forbidden,BadRequest
        from unittest.mock import Mock
        config={'enabled':True,'host':'default','application':'app','terminate':True,'termination_streams':['live01']}
        with patch.object(app,'operations_policy',return_value=config),patch.object(app,'camera_sources',return_value={}),patch.object(app,'delete_stream_request') as delete:
            for role in ('admin','operator','viewer'):
                self.assertFalse(app.route_allowed(role,'/manager/engine-stop'))
                with app.app.test_request_context('/manager/engine-stop',method='POST'):
                    g.role=role
                    with self.assertRaises(Forbidden): app.engine_stop()
            with app.app.test_request_context('/manager/engine-stop',method='POST',data={'stream':'other','confirm_name':'other','confirm':'yes'}):
                g.role='owner'
                with self.assertRaises(Forbidden): app.engine_stop()
            with app.app.test_request_context('/manager/engine-stop',method='POST',data={'stream':'live01','confirm_name':'wrong','confirm':'yes'}):
                g.role='owner'
                with self.assertRaises(BadRequest): app.engine_stop()
            delete.assert_not_called()
    def test_v1_engine_stop_approved(self):
        from flask import g
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            (p/'password.hash').write_text(generate_password_hash('test-only-password'))
            config={'enabled':True,'host':'default','application':'app','terminate':True,'termination_streams':['live01']}
            with patch.object(app,'ETC',p),patch.object(app,'AUTHDB',p/'auth.sqlite3'),patch.object(app,'operations_policy',return_value=config),patch.object(app,'camera_sources',return_value={}),patch.object(app,'api_get',return_value=['live01']),patch.object(app,'delete_stream_request',return_value=True) as delete:
                with app.app.test_request_context('/manager/engine-stop',method='POST',data={'stream':'live01','confirm_name':'live01','confirm':'yes','password':'test-only-password'}):
                    g.role='owner';g.username='admin'
                    self.assertEqual(app.engine_stop()[1],200)
                    delete.assert_called_once_with('default','app','live01')
    def test_v1_inventory_hierarchy(self):
        with patch.object(app,'api_get',return_value=['default']):
            self.assertIsInstance(app.api_inventory('missing','app'),str)
        with patch.object(app,'api_get',side_effect=[['default'],['app']]):
            self.assertIsInstance(app.api_inventory('default','missing'),str)
    def test_v1_all_pages_and_links(self):
        from flask import g
        from html.parser import HTMLParser
        from urllib.parse import urlsplit,parse_qs
        class Links(HTMLParser):
            def __init__(self):
                super().__init__();self.links=[]
            def handle_starttag(self,tag,attrs):
                attrs=dict(attrs)
                if tag=='form':
                    self.links.append((attrs.get('action',''),attrs.get('method','get').upper()))
                elif tag in ('a','img','script','link'):
                    self.links.append((attrs.get('href',attrs.get('src','')),'GET'))
        pages={k for items in app.PAGES.values() for k,_ in items}
        adapter=app.app.url_map.bind('example.org')
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            (p/'origin').write_text('https://example.org')
            with patch.object(app,'ETC',p),patch.object(app,'BASE',p),patch.object(app,'AUTHDB',p/'auth.sqlite3'),patch.object(app,'ANALYTICS',p/'metrics.sqlite3'),patch.object(app,'LIBRARY',p/'published-recordings'),patch.object(app,'api_get',return_value=[]),patch.object(app,'cert_status',return_value={}),patch.object(app,'player_ready',return_value=False),patch.dict(app.app.config,{'SECRET_KEY':b'test-key-only','TESTING':True}):
                for role in app.ROLES:
                    def fake_auth():
                        g.username='admin' if role=='owner' else 'testuser'
                        g.role=role
                        return True
                    with patch.object(app,'authenticated',side_effect=fake_auth):
                        client=app.app.test_client()
                        with client.session_transaction() as sess:
                            sess['csrf']='test-csrf';sess['sid']='a'*43
                        for lang in ('en','th'):
                            with client.session_transaction() as sess: sess['lang']=lang
                            for page in sorted(pages):
                                with self.subTest(role=role,lang=lang,page=page):
                                    response=client.get('/manager/?page='+page,base_url='https://example.org')
                                    if not app.page_allowed(role,page):
                                        self.assertEqual(response.status_code,403);continue
                                    self.assertEqual(response.status_code,200)
                                    parser=Links();parser.feed(response.get_data(as_text=True))
                                    for link,method in parser.links:
                                        if not link.startswith('/manager/'): continue
                                        url=urlsplit(link)
                                        adapter.match(url.path,method=method)
                                        if url.path=='/manager/':
                                            target=parse_qs(url.query).get('page',['dashboard'])[0]
                                            self.assertIn(target,pages)
                                            self.assertTrue(app.page_allowed(role,target),(role,page,link))
                                        elif not url.path.startswith('/manager/brand/'):
                                            self.assertTrue(app.route_allowed(role,url.path),(role,page,link))
    def test_v1_telemetry_schema(self):
        import sqlite3,time
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            with sqlite3.connect(p/'metrics.db') as c:
                c.execute('CREATE TABLE samples(ts INTEGER)')
                c.execute('INSERT INTO samples VALUES (?)',(int(time.time()),))
            with patch.object(app,'BASE',p),patch.object(app,'ETC',p),patch.object(app,'AUTHDB',p/'auth.db'),patch.object(app,'ANALYTICS',p/'metrics.db'),patch.object(app,'api_get',return_value=[]),patch.object(app,'cert_status',return_value={}),patch.object(app,'player_ready',return_value=False):
                rows=app.readiness_checks()
                self.assertEqual(next(r['status'] for r in rows if r['name']=='Telemetry freshness'),'PASS')
    def test_production_terminate_all_policy(self):
        config={'enabled':True,'host':'default','application':'app','terminate':True,'terminate_all':True}
        with patch.object(app,'operations_policy',return_value=config),patch.object(app,'api_get',return_value=['live01','live02']),patch.object(app,'camera_sources',return_value={}):
            rows,_=app.engine_control_rows()
            self.assertEqual([r['can_stop'] for r in rows],[True,True])
        config['terminate']=False
        with patch.object(app,'operations_policy',return_value=config),patch.object(app,'api_get',return_value=['live01','live02']),patch.object(app,'camera_sources',return_value={}):
            rows,_=app.engine_control_rows()
            self.assertEqual([r['can_stop'] for r in rows],[False,False])
    def test_v1_policy_errors_fail_closed(self):
        import json
        with tempfile.TemporaryDirectory() as d, patch.object(app,'ETC',Path(d)):
            p=Path(d)/'operations.json'
            for invalid in ('{"enabled":true,}', '[]', '{"enabled":"true"}', '{"enabled":true,"host":"../x","application":"app"}'):
                p.write_text(invalid)
                self.assertEqual(app.operations_policy(),{})
                self.assertFalse(app.allowed_operation('default','app','terminate'))
                self.assertNotEqual(app.load_operations_policy()[1],'Enabled')
            p.write_text(json.dumps({'enabled':True,'host':'default','application':'app','terminate':True,'terminate_all':True}))
            self.assertEqual(app.load_operations_policy()[1],'Enabled')
            self.assertTrue(app.allowed_operation('default','app','terminate'))
    def test_v1_policy_disabled_inventory(self):
        cfg={'enabled':False,'host':'default','application':'app','terminate':True,'terminate_all':True}
        with patch.object(app,'operations_policy',return_value=cfg),patch.object(app,'api_get',return_value=['live01']):
            rows,status=app.engine_control_rows()
            self.assertFalse(rows[0]['can_stop'])
            self.assertIn('Read-only',status)
    def test_usage_dashboard_real_counters(self):
        cfg={'host':'default','application':'app'}
        stat={'totalConnections':17,'maxTotalConnections':32,'totalBytesIn':1000000000,'totalBytesOut':3000000000,'connections':{'webrtc':10,'llhls':7},'createdTime':'2026-12-05T00:00:00+00:00','sourceUrl':'secret'}
        with patch.object(app,'operations_policy',return_value=cfg),patch.object(app,'api_get',side_effect=[['live01','live02'],stat]) as api:
            data=app.usage_dashboard()
            self.assertEqual(data['status'],'Available')
            self.assertEqual(data['stream_count'],2)
            self.assertEqual(data['counters']['totalConnections'],17)
            self.assertEqual(data['protocols'][0]['count'],10)
            self.assertNotIn('secret',str(data))
            self.assertEqual([c.args[0] for c in api.call_args_list],['/v1/vhosts/default/apps/app/streams','/v1/stats/current/vhosts/default/apps/app'])
    def test_usage_dashboard_unavailable_not_zero(self):
        with patch.object(app,'operations_policy',return_value={}),patch.object(app,'api_get',return_value='API unavailable'):
            data=app.usage_dashboard()
            self.assertEqual(data['status'],'Unavailable')
            self.assertIsNone(data['stream_count'])
            self.assertTrue(all(v is None for v in data['counters'].values()))
        with patch.object(app,'operations_policy',return_value={}),patch.object(app,'api_get',side_effect=[[],{'totalConnections':0,'maxTotalConnections':True,'totalBytesIn':-1,'totalBytesOut':0}]):
            data=app.usage_dashboard()
            self.assertEqual(data['stream_count'],0)
            self.assertEqual(data['counters']['totalConnections'],0)
            self.assertIsNone(data['counters']['maxTotalConnections'])
            self.assertEqual(data['status'],'Partial data')
    def test_usage_dashboard_inventory_limit(self):
        with patch.object(app,'operations_policy',return_value={}),patch.object(app,'api_get',side_effect=[['s'+str(n) for n in range(60)],{}]):
            data=app.usage_dashboard()
            self.assertEqual(data['stream_count'],60)
            self.assertEqual(len(data['streams']),50)
            self.assertEqual(data['omitted'],10)
if __name__=='__main__': unittest.main()
