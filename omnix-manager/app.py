import os, json, secrets, time, shutil, re, base64, http.client
from pathlib import Path
from flask import Flask, request, abort, render_template_string, Response, jsonify, redirect, session, g, has_request_context, send_file
from urllib.parse import quote, urlsplit, urlencode
import fcntl
from xml.etree import ElementTree as ET
import datetime, ssl, sqlite3, hashlib, hmac, struct, logging, csv, io, ipaddress
from werkzeug.security import check_password_hash, generate_password_hash

VERSION='1.0.0'
app = Flask(__name__, static_folder=None)
app.config['MAX_CONTENT_LENGTH'] = 16384
BASE = Path('/var/lib/omnix-gostream')
ETC = Path('/etc/omnix-gostream')
AUTHDB=BASE/'auth'/'sessions.sqlite3'
app.config.update(SESSION_COOKIE_NAME='gostream_session',SESSION_COOKIE_SECURE=True,SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Strict',SESSION_COOKIE_PATH='/manager/',PERMANENT_SESSION_LIFETIME=datetime.timedelta(hours=8))
# Existing installations must run the RC19 updater before starting this app.
def configure_secret():
    app.secret_key=(ETC/'session.key').read_bytes()
def db():
    conn=sqlite3.connect(str(AUTHDB),timeout=5)
    conn.execute('CREATE TABLE IF NOT EXISTS sessions (digest TEXT PRIMARY KEY, expires INTEGER NOT NULL)')
    conn.execute('CREATE TABLE IF NOT EXISTS mfa_used (step INTEGER PRIMARY KEY)')
    conn.execute('CREATE TABLE IF NOT EXISTS attempts (at INTEGER NOT NULL)')
    return conn
def account_tables(c):
    c.execute('CREATE TABLE IF NOT EXISTS accounts (username TEXT PRIMARY KEY,password TEXT NOT NULL,role TEXT NOT NULL,enabled INTEGER NOT NULL,revision INTEGER NOT NULL DEFAULT 1)')
    c.execute('CREATE TABLE IF NOT EXISTS session_accounts (digest TEXT PRIMARY KEY,username TEXT NOT NULL,revision INTEGER NOT NULL)')
ROLES=('owner','admin','operator','viewer')
VIEW_PAGES=set('account dashboard monitor engine history hosts apps streams detail player multiview capacity'.split())
OP_PAGES=VIEW_PAGES|set('profiles abr recording ai'.split())
ADMIN_PAGES=OP_PAGES|set('llhls webrtc rtsp srt targets network protocols xml expert origin security ssl backups settings audit library readiness engine-control'.split())
def page_allowed(role,page):
    return role=='owner' or page in {'admin':ADMIN_PAGES,'operator':OP_PAGES,'viewer':VIEW_PAGES}.get(role,set())
def route_allowed(role,path):
    common={'/manager/','/manager/metrics','/manager/ui.js','/manager/report.csv','/manager/player/ovenplayer.js','/manager/player/hls.js','/manager/player/control.js','/manager/logout','/manager/language','/manager/password','/manager/revoke-sessions','/manager/mfa','/manager/mfa-qr','/manager/session-revoke'}
    op=common|{'/manager/media-profile','/manager/record-action','/manager/ai/analyze'}
    admin=op|{'/manager/expert-plan','/manager/draft','/manager/audit.csv','/manager/push-action','/manager/camera-start','/manager/recording-download','/manager/recording-play','/manager/recording-media'}
    return role=='owner' or path in {'admin':admin,'operator':op,'viewer':common}.get(role,set())
def mfa_tables(c):
    c.execute('CREATE TABLE IF NOT EXISTS owner_revision (id INTEGER PRIMARY KEY CHECK(id=1),revision INTEGER NOT NULL)')
    # Schema initialization must not open a write transaction before BEGIN IMMEDIATE.
    c.execute('CREATE TABLE IF NOT EXISTS user_mfa (username TEXT PRIMARY KEY,secret TEXT NOT NULL,last_step INTEGER NOT NULL)')
    c.execute('CREATE TABLE IF NOT EXISTS mfa_pending (username TEXT PRIMARY KEY,secret TEXT NOT NULL,expires INTEGER NOT NULL,session_digest TEXT NOT NULL,revision INTEGER NOT NULL)')
    c.execute('CREATE TABLE IF NOT EXISTS recovery_codes (username TEXT NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(username,digest))')

def owner_revision(c):
    row=c.execute('SELECT revision FROM owner_revision WHERE id=1').fetchone()
    return row[0] if row else 0

def revoke_account(c,username):
    c.execute('DELETE FROM sessions WHERE digest IN (SELECT digest FROM session_accounts WHERE username=?)',(username,))
    c.execute('DELETE FROM session_accounts WHERE username=?',(username,))

def consume_user_mfa(c,username,secret,last_step,code):
    if not isinstance(code,str) or len(code)>32: return False
    step=totp_match(secret,code)
    if step is not None and step>last_step:
        return c.execute('UPDATE user_mfa SET last_step=? WHERE username=? AND secret=? AND last_step<?',(step,username,secret,step)).rowcount==1
    if re.fullmatch(r'[a-f0-9]{32}',code):
        return c.execute('DELETE FROM recovery_codes WHERE username=? AND digest=?',(username,digest_session(code))).rowcount==1
    return False

def account_security():
    with db() as c:
        account_tables(c);mfa_tables(c)
        enabled=c.execute('SELECT 1 FROM user_mfa WHERE username=?',(g.username,)).fetchone() is not None
        rows=c.execute('SELECT s.digest,s.expires FROM sessions s JOIN session_accounts a ON a.digest=s.digest WHERE a.username=? AND s.expires>? ORDER BY s.expires DESC LIMIT 100',(g.username,int(time.time()))).fetchall()
    return enabled,[{'id':d,'label':d[:12],'current':d==digest_session(session['sid']),'expires':datetime.datetime.fromtimestamp(e,datetime.timezone.utc).isoformat(timespec='seconds')} for d,e in rows]

@app.post('/manager/session-revoke')
def revoke_one_session():
    d=request.form.get('id','')
    if not re.fullmatch(r'[a-f0-9]{64}',d): abort(400)
    with db() as c:
        account_tables(c)
        c.execute('BEGIN IMMEDIATE')
        if not c.execute('SELECT 1 FROM session_accounts WHERE digest=? AND username=?',(d,g.username)).fetchone(): abort(404)
        c.execute('DELETE FROM sessions WHERE digest=?',(d,))
        c.execute('DELETE FROM session_accounts WHERE digest=?',(d,))
    audit('session_revoked')
    if d==digest_session(session['sid']):
        session.clear()
        return redirect('/manager/login',code=303)
    return redirect('/manager/?page=account',code=303)

def mfa_uri(username,secret):
    if not re.fullmatch(r'[a-z][a-z0-9_.-]{2,31}',username) or not re.fullmatch(r'[A-Z2-7]{32}',secret):
        raise ValueError('Invalid enrollment')
    issuer='Omnix GoStream'
    return 'otpauth://totp/'+quote(issuer,safe='')+':'+quote(username,safe='')+'?'+urlencode({'secret':secret,'issuer':issuer,'algorithm':'SHA1','digits':'6','period':'30'},quote_via=quote)

def mfa_png(username,secret):
    import qrcode
    from qrcode.image.pil import PilImage
    qr=qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M,box_size=6,border=4)
    qr.add_data(mfa_uri(username,secret))
    qr.make(fit=True)
    out=io.BytesIO()
    qr.make_image(image_factory=PilImage,fill_color='black',back_color='white').save(out,format='PNG')
    return out.getvalue()

@app.get('/manager/mfa-qr')
def enrollment_qr():
    # Never accept a username or secret from the URL. Only the current valid
    # session may retrieve its own unexpired, unconfirmed enrollment.
    if request.headers.get('Sec-Fetch-Site') not in (None,'same-origin','none'): abort(403)
    if g.username=='admin' and (ETC/'totp.secret').exists(): abort(409)
    with db() as c:
        account_tables(c);mfa_tables(c)
        pending=c.execute("""SELECT p.secret FROM mfa_pending p
            JOIN session_accounts a ON a.username=p.username AND a.digest=p.session_digest AND a.revision=p.revision
            JOIN sessions s ON s.digest=a.digest
            WHERE p.username=? AND p.session_digest=? AND p.expires>? AND s.expires>?
            AND NOT EXISTS (SELECT 1 FROM user_mfa u WHERE u.username=p.username)""",
            (g.username,digest_session(session['sid']),int(time.time()),int(time.time()))).fetchone()
    if not pending: abort(404)
    try: raw=mfa_png(g.username,pending[0])
    except (ImportError,ValueError):
        return Response('QR unavailable; use the manual setup key.',503,mimetype='text/plain')
    return Response(raw,mimetype='image/png',headers={'Cross-Origin-Resource-Policy':'same-origin','Pragma':'no-cache','Expires':'0'})

MFA_ENROLL="""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Enroll MFA</title><style>body{margin:0;background:#edf5fc;color:#244b70;font:15px system-ui;padding:24px}main{max-width:480px;margin:auto;background:white;padding:28px;border-radius:16px;box-shadow:0 8px 30px #326da322}h1{color:#286ca6;font-size:24px}img{display:block;max-width:100%;height:auto;margin:16px auto;image-rendering:pixelated}code{display:block;overflow-wrap:anywhere;background:#edf5fc;padding:12px;border-radius:8px;user-select:all}label{display:block;margin:15px 0}input{display:block;box-sizing:border-box;width:100%;padding:12px;margin-top:6px;border:1px solid #c3d9ec;border-radius:8px;font:inherit}button{width:100%;padding:12px;background:#337fb8;color:white;border:0;border-radius:8px;font:inherit}a{color:#286ca6}small{color:#607c96}</style></head><body><main><h1>Enroll MFA</h1><p>Scan this QR code with your authenticator app.</p><img src="/manager/mfa-qr" alt="TOTP enrollment QR code"><p><small>If scanning fails, enter this setup key manually. Keep it private.</small></p><code>{{secret}}</code><p>Account: Omnix GoStream:{{username}}<br>SHA1 / 6 digits / 30 seconds</p><p>Enrollment expires in five minutes.</p><form method="post" action="/manager/mfa"><input type="hidden" name="csrf" value="{{csrf}}"><input type="hidden" name="action" value="confirm"><label>Current password<input type="password" name="password" required autocomplete="current-password"></label><label>Authenticator code<input name="otp" required inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6"></label><button>Confirm enrollment</button></form><p><a href="/manager/?page=account">Return to My Account</a></p></main></body></html>"""

@app.post('/manager/mfa')
def manage_mfa():
    owner=g.username=='admin'
    if owner and (ETC/'totp.secret').exists(): abort(409)
    action=request.form.get('action','')
    password=request.form.get('password','')
    code=request.form.get('otp','')
    if action not in ('begin','confirm','disable') or len(password)>256 or len(code)>32: abort(400)
    now=int(time.time())
    with db() as c:
        c.execute('BEGIN IMMEDIATE')
        c.execute('DELETE FROM attempts WHERE at<?',(now-60,))
        if c.execute('SELECT count(*) FROM attempts').fetchone()[0]>=10: abort(429)
        c.execute('INSERT INTO attempts VALUES (?)',(now,))
    with db() as c:
        account_tables(c);mfa_tables(c)
        row=((ETC/'password.hash').read_text().strip(),owner_revision(c),1) if owner else c.execute('SELECT password,revision,enabled FROM accounts WHERE username=?',(g.username,)).fetchone()
    if not row or row[2]!=1 or not check_password_hash(row[0],password):
        audit('mfa_reauth_failed')
        abort(403)
    sd=digest_session(session['sid'])
    with db() as c:
        account_tables(c);mfa_tables(c)
        c.execute('BEGIN IMMEDIATE')
        if owner:
            if (ETC/'totp.secret').exists() or owner_revision(c)!=row[1]: abort(409)
        elif not c.execute('SELECT 1 FROM accounts WHERE username=? AND enabled=1 AND revision=?',(g.username,row[1])).fetchone(): abort(409)
        if not c.execute('SELECT 1 FROM sessions s JOIN session_accounts a ON a.digest=s.digest WHERE s.digest=? AND s.expires>? AND a.username=? AND a.revision=?',(sd,now,g.username,row[1])).fetchone(): abort(401)
        current=c.execute('SELECT secret,last_step FROM user_mfa WHERE username=?',(g.username,)).fetchone()
        if action=='begin':
            if current: abort(409)
            secret=base64.b32encode(secrets.token_bytes(20)).decode('ascii')
            c.execute('DELETE FROM mfa_pending WHERE expires<=?',(now,))
            c.execute('INSERT OR REPLACE INTO mfa_pending VALUES (?,?,?,?,?)',(g.username,secret,now+300,sd,row[1]))
        elif action=='confirm':
            if current: abort(409)
            pending=c.execute('SELECT secret FROM mfa_pending WHERE username=? AND expires>? AND session_digest=? AND revision=?',(g.username,now,sd,row[1])).fetchone()
            if not pending: return render_template_string('<!doctype html><meta charset="utf-8"><h1>Enrollment expired or replaced</h1><p>Start enrollment again in My Account.</p><a href="/manager/?page=account">My Account</a>'),409
            step=totp_match(pending[0],code.strip())
            if step is None: return render_template_string('<!doctype html><meta charset="utf-8"><h1>Incorrect authenticator code</h1><p>Check the key and automatic time synchronization. Retry before the five-minute enrollment expires.</p><form method="post" action="/manager/mfa"><input type="hidden" name="csrf" value="{{csrf}}"><input type="hidden" name="action" value="confirm"><label>Current password <input type="password" name="password" required></label><label>New authenticator code <input name="otp" required inputmode="numeric" maxlength="6"></label><button>Retry confirmation</button></form><p><a href="/manager/?page=account">My Account</a></p>',csrf=session['csrf']),403
            codes=[secrets.token_hex(16) for _ in range(8)]
            c.execute('INSERT INTO user_mfa VALUES (?,?,?)',(g.username,pending[0],step))
            c.execute('DELETE FROM recovery_codes WHERE username=?',(g.username,))
            c.executemany('INSERT INTO recovery_codes VALUES (?,?)',[(g.username,digest_session(x)) for x in codes])
        else:
            if not current or not consume_user_mfa(c,g.username,current[0],current[1],code): abort(403)
            c.execute('DELETE FROM user_mfa WHERE username=?',(g.username,))
            c.execute('DELETE FROM recovery_codes WHERE username=?',(g.username,))
        if action!='begin':
            c.execute('DELETE FROM mfa_pending WHERE username=?',(g.username,))
            if owner: c.execute('INSERT INTO owner_revision VALUES (1,1) ON CONFLICT(id) DO UPDATE SET revision=revision+1')
            else: c.execute('UPDATE accounts SET revision=revision+1 WHERE username=?',(g.username,))
            revoke_account(c,g.username)
    audit('mfa_'+action)
    if action=='begin':
        return render_template_string(MFA_ENROLL,secret=secret,username=g.username,csrf=session['csrf'])
    session.clear()
    if action=='confirm':
        return render_template_string('<!doctype html><meta charset="utf-8"><h1>MFA enabled</h1><p>Save these one-time recovery codes securely offline. For TOTP login, wait for a fresh code; the enrollment code has already been consumed. They are shown only once. Each code can be used in the login authenticator field.</p><pre>{{codes|join("\\n")}}</pre><a href="/manager/login">Sign in again</a>',codes=codes)
    return redirect('/manager/login',code=303)

def valid_account(username,password,role):
    if not re.fullmatch(r'[a-z][a-z0-9_.-]{2,31}',username) or username=='admin' or role not in ROLES[1:] or not 16<=len(password)<=128:
        raise ValueError('Invalid account')
def accounts_list():
    with db() as c:
        account_tables(c)
        return [{'username':'admin','role':'owner','enabled':1}]+[dict(zip(('username','role','enabled'),row)) for row in c.execute('SELECT username,role,enabled FROM accounts ORDER BY username LIMIT 200')]
@app.post('/manager/users')
def manage_users():
    action=request.form.get('action','')
    username=request.form.get('username','')
    role=request.form.get('role','')
    password=request.form.get('password','')
    if not re.fullmatch(r'[a-z][a-z0-9_.-]{2,31}',username) or username=='admin': abort(400)
    if action=='create':
        try: valid_account(username,password,role)
        except ValueError: abort(400)
        ph=generate_password_hash(password,method='pbkdf2:sha256:600000')
        with db() as c:
            account_tables(c)
            c.execute('BEGIN IMMEDIATE')
            if c.execute('SELECT count(*) FROM accounts').fetchone()[0]>=199: abort(409)
            try: c.execute('INSERT INTO accounts(username,password,role,enabled) VALUES (?,?,?,1)',(username,ph,role))
            except sqlite3.IntegrityError: abort(409)
    elif action in ('disable','enable','role','reset'):
        if action=='role' and role not in ROLES[1:]: abort(400)
        if action=='reset' and not 16<=len(password)<=128: abort(400)
        ph=generate_password_hash(password,method='pbkdf2:sha256:600000') if action=='reset' else ''
        with db() as c:
            account_tables(c)
            if not c.execute('SELECT 1 FROM accounts WHERE username=?',(username,)).fetchone(): abort(404)
            if action=='role': c.execute('UPDATE accounts SET role=?,revision=revision+1 WHERE username=?',(role,username))
            elif action=='reset': c.execute('UPDATE accounts SET password=?,revision=revision+1 WHERE username=?',(ph,username))
            else: c.execute('UPDATE accounts SET enabled=?,revision=revision+1 WHERE username=?',(int(action=='enable'),username))
            c.execute('DELETE FROM sessions WHERE digest IN (SELECT digest FROM session_accounts WHERE username=?)',(username,))
            c.execute('DELETE FROM session_accounts WHERE username=?',(username,))
    else: abort(400)
    audit('user_'+action)
    return redirect('/manager/?page=users',code=303)

def digest_session(value): return hashlib.sha256(value.encode()).hexdigest()
def audit(event):
    logging.getLogger('gunicorn.error').info('GOSTREAM_AUDIT %s actor=%s',event,getattr(g,'username','anonymous') if has_request_context() else 'system')
    if not isinstance(event,str) or not re.fullmatch(r'[a-z0-9_]{1,96}',event): return
    try:
        with db() as c:
            c.execute('CREATE TABLE IF NOT EXISTS audit_events (id INTEGER PRIMARY KEY,ts INTEGER,event TEXT)')
            c.execute('CREATE TABLE IF NOT EXISTS audit_actors (event_id INTEGER PRIMARY KEY,actor TEXT NOT NULL)')
            cursor=c.execute('INSERT INTO audit_events(ts,event) VALUES (?,?)',(int(time.time()),event))
            c.execute('INSERT INTO audit_actors VALUES (?,?)',(cursor.lastrowid,getattr(g,'username','anonymous') if has_request_context() else 'system'))
            c.execute('DELETE FROM audit_events WHERE ts<?',(int(time.time())-90*86400,))
            c.execute('DELETE FROM audit_events WHERE id <= (SELECT max(id)-10000 FROM audit_events)')
            c.execute('DELETE FROM audit_actors WHERE event_id NOT IN (SELECT id FROM audit_events)')
    except sqlite3.Error:
        logging.getLogger('gunicorn.error').warning('Audit database unavailable')

def audit_rows():
    try:
        with db() as c:
            c.execute('CREATE TABLE IF NOT EXISTS audit_events (id INTEGER PRIMARY KEY,ts INTEGER,event TEXT)')
            c.execute('CREATE TABLE IF NOT EXISTS audit_actors (event_id INTEGER PRIMARY KEY,actor TEXT NOT NULL)')
            return [{'time':datetime.datetime.fromtimestamp(t,datetime.timezone.utc).isoformat(timespec='seconds'),'event':e,'actor':actor} for t,e,actor in c.execute("SELECT ts,event,COALESCE(actor,'legacy') FROM audit_events LEFT JOIN audit_actors ON event_id=id WHERE ts>=? ORDER BY id DESC LIMIT 200",(int(time.time())-90*86400,))]
    except sqlite3.Error: return []

def asset_table(c):
    c.execute('CREATE TABLE IF NOT EXISTS brand_assets (kind TEXT PRIMARY KEY,content BLOB NOT NULL)')
def brand_asset_exists(kind):
    try:
        with db() as c:
            asset_table(c)
            return c.execute('SELECT 1 FROM brand_assets WHERE kind=?',(kind,)).fetchone() is not None
    except sqlite3.Error: return False
@app.get('/manager/brand/<kind>.png')
def brand_asset(kind):
    if kind not in ('logo','favicon'): abort(404)
    with db() as c:
        asset_table(c)
        row=c.execute('SELECT content FROM brand_assets WHERE kind=?',(kind,)).fetchone()
    if not row: abort(404)
    return Response(row[0],mimetype='image/png')
def validate_png(raw,kind):
    # Small bounded raster only. Reject SVG, executable uploads and malformed chunk boundaries.
    import zlib
    if kind not in ('logo','favicon') or not 45<=len(raw)<=8192 or raw[:8]!=bytes.fromhex('89504e470d0a1a0a'): raise ValueError('PNG required')
    pos=8; seen=[]; compressed=bytearray(); width=height=0
    while pos<len(raw):
        if pos+12>len(raw): raise ValueError('Truncated PNG')
        n=struct.unpack('>I',raw[pos:pos+4])[0]
        tag=raw[pos+4:pos+8]; end=pos+12+n
        if end>len(raw) or tag not in (b'IHDR',b'IDAT',b'IEND'): raise ValueError('Only minimal RGB/RGBA PNG supported')
        data=raw[pos+8:pos+8+n]
        if zlib.crc32(tag+data)&0xffffffff!=struct.unpack('>I',raw[end-4:end])[0]: raise ValueError('CRC mismatch')
        if tag==b'IHDR':
            if seen or n!=13: raise ValueError('Invalid header')
            width,height,depth,color,comp,filt,interlace=struct.unpack('>IIBBBBB',data)
            limit=128 if kind=='favicon' else 512
            if not 1<=width<=limit or not 1<=height<=limit or depth!=8 or color not in (2,6) or any((comp,filt,interlace)): raise ValueError('Invalid dimensions or format')
            stride=width*(3 if color==2 else 4)+1
        elif tag==b'IDAT':
            if not seen or seen[-1] not in (b'IHDR',b'IDAT'): raise ValueError('Invalid chunk order')
            compressed.extend(data)
        else:
            if n or not seen or seen[-1]!=b'IDAT' or end!=len(raw): raise ValueError('Invalid end')
        seen.append(tag);pos=end
    if not seen or seen[-1]!=b'IEND': raise ValueError('Missing end')
    try:
        decoder=zlib.decompressobj()
        pixels=decoder.decompress(bytes(compressed),stride*height+1)
        if len(pixels)!=stride*height or not decoder.eof or decoder.unused_data or decoder.unconsumed_tail or any(pixels[i]>4 for i in range(0,len(pixels),stride)): raise ValueError('Invalid image data')
    except zlib.error as e: raise ValueError('Invalid image data') from e
    return raw

@app.post('/manager/brand-upload')
def brand_upload():
    kind=request.form.get('kind','')
    if kind not in ('logo','favicon'): abort(400)
    with db() as c:
        asset_table(c)
        if request.form.get('action')=='remove': c.execute('DELETE FROM brand_assets WHERE kind=?',(kind,))
        else:
            f=request.files.get('image')
            if not f: abort(400)
            try: raw=validate_png(f.read(8193),kind)
            except ValueError: abort(400)
            c.execute('INSERT OR REPLACE INTO brand_assets VALUES (?,?)',(kind,raw))
    audit('branding_asset_updated')
    return redirect('/manager/?page=branding',code=303)

@app.post('/manager/revoke-sessions')
def revoke_sessions():
    with db() as c:
        account_tables(c)
        c.execute('DELETE FROM sessions WHERE digest IN (SELECT digest FROM session_accounts WHERE username=?)',(g.username,))
        c.execute('DELETE FROM session_accounts WHERE username=?',(g.username,))
    audit('sessions_revoked')
    session.clear()
    return redirect('/manager/login',code=303)

@app.post('/manager/password')
def change_password():
    if g.username=='admin': abort(403)
    old=request.form.get('old','');new=request.form.get('new','')
    if not 16<=len(new)<=128 or len(old)>256 or new!=request.form.get('confirm','') or old==new: abort(400)
    now=int(time.time())
    with db() as c:
        c.execute('BEGIN IMMEDIATE')
        c.execute('DELETE FROM attempts WHERE at<?',(now-60,))
        if c.execute('SELECT count(*) FROM attempts').fetchone()[0]>=10: abort(429)
        c.execute('INSERT INTO attempts VALUES (?)',(now,))
    with db() as c:
        account_tables(c)
        row=c.execute('SELECT password,revision,enabled FROM accounts WHERE username=?',(g.username,)).fetchone()
    if not row or row[2]!=1 or not check_password_hash(row[0],old):
        audit('password_change_failed')
        abort(403)
    ph=generate_password_hash(new,method='pbkdf2:sha256:600000')
    with db() as c:
        result=c.execute('UPDATE accounts SET password=?,revision=revision+1 WHERE username=? AND revision=? AND enabled=1',(ph,g.username,row[1]))
        if result.rowcount!=1: abort(409)
        c.execute('DELETE FROM sessions WHERE digest IN (SELECT digest FROM session_accounts WHERE username=?)',(g.username,))
        c.execute('DELETE FROM session_accounts WHERE username=?',(g.username,))
    audit('password_changed')
    session.clear()
    return redirect('/manager/login',code=303)

def validate_brand(data):
    name=data.get('name','').strip()
    subtitle=data.get('subtitle','').strip()
    if not 1<=len(name)<=60 or not 1<=len(subtitle)<=100 or any(ord(c)<32 or ord(c)==127 for c in name+subtitle): raise ValueError('Invalid branding')
    return {'name':name,'subtitle':subtitle}

def branding():
    try:
        with db() as c:
            c.execute('CREATE TABLE IF NOT EXISTS branding (id INTEGER PRIMARY KEY CHECK(id=1),name TEXT,subtitle TEXT)')
            row=c.execute('SELECT name,subtitle FROM branding WHERE id=1').fetchone()
            if row: return validate_brand({'name':row[0],'subtitle':row[1]})
    except (sqlite3.Error,ValueError): pass
    return {'name':'Omnix GoStream','subtitle':'PISTREAM ENGINE MANAGER'}

@app.post('/manager/branding')
def save_branding():
    try: value=validate_brand(request.form)
    except ValueError: abort(400)
    with db() as c:
        c.execute('CREATE TABLE IF NOT EXISTS branding (id INTEGER PRIMARY KEY CHECK(id=1),name TEXT,subtitle TEXT)')
        c.execute('INSERT OR REPLACE INTO branding VALUES (1,?,?)',(value['name'],value['subtitle']))
    audit('branding_updated')
    return redirect('/manager/?page=branding',code=303)

@app.get('/manager/audit.csv')
def audit_export():
    out=io.StringIO()
    writer=csv.DictWriter(out,fieldnames=['time','event','actor'])
    writer.writeheader()
    writer.writerows(audit_rows())
    audit('audit_export')
    return Response(out.getvalue(),mimetype='text/csv',headers={'Content-Disposition':'attachment; filename="gostream-audit.csv"'})

TH_NAV={'engine-control':'ควบคุม PiStream','readiness':'ตรวจสอบความพร้อมระบบ','library':'คลังไฟล์บันทึก','account':'บัญชีของฉัน','users':'จัดการผู้ใช้งาน','multiview':'มอนิเตอร์หลายสตรีม','Overview':'ภาพรวม','Streaming':'สตรีมมิง','Configuration':'การตั้งค่า','Administration':'การบริหารระบบ','dashboard':'แดชบอร์ด','monitor':'ตรวจสอบเซิร์ฟเวอร์','engine':'เอนจิน PiStream','history':'รายงานย้อนหลัง','hosts':'โฮสต์เสมือน','apps':'แอปพลิเคชัน','streams':'สตรีมขาเข้า','detail':'รายละเอียดสตรีม','player':'ลิงก์เล่นวิดีโอ','profiles':'โปรไฟล์เข้ารหัส','abr':'ปรับบิตเรต','llhls':'ตั้งค่า LLHLS','webrtc':'ตั้งค่า WebRTC','rtsp':'กล้อง RTSP','srt':'ตั้งค่า SRT','recording':'การบันทึก','targets':'ส่งต่อสตรีม','network':'เครือข่ายและพอร์ต','protocols':'โปรโตคอล','capacity':'วางแผนความจุ','xml':'ตรวจสอบ XML','expert':'ปรับแต่งขั้นสูง','origin':'Origin / Edge','security':'ความปลอดภัย','ssl':'จัดการ SSL','backups':'สำรองและกู้คืน','ai':'Local AI','settings':'ตั้งค่าระบบ','branding':'แบรนด์แพลตฟอร์ม','audit':'ประวัติเหตุการณ์'}
@app.post('/manager/language')
def set_language():
    lang=request.form.get('lang','')
    if lang not in ('th','en'): abort(400)
    session['lang']=lang
    return redirect('/manager/',code=303)

def totp_match(secret, code, now=None):
    if not isinstance(code,str) or not re.fullmatch(r'[0-9]{6}',code): return None
    step=int((time.time() if now is None else now)//30)
    try: key=base64.b32decode(secret.strip(),casefold=True)
    except (ValueError,TypeError): return None
    for n in (step-1,step,step+1):
        mac=hmac.new(key,struct.pack('>Q',n),hashlib.sha1).digest()
        offset=mac[-1]&15
        expected=str((struct.unpack('>I',mac[offset:offset+4])[0]&0x7fffffff)%1000000).zfill(6)
        if secrets.compare_digest(expected,code): return n
    return None
def csrf_valid():
    token=session.get('csrf','')
    supplied=request.form.get('csrf','')
    return bool(token) and supplied.isascii() and secrets.compare_digest(supplied,token) and request.headers.get('Origin')==(ETC/'origin').read_text().strip()
def authenticated():
    sid=session.get('sid')
    if not isinstance(sid,str) or not re.fullmatch(r'[A-Za-z0-9_-]{43}',sid): return False
    with db() as c:
        account_tables(c)
        row=c.execute('SELECT a.username,a.revision FROM sessions s JOIN session_accounts a ON a.digest=s.digest WHERE s.digest=? AND s.expires>?',(digest_session(sid),int(time.time()))).fetchone()
        if not row: return False
        username,revision=row
        if username=='admin':
            mfa_tables(c)
            if revision!=owner_revision(c): return False
            role='owner'
        else:
            account=c.execute('SELECT role,enabled,revision FROM accounts WHERE username=?',(username,)).fetchone()
            if not account or account[1]!=1 or account[2]!=revision or account[0] not in ROLES[1:]: return False
            role=account[0]
        g.username=username
        g.role=role
        return True
FIELDS = {'segment': (1,10), 'chunk': (0.1,1), 'count': (3,10)}
def validate(data):
    result = {}
    for key,(lo,hi) in FIELDS.items():
        value = float(data[key])
        if not lo <= value <= hi or (key != 'chunk' and not value.is_integer()):
            raise ValueError('Invalid '+key)
        result[key] = int(value) if key != 'chunk' else value
    if result['chunk'] >= result['segment']:
        raise ValueError('Chunk must be shorter than segment')
    return result

def read_json(path):
    return json.loads(path.read_text())

@app.before_request
def auth():
    if request.path in ('/manager/brand/logo.png','/manager/brand/favicon.png') and request.method in ('GET','HEAD'): return
    if request.path=='/manager/login':
        if request.method=='POST' and not csrf_valid():
            expected=(ETC/'origin').read_text().strip()
            reason='origin_missing_or_null' if request.headers.get('Origin') in (None,'null') else ('origin_mismatch' if request.headers.get('Origin')!=expected else 'session_or_csrf_mismatch')
            audit('login_csrf_rejected_'+reason)
            return Response('Login security check failed. Open /manager/login again in a fresh private window using the configured HTTPS domain.',403,mimetype='text/plain')
        return
    if not authenticated():
        if request.path=='/manager/' and request.method in ('GET','HEAD'):
            return redirect('/manager/login',code=303)
        abort(401)
    if not route_allowed(g.role,request.path): abort(403)
    if request.path=='/manager/' and not page_allowed(g.role,request.args.get('page','dashboard')): abort(403)
    if request.method not in ('GET','HEAD') and not csrf_valid(): abort(403)

LOGIN = """<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{brand.name}} | Sign in</title>{% if favicon %}<link rel="icon" type="image/png" href="/manager/brand/favicon.png">{% endif %}<style>body{margin:0;background:#eaf3fb;font:15px system-ui;color:#244b70;display:grid;place-items:center;min-height:100vh}main{box-sizing:border-box;background:white;width:min(454px,calc(100vw - 28px));padding:clamp(18px,5vw,32px);border-radius:18px;box-shadow:0 12px 50px #326da322}h1{font-size:25px;color:#286ca6;overflow-wrap:anywhere}label{display:block;margin:16px 0}input{box-sizing:border-box;width:100%;padding:12px;margin-top:6px;border:1px solid #c3d9ec;border-radius:8px;font:inherit}button{width:100%;background:#337fb8;color:white;border:0;border-radius:8px;padding:13px;font:inherit}small{color:#607c96}</style><main>{% if logo %}<img src="/manager/brand/logo.png" alt="Logo" style="max-width:180px;max-height:80px">{% endif %}<h1>{{brand.name}}</h1><p>Enterprise Management Console · Powered by PiStream · v1.0.0</p>{% if error %}<p role="alert">{{error}}</p>{% endif %}<form method="post" action="/manager/login"><input type="hidden" name="csrf" value="{{csrf}}"><label>Username<input name="username" autocomplete="username" required maxlength="64"></label><label>Password<input name="password" type="password" autocomplete="current-password" required maxlength="256"></label><label>Authenticator / recovery code (if enabled)<input name="otp" autocomplete="one-time-code" maxlength="32"></label><button>Sign in</button></form><p><small>Authorized administrators only · HTTPS</small></p></main></html>"""

@app.route('/manager/login',methods=['GET','POST'])
def login():
    mfa=(ETC/'totp.secret').exists()
    if request.method=='GET':
        if authenticated(): return redirect('/manager/',code=303)
        if not session.get('csrf'):
            session.clear()
            session['csrf']=secrets.token_urlsafe(32)
        return render_template_string(LOGIN,brand=branding(),logo=brand_asset_exists('logo'),favicon=brand_asset_exists('favicon'),csrf=session['csrf'],mfa=mfa,error='')
    now=int(time.time())
    with db() as c:
        c.execute('BEGIN IMMEDIATE')
        c.execute('DELETE FROM attempts WHERE at<?',(now-60,))
        if c.execute('SELECT count(*) FROM attempts').fetchone()[0]>=10:
            c.rollback()
            audit('login_throttled')
            return render_template_string(LOGIN,brand=branding(),logo=brand_asset_exists('logo'),favicon=brand_asset_exists('favicon'),csrf=session['csrf'],mfa=mfa,error='Too many attempts. Try again in one minute.'),429
        c.execute('INSERT INTO attempts VALUES (?)',(now,))
        c.commit()
    password=request.form.get('password','')
    username=request.form.get('username','')
    revision=0
    account=None
    if username!='admin':
        with db() as c:
            account_tables(c)
            account=c.execute('SELECT password,enabled,revision FROM accounts WHERE username=?',(username,)).fetchone()
    ph=account[0] if account else (ETC/'password.hash').read_text().strip()
    valid=len(password)<=256 and check_password_hash(ph,password) and (username=='admin' or bool(account and account[1]==1))
    if account: revision=account[2]
    if valid and mfa and username=='admin':
        step=totp_match((ETC/'totp.secret').read_text(),request.form.get('otp',''))
        if step is None: valid=False
        else:
            with db() as c:
                try:
                    c.execute('DELETE FROM mfa_used WHERE step<?',(step-4,))
                    c.execute('INSERT INTO mfa_used VALUES (?)',(step,))
                except sqlite3.IntegrityError: valid=False
    if valid and username=='admin':
        with db() as c:
            mfa_tables(c)
            c.execute('BEGIN IMMEDIATE')
            revision=owner_revision(c)
            row=c.execute('SELECT secret,last_step FROM user_mfa WHERE username=?',(username,)).fetchone()
            if row and mfa: valid=False  # conflicting root and database MFA must be resolved by root
            elif row: valid=consume_user_mfa(c,username,row[0],row[1],request.form.get('otp',''))
    if valid and username!='admin':
        with db() as c:
            account_tables(c);mfa_tables(c)
            c.execute('BEGIN IMMEDIATE')
            # Recheck revision and enabled status after password validation.
            valid=c.execute('SELECT 1 FROM accounts WHERE username=? AND revision=? AND enabled=1',(username,revision)).fetchone() is not None
            row=c.execute('SELECT secret,last_step FROM user_mfa WHERE username=?',(username,)).fetchone()
            if valid and row: valid=consume_user_mfa(c,username,row[0],row[1],request.form.get('otp',''))
    if not valid:
        audit('login_failed')
        return render_template_string(LOGIN,brand=branding(),logo=brand_asset_exists('logo'),favicon=brand_asset_exists('favicon'),csrf=session['csrf'],mfa=mfa,error='Invalid credentials or authenticator code.'),401
    sid=secrets.token_urlsafe(32)
    with db() as c:
        account_tables(c);mfa_tables(c)
        c.execute('BEGIN IMMEDIATE')
        if username=='admin' and (revision!=owner_revision(c) or mfa!=(ETC/'totp.secret').exists()): abort(409)
        if username!='admin' and not c.execute('SELECT 1 FROM accounts WHERE username=? AND enabled=1 AND revision=?',(username,revision)).fetchone(): abort(409)
        c.execute('DELETE FROM sessions WHERE expires<=?',(now,))
        c.execute('DELETE FROM session_accounts WHERE digest NOT IN (SELECT digest FROM sessions)')
        c.execute('INSERT INTO sessions VALUES (?,?)',(digest_session(sid),now+28800))
        c.execute('INSERT INTO session_accounts VALUES (?,?,?)',(digest_session(sid),username,revision))
    g.username=username
    session.clear()
    session.permanent=True
    session['sid']=sid
    session['csrf']=secrets.token_urlsafe(32)
    audit('login_success')
    return redirect('/manager/',code=303)

@app.post('/manager/logout')
def logout():
    with db() as c:
        c.execute('DELETE FROM sessions WHERE digest=?',(digest_session(session['sid']),))
        c.execute('DELETE FROM session_accounts WHERE digest=?',(digest_session(session['sid']),))
    session.clear()
    audit('logout')
    return redirect('/manager/login',code=303)

@app.after_request
def headers(response):
    response.headers['Cache-Control']='no-store'
    response.headers['X-Content-Type-Options']='nosniff'
    response.headers['X-Frame-Options']='DENY'
    response.headers['Referrer-Policy']='same-origin'
    response.headers['Content-Security-Policy']="default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; media-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    # Permit media only from the explicitly configured HTTPS origin on the media port.
    if request.path=='/manager/' and request.args.get('page') in ('player','multiview'):
        origin=(ETC/'origin').read_text().strip()
        if re.fullmatch(r'https://[A-Za-z0-9.-]+',origin):
            response.headers['Content-Security-Policy']=response.headers['Content-Security-Policy'].replace("media-src 'self'","media-src 'self' blob: "+origin+":3334").replace("connect-src 'self'","connect-src 'self' "+origin+":3334 "+origin.replace('https://','wss://',1)+":3334").replace("img-src 'self'","img-src 'self' data: blob:").replace("form-action 'self'","worker-src 'self' blob:; form-action 'self'")
    return response

def metrics():
    mem = {k:int(v.split()[0]) for k,v in (line.split(':',1) for line in Path('/proc/meminfo').read_text().splitlines()) if v.split() and v.split()[0].isdigit()}
    disk = shutil.disk_usage('/')
    return {'CPU logical':os.cpu_count(), 'Load 1 min':round(os.getloadavg()[0],2),'RAM available GiB':round(mem['MemAvailable']/1048576,2),'Disk free GiB':round(disk.free/2**30,2),'Uptime hours':round(float(Path('/proc/uptime').read_text().split()[0])/3600,1)}

def api_get(path='/v1/vhosts'):
    tokenfile=ETC/'api.token'
    if not tokenfile.exists(): return 'API not configured'
    conn=http.client.HTTPConnection('127.0.0.1',8081,timeout=3)
    try:
        token=base64.b64encode(tokenfile.read_bytes().strip()).decode('ascii')
        conn.request('GET',path,headers={'Authorization':'Basic '+token})
        r=conn.getresponse()
        if r.status != 200: return 'API HTTP '+str(r.status)
        data=r.read(1048577)
        if len(data)>1048576: return 'API response too large'
        result=json.loads(data)
        return result['response'] if isinstance(result,dict) and result.get('statusCode')==200 and 'response' in result else 'Unexpected response'
    except (OSError, ValueError, http.client.HTTPException):
        return 'API unavailable'
    finally: conn.close()

PAGES = {
 'Overview': [('dashboard','Dashboard'),('monitor','Server Monitor'),('engine','PiStream Engine'),('history','Historical Reports')],
 'Streaming': [('hosts','Virtual Hosts'),('apps','Applications'),('streams','Incoming Streams'),('engine-control','PiStream Control'),('detail','Stream Details'),('player','Live Playback'),('multiview','Multi-view Monitor'),('profiles','Encoding Profiles'),('abr','Adaptive Bitrate'),('llhls','LLHLS Settings'),('webrtc','WebRTC Settings'),('rtsp','RTSP Camera Pull'),('srt','SRT Settings'),('recording','Recording'),('library','Recording Library'),('targets','Restreaming')],
 'Configuration': [('network','Network & Ports'),('protocols','Protocol Manager'),('capacity','Capacity Planning'),('xml','Configuration Integrity'),('expert','Expert Tuning'),('origin','Origin / Edge')],
 'Administration': [('security','Security'),('readiness','Production Readiness'),('ssl','SSL Management'),('backups','Backup & Restore'),('ai','Local AI'),('settings','System Settings'),('account','My Account'),('users','User Management'),('branding','Platform Branding'),('audit','Audit Trail')]
}
def list_names(value):
    return [x for x in value[:50] if isinstance(x,str) and 0<len(x)<=128 and re.fullmatch(r'[A-Za-z0-9_.-]+',x) and x not in ('.','..')] if isinstance(value,list) else []

def stream_path(host, application, stream):
    for value in (host, application, stream):
        if not isinstance(value,str) or value not in list_names([value]):
            raise ValueError('Invalid name')
    return '/v1/vhosts/'+quote(host,safe='')+'/apps/'+quote(application,safe='')+'/streams/'+quote(stream,safe='')

def usage_counter(value):
    # Counters are nonnegative integers; missing, malformed and boolean values
    # are unknown, never a fabricated zero.
    return value if type(value) is int and 0<=value<=2**64-1 else None

def usage_dashboard():
    # One application, two read-only requests: no per-stream fan-out.
    # Application aggregates avoid summing overlapping input/output metrics.
    cfg=operations_policy()
    host,application=cfg.get('host','default'),cfg.get('application','app')
    try: path=app_path(host,application)
    except ValueError:
        host,application='default','app'
        path=app_path(host,application)
    inventory=api_get(path+'/streams')
    stats=api_get('/v1/stats/current'+path[3:])
    stats=stats if isinstance(stats,dict) else {}
    valid_inventory=isinstance(inventory,list)
    all_names=list(dict.fromkeys(n for n in inventory if list_names([n]))) if valid_inventory else []
    keys=('totalConnections','maxTotalConnections','totalBytesIn','totalBytesOut')
    counters={key:usage_counter(stats.get(key)) for key in keys}
    raw=stats.get('connections')
    raw=raw if isinstance(raw,dict) else {}
    protocols=[{'label':label,'count':usage_counter(raw.get(key))} for key,label in (
        ('webrtc','WebRTC'),('llhls','LLHLS'),('hlsv3','HLS v3'),('hls','HLS'),('srt','SRT'),('ovt','OVT'),('push','Push'),('file','File'),('thumbnail','Thumbnail')) if key in raw]
    max_protocol=max((row['count'] or 0 for row in protocols),default=0)
    for row in protocols:
        row['percent']=round(100*row['count']/max_protocol) if max_protocol and row['count'] is not None else 0
    times={}
    for key in ('createdTime','lastUpdatedTime','lastRecvTime','lastSentTime','maxTotalConnectionTime'):
        value=stats.get(key)
        if isinstance(value,str) and len(value)<=64:
            try: datetime.datetime.fromisoformat(value.replace('Z','+00:00'));times[key]=value
            except ValueError: pass
    complete=valid_inventory and all(v is not None for v in counters.values())
    return {'host':host,'application':application,'inventory_ok':valid_inventory,'stream_count':len(inventory) if valid_inventory else None,
            'streams':all_names[:50],'omitted':len(inventory)-min(len(all_names),50) if valid_inventory else 0,
            'counters':counters,'protocols':protocols,'times':times,
            'status':'Available' if complete else ('Partial data' if valid_inventory or any(v is not None for v in counters.values()) else 'Unavailable'),
            'sampled':datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')}

def stream_details(host, application, stream):
    path=stream_path(host,application,stream)
    if host not in list_names(api_get()): return {},{}
    if application not in list_names(api_get('/v1/vhosts/'+quote(host,safe='')+'/apps')): return {},{}
    if stream not in list_names(api_get(path.rsplit('/',1)[0])): return {},{}
    info=api_get(path)
    stats=api_get('/v1/stats/current'+path[3:])
    # Avoid exposing source URLs, credentials and other raw upstream fields.
    safe={}
    if isinstance(info,dict):
        for k in ('name','id','createdTime'):
            if isinstance(info.get(k),(str,int,float)): safe[k]=info[k]
    numeric={}
    if isinstance(stats,dict):
        for k in ('totalBytesIn','totalBytesOut','totalConnections','maxTotalConnections','lastRecvTime','lastSentTime'):
            if isinstance(stats.get(k),(int,float)): numeric[k]=stats[k]
        if isinstance(stats.get('connections'),dict):
            numeric['connections']={k:v for k,v in stats['connections'].items() if k in ('webrtc','llhls','hls','hlsv3','srt','ovt','file','push','thumbnail') and isinstance(v,(int,float))}
    return safe,numeric

MEDIA_PRESETS = {'mobile':[(640,360,600000),(854,480,1000000)],'balanced':[(854,480,1000000),(1280,720,2500000)],'hd':[(854,480,1000000),(1280,720,2500000),(1920,1080,4500000)]}

def media_profile(preset, fps):
    if preset not in MEDIA_PRESETS or fps not in (25,30): raise ValueError('Unsupported preset')
    root=ET.Element('OutputProfile')
    ET.SubElement(root,'Name').text='omnix_'+preset
    ET.SubElement(root,'OutputStreamName').text='${OriginStreamName}_'+preset
    for playlist,codec in [('abr','aac'),('rtc','opus')]:
        p=ET.SubElement(root,'Playlist')
        ET.SubElement(p,'Name').text=playlist
        ET.SubElement(p,'FileName').text=playlist
        for w,h,b in MEDIA_PRESETS[preset]:
            rr=ET.SubElement(p,'Rendition')
            ET.SubElement(rr,'Name').text=str(h)+'p'
            ET.SubElement(rr,'Video').text='v'+str(h)
            ET.SubElement(rr,'Audio').text=codec
    enc=ET.SubElement(root,'Encodes')
    for w,h,b in MEDIA_PRESETS[preset]:
        v=ET.SubElement(enc,'Video')
        for k,val in [('Name','v'+str(h)),('Codec','h264'),('Width',w),('Height',h),('Bitrate',b),('Framerate',fps)]:
            ET.SubElement(v,k).text=str(val)
    for codec in ('aac','opus'):
        a=ET.SubElement(enc,'Audio')
        for k,val in [('Name',codec),('Codec',codec),('Bitrate',128000),('Samplerate',48000),('Channel',2)]:
            ET.SubElement(a,k).text=str(val)
    ET.indent(root,space='  ')
    return ET.tostring(root,encoding='unicode')

@app.post('/manager/media-profile')
def download_media_profile():
    audit('media_profile_requested')
    try: xml=media_profile(request.form.get('preset',''),int(request.form.get('fps','0')))
    except (ValueError,TypeError): abort(400)
    return Response(xml,mimetype='application/xml',headers={'Content-Disposition':'attachment; filename="omnix-output-profile.xml"'})

EXPERT_FIELDS={'segment':(1,10),'chunk':(0.1,1),'count':(3,10)}
def expert_plan(form, snapshot):
    vals=validate(form)
    sha=snapshot.get('sha256','')
    if not isinstance(sha,str) or not re.fullmatch(r'[a-f0-9]{64}',sha):
        raise ValueError('Snapshot unavailable')
    return dict(vals,sha256=sha)

@app.post('/manager/expert-plan')
def expert_export():
    audit('expert_draft_requested')
    try: plan=expert_plan(request.form,read_json(BASE/'snapshot.json'))
    except (ValueError,KeyError,OSError): abort(400)
    return Response(json.dumps(plan,indent=2),mimetype='application/json',headers={'Content-Disposition':'attachment; filename="gostream-draft.json"'})

def load_operations_policy():
    try:
        cfg=read_json(ETC/'operations.json')
    except FileNotFoundError: return {},'Operations policy not configured'
    except (OSError,ValueError): return {},'Operations policy unreadable or invalid JSON'
    if not isinstance(cfg,dict): return {},'Operations policy must be a JSON object'
    for key in ('enabled','terminate','terminate_all','camera_stop','camera_pull','recording','push','library'):
        if key in cfg and type(cfg[key]) is not bool: return {},'Operations policy requires boolean flags'
    if cfg.get('enabled') is True:
        try: app_path(cfg.get('host',''),cfg.get('application',''))
        except ValueError: return {},'Operations policy requires valid host and application'
    return cfg,'Enabled' if cfg.get('enabled') is True else 'Disabled by root policy'

def operations_policy():
    return load_operations_policy()[0]

def app_path(host,application):
    return stream_path(host,application,'check').rsplit('/streams/',1)[0]

def allowed_operation(host,application,action):
    cfg=operations_policy()
    return cfg.get('enabled') is True and cfg.get('host')==host and cfg.get('application')==application and cfg.get(action) is True

def termination_names():
    cfg=operations_policy()
    names=cfg.get('termination_streams',[])
    if not isinstance(names,list): return []
    return list_names(names)

def engine_control_rows():
    cfg=operations_policy()
    host,application=cfg.get('host',''),cfg.get('application','')
    try: path=app_path(host,application)+'/streams'
    except ValueError: return [],'Set a valid root operations policy first'
    names=api_get(path)
    if not isinstance(names,list): return [],'Private PiStream API unavailable'
    if cfg.get('enabled') is not True: return [{'name':n,'can_stop':False,'camera':False} for n in list_names(names)],'Read-only: operations disabled'
    approved=(set(list_names(names)) if cfg.get('terminate_all') is True else set(termination_names())) if allowed_operation(host,application,'terminate') else set()
    cameras={'omxc-'+n for n in camera_sources()} if allowed_operation(host,application,'camera_stop') else set()
    return [{'name':n,'can_stop':n in approved or n in cameras,'camera':n in cameras} for n in list_names(names)],'Live inventory (up to 50 entries)'

def delete_stream_request(host,application,name):
    path=stream_path(host,application,name)
    conn=http.client.HTTPConnection('127.0.0.1',8081,timeout=4)
    try:
        token=base64.b64encode((ETC/'api.token').read_bytes().strip()).decode('ascii')
        conn.request('DELETE',path,headers={'Authorization':'Basic '+token})
        response=conn.getresponse()
        data=response.read(1048577)
        if len(data)>1048576 or response.status!=200: return False
        result=json.loads(data)
        return isinstance(result,dict) and result.get('statusCode')==200
    except (OSError,ValueError,http.client.HTTPException): return False
    finally: conn.close()

@app.post('/manager/engine-stop')
def engine_stop():
    # Owner only. Never allow arbitrary upstream addresses or app deletion.
    if g.role!='owner': abort(403)
    cfg=operations_policy()
    host,application=cfg.get('host',''),cfg.get('application','')
    name=request.form.get('stream','')
    if not list_names([name]) or request.form.get('confirm_name')!=name or request.form.get('confirm')!='yes': abort(400)
    camera=name.startswith('omxc-') and name[5:] in camera_sources() and allowed_operation(host,application,'camera_stop')
    approved=(cfg.get('terminate_all') is True or name in termination_names()) and allowed_operation(host,application,'terminate')
    if not (camera or approved): abort(403)
    try: path=stream_path(host,application,name)
    except ValueError: abort(400)
    password=request.form.get('password','')
    if len(password)>256: abort(400)
    now=int(time.time())
    with db() as c:
        c.execute('BEGIN IMMEDIATE')
        c.execute('DELETE FROM attempts WHERE at<?',(now-60,))
        if c.execute('SELECT count(*) FROM attempts').fetchone()[0]>=10: abort(429)
        c.execute('INSERT INTO attempts VALUES (?)',(now,))
    if not check_password_hash((ETC/'password.hash').read_text().strip(),password):
        audit('engine_stop_reauth_failed')
        abort(403)
    # Serialize destructive actions from the manager, not external API clients.
    with (AUTHDB.parent/'engine-control.lock').open('a') as lock:
        try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: abort(409)
        inventory=api_get(path.rsplit('/',1)[0])
        if not isinstance(inventory,list) or name not in inventory: abort(409)
        if operations_policy()!=cfg: abort(409)
        if camera and not approved:
            info=api_get(path)
            source=info.get('input',{}) if isinstance(info,dict) else {}
            if not isinstance(source,dict) or str(source.get('sourceType','')).lower()!='rtsppull':
                return Response('Camera source type could not be verified; no stop sent.',409,mimetype='text/plain')
        audit('engine_stop_requested')
        accepted=delete_stream_request(host,application,name)
        audit('engine_stop_accepted' if accepted else 'engine_stop_unconfirmed')
        observed=api_get(path.rsplit('/',1)[0]) if accepted else None
        observation=('Stream absent from refreshed inventory.' if name not in observed else 'Stream still present or reconnected.') if isinstance(observed,list) else 'Inventory not confirmed.'
    return render_template_string('<!doctype html><meta charset="utf-8"><h1>{{title}}</h1><p>{{message}}</p><a href="/manager/?page=engine-control">Return to PiStream Control</a>',title='Stop accepted' if accepted else 'Stop not confirmed',message=observation+' Publishers may reconnect.' if accepted else 'Check inventory before retrying.'),200 if accepted else 502

def camera_sources():
    try: cfg=read_json(ETC/'camera-sources.json')
    except (OSError,ValueError): return {}
    if not isinstance(cfg,dict): return {}
    result={}
    for name,url in list(cfg.items())[:32]:
        if not re.fullmatch(r'[a-z][a-z0-9_-]{0,31}',name) or not isinstance(url,str) or len(url)>1024 or any(ord(x)<33 or ord(x)==127 for x in url): continue
        try:
            parsed=urlsplit(url)
            addr=ipaddress.IPv4Address(parsed.hostname or '')
            if parsed.scheme!='rtsp' or parsed.fragment or not any(addr in ipaddress.IPv4Network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')): continue
            if parsed.port is not None and not 1<=parsed.port<=65535: continue
        except ValueError: continue
        result[name]=url
    return result

@app.post('/manager/camera-start')
def camera_start():
    cfg=operations_policy()
    host,application=cfg.get('host',''),cfg.get('application','')
    if not allowed_operation(host,application,'camera_pull'): abort(403)
    name=request.form.get('camera','')
    url=camera_sources().get(name)
    if not url or request.form.get('confirm')!='yes': abort(400)
    try: path=app_path(host,application)+'/streams'
    except ValueError: abort(400)
    inventory=api_get(path)
    if not isinstance(inventory,list) or len(inventory)>=32 or 'omxc-'+name in inventory: abort(409)
    conn=http.client.HTTPConnection('127.0.0.1',8081,timeout=5)
    status=502
    try:
        token=base64.b64encode((ETC/'api.token').read_bytes().strip()).decode('ascii')
        payload={'name':'omxc-'+name,'urls':[url],'properties':{'persistent':False}}
        conn.request('POST',path,body=json.dumps(payload).encode(),headers={'Authorization':'Basic '+token,'Content-Type':'application/json'})
        resp=conn.getresponse()
        status=resp.status
        raw=resp.read(1048577)
        if status==201 and (len(raw)>1048576 or json.loads(raw).get('statusCode')!=201): status=502
    except (OSError,ValueError,AttributeError,http.client.HTTPException): status=502
    finally: conn.close()
    audit('camera_start_http_'+str(status))
    return render_template_string('<!doctype html><meta charset="utf-8"><h1>Camera request: {{status}}</h1><p>{{msg}}</p><a href="/manager/?page=rtsp">Return to Camera Manager</a>',status=status,msg='Accepted; verify stream and playback.' if status==201 else 'Not confirmed; inspect inventory before retrying.'),200 if status==201 else 502

# Only finalized media explicitly exported by the root operator into a separate directory.
LIBRARY=BASE/'published-recordings'
def library_enabled():
    return operations_policy().get('library') is True and operations_policy().get('enabled') is True
def library_name(name):
    return isinstance(name,str) and bool(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}[.]mp4',name))
def library_rows():
    import stat
    if not library_enabled(): return []
    rows=[]
    try:
        with os.scandir(LIBRARY) as entries:
            for i,e in enumerate(entries):
                if i>=1000 or len(rows)>=200: break
                if not library_name(e.name) or not e.is_file(follow_symlinks=False): continue
                st=e.stat(follow_symlinks=False)
                if st.st_uid!=0 or st.st_mode&0o022 or st.st_nlink!=1 or not stat.S_ISREG(st.st_mode): continue
                rows.append({'name':e.name,'size':round(st.st_size/1048576,1),'time':datetime.datetime.fromtimestamp(st.st_mtime,datetime.timezone.utc).isoformat(timespec='seconds')})
    except OSError: return []
    return sorted(rows,key=lambda x:x['time'],reverse=True)
def open_recording(name):
    import stat
    if not library_enabled(): abort(403)
    if not library_name(name): abort(404)
    # Open through a fixed directory descriptor, refuse links and special files.
    fd=None
    try:
        directory=os.open(LIBRARY,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            ds=os.fstat(directory)
            if ds.st_uid!=0 or ds.st_mode&0o022: abort(403)
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
        finally: os.close(directory)
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022 or st.st_nlink!=1 or not 0<st.st_size<=2*1024**3: abort(404)
        f=os.fdopen(fd,'rb');fd=None
        return f,st.st_size
    except OSError: abort(404)
    finally:
        if fd is not None: os.close(fd)

def recording_range(value,size):
    if not value: return 0,size-1,False
    if size<=0 or len(value)>80: raise ValueError('Invalid range')
    m=re.fullmatch(r'bytes=([0-9]*)-([0-9]*)',value)
    if not m or not any(m.groups()): raise ValueError('Invalid range')
    left,right=m.groups()
    if not left:
        n=int(right)
        if n<=0: raise ValueError('Invalid suffix')
        return max(0,size-n),size-1,True
    start=int(left);end=min(int(right),size-1) if right else size-1
    if start>=size or start>end: raise ValueError('Unsatisfiable range')
    return start,end,True

@app.get('/manager/recording-download')
def recording_download():
    name=request.args.get('name','')
    f,size=open_recording(name)
    audit('recording_download')
    response=send_file(f,mimetype='video/mp4',as_attachment=True,download_name=name,conditional=False)
    response.content_length=size
    response.call_on_close(f.close)
    return response

@app.get('/manager/recording-play')
def recording_play():
    name=request.args.get('name','')
    f,size=open_recording(name)
    f.close()
    audit('recording_play')
    return render_template_string("""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Recording playback</title><style>body{background:#edf5fc;color:#244b70;font:16px system-ui;margin:24px}main{max-width:960px;margin:auto;background:white;padding:24px;border-radius:14px}video{width:100%;background:#142c40}a{color:#2875b5}h1{overflow-wrap:anywhere}</style></head><body><main><h1>{{name}}</h1><video controls playsinline preload="metadata" src="/manager/recording-media?name={{name|urlencode}}"></video><p>Browser playback requires compatible MP4 codecs. No autoplay.</p><a href="/manager/?page=library">Return to Recording Library</a> · <a href="/manager/recording-download?name={{name|urlencode}}">Download MP4</a></main></body></html>""",name=name)

@app.get('/manager/recording-media')
def recording_media():
    name=request.args.get('name','')
    f,size=open_recording(name)
    try: start,end,partial=recording_range(request.headers.get('Range',''),size)
    except ValueError:
        f.close()
        return Response(status=416,headers={'Content-Range':'bytes */'+str(size),'Accept-Ranges':'bytes'})
    length=end-start+1
    headers={'Accept-Ranges':'bytes','Content-Length':str(length),'Cross-Origin-Resource-Policy':'same-origin','Content-Disposition':'inline'}
    if partial: headers['Content-Range']='bytes '+str(start)+'-'+str(end)+'/'+str(size)
    if request.method=='HEAD':
        f.close()
        return Response(status=206 if partial else 200,mimetype='video/mp4',headers=headers)
    def chunks():
        try:
            f.seek(start)
            remaining=length
            while remaining>0:
                data=f.read(min(65536,remaining))
                if not data: break
                remaining-=len(data)
                yield data
        finally: f.close()
    response=Response(chunks(),status=206 if partial else 200,mimetype='video/mp4',headers=headers)
    response.call_on_close(f.close)
    return response

def push_targets():
    # Only root-provisioned, named destinations; never accept URLs or keys from HTTP forms.
    try: cfg=read_json(ETC/'push-targets.json')
    except (OSError,ValueError): return {}
    if not isinstance(cfg,dict): return {}
    result={}
    for name,target in list(cfg.items())[:32]:
        if not re.fullmatch(r'[a-z][a-z0-9_-]{0,31}',name) or not isinstance(target,dict): continue
        protocol=target.get('protocol')
        url=target.get('url')
        key=target.get('streamKey','')
        if protocol not in ('rtmp','srt') or not isinstance(url,str) or not isinstance(key,str) or len(url)>1024 or len(key)>512: continue
        if not url.startswith(protocol+'://') or any(ord(x)<33 or ord(x)==127 for x in url): continue
        # Root must additionally restrict network egress to approved receivers.
        if not isinstance(target.get('stream'),str) or not list_names([target['stream']]): continue
        result[name]={'protocol':protocol,'url':url,'streamKey':key,'stream':target['stream']}
    return result

def push_rows(data):
    if not isinstance(data,list): return []
    rows=[]
    for item in data[:100]:
        if not isinstance(item,dict): continue
        rid=item.get('id')
        if not isinstance(rid,str) or not re.fullmatch(r'omxp-[a-z][a-z0-9_-]{0,31}',rid): continue
        state=item.get('state','unknown')
        rows.append({'id':rid,'state':state[:40] if isinstance(state,str) else 'unknown'})
    return rows

@app.post('/manager/push-action')
def push_action():
    cfg=operations_policy()
    host,application=cfg.get('host',''),cfg.get('application','')
    if not allowed_operation(host,application,'push'): abort(403)
    name=request.form.get('target','')
    target=push_targets().get(name)
    action=request.form.get('action','')
    if not target or action not in ('start','stop') or request.form.get('confirm')!='yes': abort(400)
    try: path=app_path(host,application)
    except ValueError: abort(400)
    rid='omxp-'+name
    status,data=recording_request('pushes',host,application,{})
    if status!=200 or not isinstance(data,list): abort(409)
    existing=any(isinstance(x,dict) and x.get('id')==rid for x in data)
    if action=='start':
        if existing or len(data)>=4 or target['stream'] not in list_names(api_get(path+'/streams')): abort(409)
        status,_=recording_request('startPush',host,application,{'id':rid,'stream':{'name':target['stream'],'variantNames':[]},'protocol':target['protocol'],'url':target['url'],'streamKey':target['streamKey']})
    else:
        if not existing: abort(409)
        status,_=recording_request('stopPush',host,application,{'id':rid})
    audit('push_'+action+'_http_'+str(status))
    return render_template_string('<!doctype html><meta charset="utf-8"><h1>Push request: {{status}}</h1><p>{{msg}}</p><a href="/manager/?page=targets">Back to Restreaming</a>',status=status,msg='API accepted; verify receiver and task state.' if status==200 else 'Not confirmed. Inspect state before retrying.'),200 if status==200 else 502

def recording_request(action,host,application,payload):
    if action not in ('records','startRecord','stopRecord','pushes','startPush','stopPush'): raise ValueError('Invalid action')
    path=app_path(host,application)+':'+action
    conn=http.client.HTTPConnection('127.0.0.1',8081,timeout=3)
    try:
        token=base64.b64encode((ETC/'api.token').read_bytes().strip()).decode('ascii')
        conn.request('POST',path,body=json.dumps(payload).encode(),headers={'Authorization':'Basic '+token,'Content-Type':'application/json'})
        response=conn.getresponse()
        data=response.read(1048577)
        if len(data)>1048576: return 502,None
        if response.status!=200: return response.status,None
        result=json.loads(data)
        if not isinstance(result,dict) or result.get('statusCode')!=200: return 502,None
        return 200,result.get('response')
    except (OSError,ValueError,http.client.HTTPException): return 502,None
    finally: conn.close()

def recording_rows(data):
    rows=[]
    if not isinstance(data,list): return rows
    for item in data[:100]:
        if not isinstance(item,dict): continue
        rid=item.get('id')
        stream=item.get('stream')
        if not isinstance(rid,str) or not re.fullmatch(r'omx-[a-f0-9]{32}',rid): continue
        name=stream.get('name','') if isinstance(stream,dict) else ''
        state=item.get('state','unknown')
        if not isinstance(state,str): state='unknown'
        rows.append({'id':rid,'stream':name if isinstance(name,str) else '', 'state':state[:40]})
    return rows

@app.post('/manager/record-action')
def record_action():
    host=request.form.get('host','')
    application=request.form.get('app','')
    action=request.form.get('action','')
    if not allowed_operation(host,application,'recording'): abort(403)
    try: app_path(host,application)
    except ValueError: abort(400)
    if action=='start':
        stream=request.form.get('stream','')
        try: stream_path(host,application,stream)
        except ValueError: abort(400)
        if stream not in list_names(api_get(app_path(host,application)+'/streams')): abort(409)
        # Require separate persistent recording filesystem and operator-configured free-space threshold.
        path=Path('/var/lib/omnix-gostream/recordings')
        try:
            if not path.is_mount() or shutil.disk_usage(path).free<10*2**30: abort(409)
        except OSError: abort(409)
        status,data=recording_request('records',host,application,{})
        if status!=200 or not isinstance(data,list) or len(data)>=4: abort(409)
        rid='omx-'+secrets.token_hex(16)
        status,_=recording_request('startRecord',host,application,{'id':rid,'stream':{'name':stream}})
    elif action=='stop':
        if request.form.get('confirm')!='yes': abort(400)
        rid=request.form.get('id','')
        if not re.fullmatch(r'omx-[a-f0-9]{32}',rid): abort(400)
        status,data=recording_request('records',host,application,{'id':rid})
        if status!=200 or not any(row['id']==rid for row in recording_rows(data)): abort(409)
        status,_=recording_request('stopRecord',host,application,{'id':rid})
    else: abort(400)
    audit('record_'+action+'_http_'+str(status))
    return render_template_string('<!doctype html><meta charset="utf-8"><title>Recording operation</title><h1>Recording request: {{status}}</h1><p>{{message}}</p><a href="/manager/?page=recording">Return to Recording Manager</a>',status=status,message='Accepted by PiStream; verify task and media file.' if status==200 else 'Not confirmed. Inspect task state before retrying.'),200 if status==200 else 502

PLAYER_DIR=Path('/opt/omnix-gostream/player')
PLAYER_FILES={'ovenplayer.js','hls.js'}
def player_ready():
    return all((PLAYER_DIR/name).is_file() for name in PLAYER_FILES)
@app.get('/manager/player/<name>')
def player_asset(name):
    if name=='control.js': return Response(PLAYER_JS,mimetype='application/javascript')
    if name not in PLAYER_FILES or not (PLAYER_DIR/name).is_file(): abort(404)
    return send_file(PLAYER_DIR/name,mimetype='application/javascript',conditional=True)

PLAYER_JS=r"""(()=>{
const active=new Map();
function stop(tile){
 const p=active.get(tile);
 if(p){try{if(p.remove)p.remove();else{p.pause();p.removeAttribute('src');p.load();}}catch(e){}active.delete(tile);}
 tile.querySelector('.media-surface').replaceChildren();
 tile.querySelector('.media-status').textContent='Idle';
}
for(const tile of document.querySelectorAll('.media-tile')){
 const status=tile.querySelector('.media-status'), surface=tile.querySelector('.media-surface');
 tile.querySelector('.media-stop').addEventListener('click',()=>stop(tile));
 tile.querySelector('.media-start').addEventListener('click',()=>{
  stop(tile);
  const type=tile.querySelector('.media-protocol').value;
  const file=type==='webrtc'?tile.dataset.webrtc:tile.dataset.llhls;
  try{
   if(window.OvenPlayer){
    const p=OvenPlayer.create(surface.id,{autoStart:false,mute:true,sources:[{type,file}]});
    active.set(tile,p);
    p.on('error',()=>{status.textContent='Playback error. Check output URL, ICE, CORS and codec.';});
    status.textContent='Player ready; press Play.';
   }else if(type==='hls'){
    const v=document.createElement('video');v.controls=true;v.playsInline=true;v.muted=true;v.style.width='100%';
    if(!v.canPlayType('application/vnd.apple.mpegurl')){status.textContent='Install local player assets for this browser.';return;}
    v.src=file;surface.append(v);active.set(tile,v);status.textContent='Native HLS ready; press Play.';
   }else status.textContent='Install local PiStream playback assets first.';
  }catch(e){status.textContent='Player initialization failed.';}
 });
}
window.addEventListener('pagehide',()=>{for(const tile of active.keys())stop(tile);});
})();"""

def playback_urls(origin,application,stream):
    stream_path('default',application,stream)
    if not re.fullmatch(r'https://[A-Za-z0-9.-]+',origin): raise ValueError('Invalid playback origin')
    base=origin+':3334/'+quote(application,safe='')+'/'+quote(stream,safe='')
    return {'llhls':base+'/llhls.m3u8','webrtc':base.replace('https://','wss://',1)}

def playback_inventory(host,application,origin):
    if not host or not application: return []
    path=app_path(host,application)
    if host not in list_names(api_get()): return []
    if application not in list_names(api_get('/v1/vhosts/'+quote(host,safe='')+'/apps')): return []
    rows=[]
    for stream in list_names(api_get(path+'/streams')):
        rows.append(dict(playback_urls(origin,application,stream),name=stream))
    return rows

def engine_inventory():
    hosts=api_get()
    return hosts

def api_inventory(host='',application=''):
    hosts=api_get()
    if not host: return hosts
    if host not in list_names(hosts): return 'Virtual host not found or API unavailable'
    apps=api_get('/v1/vhosts/'+quote(host,safe='')+'/apps')
    if not application: return apps
    if application not in list_names(apps): return 'Application not found or API unavailable'
    return api_get('/v1/vhosts/'+quote(host,safe='')+'/apps/'+quote(application,safe='')+'/streams')

def readiness_checks():
    rows=[]
    def add(name,status,detail):
        rows.append({'name':name,'status':status,'detail':detail})
    add('Management application','PASS','Authenticated request reached the application')
    try:
        age=max(0,int(time.time()-(BASE/'snapshot.json').stat().st_mtime))
        snapshot=read_json(BASE/'snapshot.json')
        valid=isinstance(snapshot,dict) and bool(re.fullmatch(r'[a-f0-9]{64}',str(snapshot.get('sha256',''))))
        add('Configuration snapshot','PASS' if valid and age<=120 else 'WARN','Age: '+str(age)+' seconds; configuration hash '+('present' if valid else 'missing'))
    except (OSError,ValueError): add('Configuration snapshot','WARN','Snapshot unavailable')
    try:
        with sqlite3.connect('file:'+str(AUTHDB)+'?mode=ro',uri=True,timeout=2) as c:
            c.execute('SELECT 1 FROM sessions LIMIT 1').fetchall()
            add('Authentication database','PASS','Read query succeeded')
            tables={r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            enabled=0
            if 'user_mfa' in tables: enabled=c.execute('SELECT count(*) FROM user_mfa').fetchone()[0]
            root=(ETC/'totp.secret').exists()
            owner_db='user_mfa' in tables and c.execute("SELECT 1 FROM user_mfa WHERE username='admin'").fetchone() is not None
            add('Owner MFA','WARN' if root==owner_db else 'PASS','Conflicting MFA sources' if root and owner_db else ('Configured' if root or owner_db else 'Not enrolled'))
            add('Database MFA enrollments','INFO',str(enabled)+' accounts')
    except sqlite3.Error: add('Authentication database','FAIL','Read query failed')
    try:
        with sqlite3.connect('file:'+str(ANALYTICS)+'?mode=ro',uri=True,timeout=2) as c:
            ts=c.execute('SELECT max(ts) FROM samples').fetchone()[0]
        age=max(0,int(time.time()-ts)) if ts else None
        add('Telemetry freshness','PASS' if age is not None and age<=180 else 'WARN',str(age)+' seconds since last sample' if age is not None else 'No samples')
    except (sqlite3.Error,TypeError): add('Telemetry freshness','WARN','Collector database not readable')
    _,policy_status=load_operations_policy()
    add('Operations policy','PASS' if policy_status=='Enabled' else 'WARN',policy_status)
    data=api_get()
    add('Private PiStream REST API','PASS' if isinstance(data,list) else 'WARN',str(len(data))+' virtual hosts returned' if isinstance(data,list) else 'Not available or not configured')
    cert=cert_status()
    days=cert.get('days_remaining')
    add('Local HTTPS certificate','PASS' if isinstance(days,int) and days>30 else 'WARN',str(days)+' days remaining' if isinstance(days,int) else 'Local TLS verification unavailable')
    add('Self-hosted media libraries','PASS' if player_ready() else 'WARN','Files present; playback still requires testing' if player_ready() else 'Player assets missing')
    try:
        import qrcode
        from PIL import Image
        add('MFA QR dependencies','PASS','Imports succeeded')
    except ImportError: add('MFA QR dependencies','FAIL','Install python3-qrcode and python3-pil')
    free=shutil.disk_usage('/').free/2**30
    add('Root filesystem free space','PASS' if free>=10 else 'WARN',str(round(free,1))+' GiB free')
    add('Media-plane acceptance','MANUAL','Test ingest, browser playback, recording and approved push/pull in staging')
    add('External network controls','MANUAL','Verify API isolation, firewall, TLS and approved egress from an independent host')
    return rows

def host_metrics():
    result=metrics()
    try:
        counters=Path('/proc/stat').read_text().splitlines()
        result['CPU counters']=[{'core':line.split()[0],'total':sum(map(int,line.split()[1:9])),'idle':sum(map(int,line.split()[4:6])),'steal':int(line.split()[8])} for line in counters if re.match(r'^cpu[0-9]+ ',line)]
        result['Network counters']=[{'interface':line.split(':')[0].strip(),'rx':int(line.split(':')[1].split()[0]),'tx':int(line.split(':')[1].split()[8]),'rx_dropped':int(line.split(':')[1].split()[3]),'tx_dropped':int(line.split(':')[1].split()[11])} for line in Path('/proc/net/dev').read_text().splitlines()[2:] if ':' in line]
    except (OSError,ValueError,IndexError): pass
    return result

def cert_status():
    try:
        origin=(ETC/'origin').read_text().strip()
        domain=origin.removeprefix('https://')
        if not re.fullmatch(r'[A-Za-z0-9.-]+',domain): return {}
        import socket
        with socket.create_connection(('127.0.0.1',443),timeout=3) as sock:
            with ssl.create_default_context().wrap_socket(sock,server_hostname=domain) as tls:
                cert=tls.getpeercert()
        expiry=ssl.cert_time_to_seconds(cert['notAfter'])
        return {'domain':domain,'expires':cert['notAfter'],'days_remaining':int((expiry-time.time())/86400)}
    except (OSError,ValueError,KeyError): return {'status':'TLS inspection unavailable'}

@app.get('/manager/metrics')
def metric_json():
    return jsonify(host_metrics())

ANALYTICS=BASE/'analytics'/'metrics.sqlite3'
def report_rows(days):
    if days not in (1,7,30,90): raise ValueError('Invalid period')
    if not ANALYTICS.is_file(): return []
    bucket=3600 if days==1 else 86400
    with sqlite3.connect('file:'+str(ANALYTICS)+'?mode=ro',uri=True,timeout=3) as c:
        c.row_factory=sqlite3.Row
        return [dict(row) for row in c.execute('SELECT (ts / ?) * ? AS ts,count(*) AS samples,round(avg(cpu),2) AS cpu,round(max(cpu),2) AS peak_cpu,round(avg(steal),2) AS steal,round(avg(ram),2) AS ram,round(max(disk),2) AS disk,round(avg(rx),2) AS rx,round(avg(tx),2) AS tx FROM samples WHERE ts>=? GROUP BY ts / ? ORDER BY 1 DESC LIMIT 100',(bucket,bucket,int(time.time())-days*86400,bucket))]
def read_report(days):
    try: return report_rows(days)
    except (OSError,sqlite3.Error): return []

@app.get('/manager/report.csv')
def report_csv():
    try: days=int(request.args.get('days','7')); rows=report_rows(days)
    except ValueError: abort(400)
    except sqlite3.Error: abort(503)
    out=io.StringIO()
    cols=['ts','samples','cpu','peak_cpu','steal','ram','disk','rx','tx']
    writer=csv.DictWriter(out,fieldnames=cols)
    writer.writeheader()
    writer.writerows(rows)
    audit('report_export')
    return Response(out.getvalue(),mimetype='text/csv',headers={'Content-Disposition':'attachment; filename="gostream-report.csv"'})

def ai_config():
    cfg=read_json(ETC/'local-ai.json')
    ip=ipaddress.ip_address(cfg['host'])
    allowed=(ipaddress.ip_network('10.0.0.0/8'),ipaddress.ip_network('172.16.0.0/12'),ipaddress.ip_network('192.168.0.0/16'),ipaddress.ip_network('127.0.0.0/8'))
    if ip.version!=4 or not any(ip in n for n in allowed): raise ValueError('Private IPv4 required')
    port=cfg['port']
    if type(port)!=int or not 1<=port<=65535: raise ValueError('Invalid port')
    model=cfg['model']
    if not isinstance(model,str) or not re.fullmatch(r'[A-Za-z0-9_.:/-]{1,128}',model): raise ValueError('Invalid model')
    mode=cfg.get('mode','ollama')
    if mode not in ('ollama','openai'): raise ValueError('Invalid mode')
    return str(ip),port,model,mode

def ai_analyze():
    host,port,model,mode=ai_config()
    rows=report_rows(1)[:24]
    if not rows: raise ValueError('No telemetry collected')
    messages=[{'role':'system','content':'Analyze only provided host telemetry. Reply in Thai with evidence, limitations and cautious recommendations. No commands or configuration execution. Distinguish host utilization from PiStream performance.'},{'role':'user','content':json.dumps(rows)}]
    payload={'model':model,'messages':messages,'stream':False}
    if mode=='ollama': payload['options']={'num_predict':500}
    else: payload['max_tokens']=500
    conn=http.client.HTTPConnection(host,port,timeout=8)
    try:
        conn.request('POST','/api/chat' if mode=='ollama' else '/v1/chat/completions',body=json.dumps(payload).encode(),headers={'Content-Type':'application/json'})
        response=conn.getresponse()
        if response.status!=200: raise ValueError('AI response failed')
        raw=response.read(131073)
        if len(raw)>131072: raise ValueError('Response too large')
        result=json.loads(raw)
        answer=result['message']['content'] if mode=='ollama' else result['choices'][0]['message']['content']
        if not isinstance(answer,str): raise ValueError('Invalid AI response')
        return answer[:12000]
    finally: conn.close()

@app.post('/manager/ai/analyze')
def analyze():
    # A global cooldown bounds workload across Gunicorn workers.
    now=int(time.time())
    with db() as c:
        c.execute('CREATE TABLE IF NOT EXISTS ai_requests (id INTEGER PRIMARY KEY,ts INTEGER)')
        c.execute('BEGIN IMMEDIATE')
        last=c.execute('SELECT ts FROM ai_requests WHERE id=1').fetchone()
        if last and now-last[0]<60: abort(429)
        c.execute('INSERT OR REPLACE INTO ai_requests VALUES (1,?)',(now,))
    try: answer=ai_analyze()
    except (OSError,ValueError,KeyError,TypeError,IndexError,sqlite3.Error,http.client.HTTPException): answer='AI unavailable or telemetry not ready. Check server-side configuration.'
    audit('ai_analysis_requested')
    return render_template_string('<!doctype html><meta charset="utf-8"><title>AI analysis</title><style>body{font:16px system-ui;background:#edf5fc;color:#244b70;padding:30px;max-width:900px;margin:auto}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:white;padding:25px;border-radius:12px}</style><h1>Local AI — advisory only</h1><pre>{{answer}}</pre><a href="/manager/?page=ai">Back to Local AI</a>',answer=answer)

@app.get('/manager/')
def index():
    page=request.args.get('page','dashboard')
    labels={k:v for group in PAGES.values() for k,v in group}
    if page not in labels: abort(404)
    try: snapshot=read_json(BASE/'snapshot.json')
    except (OSError,ValueError): snapshot={'status':'Snapshot unavailable'}
    if not isinstance(snapshot,dict): snapshot={'status':'Invalid snapshot'}
    host=request.args.get('host','')
    application=request.args.get('app','')
    inventory=None
    if page=='hosts':
        host=application=''
        inventory=api_inventory()
    elif page=='apps':
        application=''
        inventory=api_inventory(host) if host else 'Select a virtual host first'
    elif page=='streams': inventory=api_inventory(host,application) if host and application else 'Select a virtual host and application first'
    stream=request.args.get('stream','')
    detail,stats={},{}
    if page=='detail' and all((host,application,stream)):
        try: detail,stats=stream_details(host,application,stream)
        except ValueError: abort(400)
    days=7
    if page=='history':
        try: days=int(request.args.get('days','7'))
        except ValueError: abort(400)
        if days not in (1,7,30,90): abort(400)
    history=read_report(days) if page=='history' else []
    policy=operations_policy()
    rh=policy.get('host',''); ra=policy.get('application','')
    record_enabled=False; record_rows=[]; record_streams=[]; record_status='Disabled by root policy'
    if page=='recording' and allowed_operation(rh,ra,'recording'):
        try:
            rp=app_path(rh,ra)
            record_enabled=True
            status,data=recording_request('records',rh,ra,{})
            record_rows=recording_rows(data)
            record_streams=list_names(api_get(rp+'/streams'))
            record_status='API available' if status==200 else 'API unavailable / HTTP '+str(status)
        except ValueError: record_status='Invalid root policy'
    cameras=[]; camera_status='Disabled by root policy'
    if page=='rtsp' and allowed_operation(rh,ra,'camera_pull'):
        try:
            names=api_get(app_path(rh,ra)+'/streams')
            cameras=[{'name':n,'active':'omxc-'+n in names if isinstance(names,list) else False} for n in camera_sources()]
            camera_status='API available' if isinstance(names,list) else 'API unavailable'
        except ValueError: camera_status='Invalid root policy'
    target_rows=[]; push_status='Disabled by root policy'; push_tasks=[]
    if page=='targets' and allowed_operation(rh,ra,'push'):
        try:
            app_path(rh,ra)
            target_rows=[{'name':n,'protocol':t['protocol'],'stream':t['stream']} for n,t in push_targets().items()]
            status,data=recording_request('pushes',rh,ra,{})
            push_tasks=push_rows(data)
            push_status='API available' if status==200 else 'API unavailable / HTTP '+str(status)
        except ValueError: push_status='Invalid root policy'
    origin=(ETC/'origin').read_text().strip()
    playback=[]
    channels=4
    if page in ('player','multiview'):
        try: channels=int(request.args.get('channels','4'))
        except ValueError: abort(400)
        if channels not in (1,4,9,16): abort(400)
        if not host or not application:
            cfg=operations_policy()
            host=cfg.get('host','')
            application=cfg.get('application','')
        try: playback=playback_inventory(host,application,origin)
        except (ValueError,TypeError): playback=[]
        if page=='player':
            playback=[p for p in playback if not stream or p['name']==stream][:1]
        else: playback=playback[:channels]
    lang=session.get('lang','en')
    localized={TH_NAV.get(group,group) if lang=='th' else group:[(k,TH_NAV.get(k,v) if lang=='th' else v) for k,v in items if page_allowed(g.role,k)] for group,items in PAGES.items()}
    localized={group:items for group,items in localized.items() if items}
    security_info=account_security() if page in ('account','security') else (False,[])
    engine_rows,engine_status=engine_control_rows() if page=='engine-control' else ([], '')
    _,policy_status=load_operations_policy()
    public_snapshot={k:snapshot[k] for k in ('sha256','running','network','restart_count','server_type','llhls','status') if k in snapshot}
    public_snapshot['engine']='PiStream'
    fields=snapshot.get('llhls')
    if not isinstance(fields,dict): fields={'segment':3,'chunk':0.5,'count':3}
    return render_template_string(PAGE, usage=usage_dashboard() if page=='dashboard' else {}, usage_refresh=request.args.get('refresh')=='1', engine_rows=engine_rows, engine_status=engine_status, policy_status=policy_status, version=VERSION, readiness=readiness_checks() if page=='readiness' else [], personal_mfa=security_info[0], personal_sessions=security_info[1], cameras=cameras, camera_status=camera_status, library_files=library_rows() if page=='library' else [], library_ready=library_enabled(), target_rows=target_rows, push_tasks=push_tasks, push_status=push_status, channels=channels, player_ready=player_ready(), logo=brand_asset_exists('logo'), favicon=brand_asset_exists('favicon'), current_role=g.role, current_user=g.username, users=accounts_list() if page=='users' else [], playback=playback, brand=branding(), lang=lang, events=audit_rows() if page=='audit' else [], history=history, record_enabled=record_enabled, record_rows=record_rows, record_streams=record_streams, record_status=record_status, rh=rh, ra=ra, days=days, ai_ready=(ETC/'local-ai.json').is_file(), page=page, title=TH_NAV.get(page,labels[page]) if lang=='th' else labels[page], pages=localized, metrics=metrics() if page!='dashboard' else {}, snapshot=snapshot, public_snapshot=public_snapshot, fields=fields,csrf=session['csrf'],mfa=(ETC/'totp.secret').exists(),inventory=inventory,stream=stream,detail=detail,stats=stats,names=list_names(inventory),host=host,application=application,cert=cert_status() if page=='ssl' else {},origin=(ETC/'origin').read_text().strip())

@app.post('/manager/draft')
def draft():
    audit('llhls_draft_requested')
    try:
        data=validate(request.form)
        snapshot=read_json(BASE/'snapshot.json')
        data['sha256']=snapshot['sha256']
    except (ValueError,KeyError,OSError): abort(400)
    return Response(json.dumps(data,indent=2),mimetype='application/json',headers={'Content-Disposition':'attachment; filename="gostream-draft.json"'})

@app.get('/manager/ui.js')
def ui_script():
    return Response(JS,mimetype='application/javascript')

PAGE = r"""<!doctype html>
<html lang="{{lang}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{title}} | {{brand.name}}</title>{% if favicon %}<link rel="icon" type="image/png" href="/manager/brand/favicon.png">{% endif %}<style>
:root{--ink:#173754;--muted:#647e96;--blue:#2875b5;--border:#dce8f3;--bg:#f2f7fc}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px system-ui,sans-serif}a{color:var(--blue);text-decoration:none}header{height:74px;background:#fff;border-bottom:1px solid var(--border);display:flex;justify-content:space-between;align-items:center;padding:0 28px;position:sticky;top:0;z-index:2}.brand{font-size:24px;font-weight:800;letter-spacing:-1px;color:#205d92}.brand span{color:#75b5e3}.sub{font-size:10px;letter-spacing:1.3px;color:var(--muted)}.shell{display:grid;grid-template-columns:244px minmax(0,1fr);min-height:calc(100vh - 74px)}aside{background:#e8f1fa;border-right:1px solid var(--border);padding:18px 12px}aside h4{font-size:10px;text-transform:uppercase;letter-spacing:1.5px;color:#718da6;margin:21px 12px 8px}aside a{display:block;padding:10px 13px;border-radius:8px;color:#365a79;margin:2px 0}aside a.active,aside a:hover{background:#cce3f8;color:#185c93;font-weight:700}main{padding:28px;max-width:1500px;width:100%;margin:0 auto}h1{font-size:30px;letter-spacing:-.8px;margin:6px 0}h2{font-size:17px;margin:0 0 16px}p{line-height:1.65}.muted,small{color:var(--muted)}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:16px;margin:24px 0}.tile,.panel{background:white;border:1px solid var(--border);border-radius:14px;padding:22px;box-shadow:0 3px 12px #366b9610}.tile strong{display:block;font-size:28px;color:#276ca4;margin-top:9px;font-variant-numeric:tabular-nums}.panel{margin:18px 0}.pill{display:inline-block;background:#e4f3ec;color:#217957;border-radius:20px;padding:7px 13px;font-size:12px}.notice{background:#edf5fd;border-left:3px solid #79aed9;padding:14px;border-radius:6px;line-height:1.6}table{border-collapse:collapse;width:100%}td,th{padding:13px 8px;text-align:left;border-bottom:1px solid #e7eef5;overflow-wrap:anywhere}th{color:var(--muted);font-size:12px}pre{white-space:pre-wrap;overflow-wrap:anywhere;font:12px monospace;background:#f3f7fc;padding:14px;border-radius:8px}label{display:block;margin:12px 0;color:#365b7c}input,select{display:block;width:100%;max-width:480px;padding:11px;margin-top:6px;border:1px solid #b9d0e5;border-radius:8px;background:#fbfdff;font:inherit;color:var(--ink)}button,.button{display:inline-block;border:0;border-radius:8px;padding:11px 17px;background:#307bb6;color:white;font:inherit;cursor:pointer}.cores{display:grid;grid-template-columns:repeat(auto-fit,minmax(68px,1fr));gap:8px}.core{background:#e7f1fa;border-radius:6px;padding:10px;text-align:center;font-size:12px}.core b{display:block;margin-top:5px}.meter{height:8px;background:#dceaf6;border-radius:10px;overflow:hidden;margin-top:6px}.meter i{display:block;height:100%;background:#6ca9d8}.split{display:grid;grid-template-columns:1fr 1fr;gap:16px}.split .panel{margin:0}footer{color:var(--muted);font-size:12px;margin:28px 0} @media(max-width:800px){.shell{grid-template-columns:1fr}aside{display:flex;overflow:auto;gap:6px;padding:8px}aside h4{display:none}aside a{white-space:nowrap}main{padding:16px}.split{grid-template-columns:1fr}header{padding:0 15px}.brand{font-size:20px}}
/* Production navigation and control layout */
body{font-size:15px}.shell{grid-template-columns:268px minmax(0,1fr)}aside{padding:16px 12px;position:sticky;top:74px;height:calc(100vh - 74px);overflow-y:auto;align-self:start}aside .nav-group{margin:0 0 18px}aside h4{display:block;margin:0 0 7px;padding:10px 13px;background:#285c87;color:#fff;border-radius:7px;font-size:13px;font-weight:800;letter-spacing:.35px;text-transform:none;line-height:1.4}aside a{font-size:14px;font-weight:550;padding:10px 13px;border-left:3px solid transparent;line-height:1.45}aside a.active{border-left-color:#216ba4;background:#d0e5f7;color:#154a76;font-weight:750}aside a:hover{background:#d8e9f9}a:focus-visible,button:focus-visible,input:focus-visible,select:focus-visible{outline:3px solid #1769a5;outline-offset:3px}button:hover,.button:hover{background:#205c8b}button:disabled{opacity:.5;cursor:not-allowed}button,.button{min-height:42px;vertical-align:middle}.button.secondary{background:#e4eff9;color:#174f7c;border:1px solid #b4d1e8}.button.secondary:hover{background:#d0e5f7}button.danger{background:#a53337}button.danger:hover{background:#81272b}.actions{display:flex;gap:10px;flex-wrap:wrap;margin:12px 0}label.check{display:flex;align-items:center;gap:9px}input[type=checkbox]{display:inline-block;width:18px;height:18px;max-width:none;vertical-align:middle;margin:0 7px 0 0}header{gap:12px}header>div:last-child{display:flex;align-items:center;gap:8px;flex-wrap:wrap;justify-content:flex-end}header .pill{overflow-wrap:anywhere}main{min-width:0}.panel{overflow-x:auto}table{min-width:0}td form{min-width:150px}a:hover{text-decoration:underline}aside a:hover,.button:hover{text-decoration:none}
@media(max-width:800px){header{height:auto;min-height:74px;position:static;flex-wrap:wrap;padding:14px}header>div:last-child{justify-content:flex-start}.shell{grid-template-columns:minmax(0,1fr)}aside{position:static;height:auto;max-height:300px;display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:8px;overflow:auto;padding:10px}aside h4{display:block}aside a{white-space:normal;padding:8px 10px}.nav-group{min-width:0}main{padding:14px}.panel{padding:15px}h1{font-size:24px}table{font-size:13px}td,th{padding:9px 6px}}
/* Usage dashboard only */
.usage-head{display:flex;justify-content:space-between;align-items:flex-start;flex-wrap:wrap;gap:10px}.usage-head h2{margin-bottom:4px}.usage-head p{margin:5px 0}.usage-state{font-size:12px}.usage-kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,160px),1fr));gap:12px;margin:18px 0}.usage-kpi{border-top:3px solid #6ba6d3;padding:18px}.usage-kpi strong{margin:10px 0 5px;font-variant-numeric:tabular-nums}.usage-split{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}.usage-split .panel{margin:0;min-width:0}.usage-protocol{display:grid;grid-template-columns:90px minmax(30px,1fr) minmax(35px,auto);align-items:center;gap:10px;padding:9px 0}.usage-protocol meter{width:100%;height:18px;accent-color:#2875b5}.usage-protocol strong{text-align:right;font-variant-numeric:tabular-nums}.usage-actions{margin:0}.usage-actions .button{font-size:13px;padding:9px 12px}.usage-head .actions{margin:0}@media(max-width:1000px){.usage-split{grid-template-columns:minmax(0,1fr)}}@media(max-width:480px){.usage-kpis{grid-template-columns:repeat(2,minmax(0,1fr))}.usage-kpi{padding:12px}.usage-kpi strong{font-size:20px}.usage-protocol{grid-template-columns:70px minmax(20px,1fr) auto;gap:6px}}
/* Final 1.0 visual system */
:root{--ink:#193b58;--blue:#246a9f;--muted:#526e86}
.shell{grid-template-columns:284px minmax(0,1fr)}
header{height:auto;min-height:84px;position:static;padding:14px 24px;align-items:center;flex-wrap:wrap}
header>div:first-child{flex:1 1 250px;min-width:0}
header>div:last-child{flex:0 1 auto}
.brand{font-size:clamp(20px,2.2vw,27px);letter-spacing:0;overflow-wrap:anywhere}
.sub{font-size:11px;letter-spacing:.5px;overflow-wrap:anywhere}
aside{top:0;height:100vh;padding:18px 14px}
.nav-title{font-size:12px;font-weight:700;color:#466780;margin:3px 10px 16px;letter-spacing:.7px}
aside .nav-group{margin:0 0 22px;min-width:0}
aside h4{background:#234f77;color:#fff;font-size:15px;font-weight:800;letter-spacing:.25px;padding:12px 14px;margin:0 0 8px;border-left:4px solid #83c0ec;border-radius:6px;box-shadow:0 2px 4px #244f7720}
aside a{font-size:14px;font-weight:550;min-height:42px;display:flex;align-items:center;padding:10px 12px}
aside a.active{background:#c6e0f4;border-left-color:#17669e;font-weight:750}
main{padding:26px clamp(14px,2.4vw,30px);overflow-wrap:anywhere}
.tile strong{font-size:clamp(20px,2.1vw,28px);overflow-wrap:anywhere}
.grid,.split{min-width:0}.split{grid-template-columns:repeat(2,minmax(0,1fr))}
.panel{min-width:0}.actions{align-items:center;gap:8px}
button,.button{min-height:44px;line-height:1.4;font-weight:650;text-align:center;max-width:100%;white-space:normal}
button:focus-visible,summary:focus-visible,a:focus-visible{outline-offset:2px}
input,select{min-width:0}.engine-table td{vertical-align:top}.stop-disclosure{min-width:0}
.stop-disclosure summary{display:inline-block;cursor:pointer;color:#8d292d;background:#fff1f1;border:1px solid #e2b6b8;border-radius:7px;padding:11px 14px;font-weight:650;min-height:44px}
.stop-disclosure summary:hover{background:#f9dfe0}
.stop-disclosure[open] summary{margin-bottom:6px}
.stop-disclosure form{padding:8px 0;max-width:420px}
label.check{align-items:flex-start}label.check input{flex:none;margin-top:2px}
.skip-link{position:absolute;left:8px;top:-100px;background:white;padding:12px;z-index:10}
.skip-link:focus{top:8px}
@media(max-width:1000px){.shell{grid-template-columns:minmax(0,1fr)}aside{position:static;height:auto;max-height:320px;display:grid;grid-template-columns:repeat(auto-fit,minmax(155px,1fr));gap:12px;padding:12px}.nav-title{grid-column:1/-1;margin:0 0 2px}aside .nav-group{margin:0}aside h4{font-size:15px}aside a{white-space:normal}main{padding:16px}.split{grid-template-columns:minmax(0,1fr)}header{padding:12px 15px}header>div:last-child{justify-content:flex-start}.panel{padding:15px}h1{font-size:25px}}
@media(max-width:480px){aside{grid-template-columns:repeat(2,minmax(0,1fr));max-height:260px;gap:8px}aside h4{font-size:14px;padding:9px 8px}aside a{font-size:13px;padding:8px}.grid{grid-template-columns:minmax(0,1fr)}.panel{padding:12px}.engine-table td form{min-width:0}.engine-table th:nth-child(2),.engine-table td:nth-child(2){display:none}header .pill{font-size:11px}main{padding:12px}td,th{padding:8px 5px}.actions .button{flex:1 1 auto}}
</style></head><body><a class="skip-link" href="#main-content">Skip to main content</a><header><div><div class="brand">{% if logo %}<img src="/manager/brand/logo.png" alt="Logo" style="max-width:90px;max-height:40px;vertical-align:middle">{% endif %} {{brand.name}}</div><div class="sub">{{brand.subtitle}} · Powered by PiStream</div></div><div><form action="/manager/language" method="post" style="display:inline"><input type="hidden" name="csrf" value="{{csrf}}"><button name="lang" value="{{'en' if lang=='th' else 'th'}}" style="padding:7px">{{'EN' if lang=='th' else 'ไทย'}}</button></form> <span class="pill">{{current_user}} · {{current_role}}</span> <small>{{version}}</small><form action="/manager/logout" method="post" style="display:inline"><input type="hidden" name="csrf" value="{{csrf}}"><button style="padding:7px 12px;margin-left:8px">Sign out</button></form></div></header><div class="shell"><aside aria-label="Navigation"><div class="nav-title">{{'เมนูระบบ' if lang=='th' else 'Management menu'}}</div>{% for group,items in pages.items() %}<section class="nav-group"><h4>{{group}}</h4>{% for key,label in items %}<a class="{{'active' if page==key else ''}}" {% if page==key %}aria-current="page"{% endif %} href="/manager/?page={{key}}">{{label}}</a>{% endfor %}</section>{% endfor %}</aside><main id="main-content"><small>Management Console / {{title}}</small><h1>{{title}}</h1><p class="muted">PiStream management · {{origin}} · Engine compatibility 0.20.0</p>
{% if page=='dashboard' %}
<div class="usage-head panel"><div><h2>Streaming Usage Overview</h2><p class="muted">{{usage.host}} / {{usage.application}} · Application statistics from private PiStream API</p><p class="usage-state"><strong>{{usage.status}}</strong> · Requested at {{usage.sampled}}</p></div><div class="actions"><a class="button secondary" href="/manager/?page=dashboard{% if usage_refresh %}&amp;refresh=1{% endif %}">Refresh now</a><a class="button secondary" href="/manager/?page=dashboard{% if not usage_refresh %}&amp;refresh=1{% endif %}">{{'Pause auto-refresh' if usage_refresh else 'Auto-refresh 30s'}}</a></div></div>
{% if usage.status!='Available' %}<p class="notice">Some PiStream data is unavailable. A dash means unknown, not zero. Check private API connectivity and the configured application.</p>{% endif %}
<div class="usage-kpis">
{% for label,value,unit in [('Active input streams',usage.stream_count,'streams'),('Current sessions',usage.counters.totalConnections,'connections'),('Peak concurrent sessions',usage.counters.maxTotalConnections,'since statistics reset'),('Total data received',usage.counters.totalBytesIn,'GB'),('Total data delivered',usage.counters.totalBytesOut,'GB')] %}
<div class="tile usage-kpi"><small>{{label}}</small><strong>{% if value is none %}—{% elif unit=='GB' %}{{'%.3f'|format(value/1000000000)}}{% else %}{{'{:,}'.format(value)}}{% endif %}</strong><small>{{unit}}</small></div>
{% endfor %}
</div>
<div class="usage-split">
<section class="panel"><h2>Connections by delivery protocol</h2><p class="muted">Current sessions; bars relative to the largest reported protocol.</p>
{% for protocol in usage.protocols %}<div class="usage-protocol"><span>{{protocol.label}}</span><meter min="0" max="100" value="{{protocol.percent}}" aria-label="{{protocol.label}} relative connections"></meter><strong>{{'{:,}'.format(protocol.count) if protocol.count is not none else '—'}}</strong></div>{% else %}<p class="notice">No protocol statistics returned.</p>{% endfor %}
</section>
<section class="panel"><h2>Traffic & session statistics</h2><table>
<tr><th>Metric</th><th>Value</th></tr><tr><td>Received bytes</td><td>{{'{:,}'.format(usage.counters.totalBytesIn) if usage.counters.totalBytesIn is not none else '—'}}</td></tr><tr><td>Delivered bytes</td><td>{{'{:,}'.format(usage.counters.totalBytesOut) if usage.counters.totalBytesOut is not none else '—'}}</td></tr>
{% for key,label in [('createdTime','Statistics created'),('lastUpdatedTime','Last engine update'),('lastRecvTime','Last received data'),('lastSentTime','Last delivered data'),('maxTotalConnectionTime','Peak session time')] %}<tr><td>{{label}}</td><td>{{usage.times.get(key,'—')}}</td></tr>{% endfor %}</table><small>Engine-reported cumulative counters; not a daily or billing-period total. Sessions are not unique people.</small></section>
</div>
<section class="panel"><div class="usage-head"><div><h2>Active Stream Inventory</h2><p class="muted">Incoming streams in {{usage.host}} / {{usage.application}}. Inspect individual stream statistics or open playback.</p></div><div class="actions"><a class="button secondary" href="/manager/?page=streams&amp;host={{usage.host|urlencode}}&amp;app={{usage.application|urlencode}}">All incoming streams</a><a class="button secondary" href="/manager/?page=multiview&amp;host={{usage.host|urlencode}}&amp;app={{usage.application|urlencode}}">Multi-view</a></div></div>
<table><thead><tr><th>Stream</th><th>Status</th><th>Actions</th></tr></thead><tbody>{% for name in usage.streams %}<tr><td><strong>{{name}}</strong></td><td>Present</td><td><div class="actions usage-actions"><a class="button secondary" href="/manager/?page=detail&amp;host={{usage.host|urlencode}}&amp;app={{usage.application|urlencode}}&amp;stream={{name|urlencode}}">Statistics</a><a class="button secondary" href="/manager/?page=player&amp;host={{usage.host|urlencode}}&amp;app={{usage.application|urlencode}}&amp;stream={{name|urlencode}}">Playback</a></div></td></tr>{% else %}<tr><td colspan="3">{{'No active streams' if usage.inventory_ok and usage.stream_count==0 else 'No displayable stream names returned'}}</td></tr>{% endfor %}</tbody></table>
{% if usage.omitted %}<p class="muted">{{usage.omitted}} entries omitted (display limit 50 or unsupported names).</p>{% endif %}
</section>
<div class="panel"><h2>Operations shortcuts</h2><div class="actions"><a class="button secondary" href="/manager/?page=monitor">Server Monitor</a>{% if current_role in ('owner','admin') %}<a class="button secondary" href="/manager/?page=engine-control">PiStream Control</a><a class="button secondary" href="/manager/?page=library">Recording Library</a><a class="button secondary" href="/manager/?page=readiness">Production Readiness</a>{% endif %}</div><p class="muted">This dashboard is read-only. Host CPU, memory, disk and network telemetry remain in Server Monitor. Historical usage is not collected by this release.</p></div>
{% if usage_refresh %}<div id="usage-auto-refresh" aria-live="polite" class="muted">Auto-refresh every 30 seconds while this tab is visible.</div><script src="/manager/ui.js" defer></script>{% endif %}
{% elif page=='monitor' %}
<div class="grid">{% for k,v in metrics.items() %}<div class="tile"><small>{{k}}</small><strong>{{v}}</strong></div>{% endfor %}</div>
<div class="split"><div class="panel"><h2>PiStream status</h2><p><span class="pill">{{'Running (snapshot)' if snapshot.get('running') else 'Unknown / stopped'}}</span></p><p>Network: {{snapshot.get('network','Unknown')}}</p><p>Restart count: {{snapshot.get('restart_count','Unknown')}}</p><small>Snapshot refreshed by systemd timer</small></div><div class="panel"><h2>Streaming configuration</h2><table>{% for k,v in fields.items() %}<tr><td>{{k}}</td><td>{{v}}</td></tr>{% endfor %}</table>{% if current_role in ('owner','admin') %}<p><a class="button secondary" href="/manager/?page=llhls">Configure LLHLS</a></p>{% endif %}</div></div>
<div class="panel"><h2>CPU utilization per logical core</h2><p class="muted" id="sample-status">Collecting first sample…</p><div class="cores" id="cores"></div></div><div class="panel"><h2>Network throughput</h2><div id="network">Waiting for two samples…</div></div><script src="/manager/ui.js" defer></script>
{% elif page=='expert' %}<div class="panel"><h2>Expert configuration workspace</h2><p class="notice">Edit bounded LLHLS settings and download a hash-bound maintenance draft. No engine restart is triggered by the browser.</p><form action="/manager/expert-plan" method="post"><input type="hidden" name="csrf" value="{{csrf}}">{% for k,v in fields.items() %}<label>{{k}}<input required name="{{k}}" type="number" step="{{'0.1' if k=='chunk' else '1'}}" value="{{v}}"></label>{% endfor %}<button>Export maintenance draft</button></form></div><div class="panel"><h2>CPU and worker policy</h2><table><tr><td>Logical CPU</td><td>{{metrics.get('CPU logical')}}</td></tr><tr><td>Worker count</td><td>Engine defaults — not changed</td></tr><tr><td>GPU acceleration</td><td>Not verified</td></tr></table><p><a href="/manager/?page=monitor">Inspect live CPU and network</a></p><p>Benchmark worker counts and transcoding in staging before applying. No automatic tuning.</p></div>
{% elif page=='webrtc' %}<div class="panel"><h2>WebRTC deployment baseline</h2><table><tr><td>Signaling TCP</td><td>3333</td></tr><tr><td>TLS TCP</td><td>3334</td></tr><tr><td>ICE UDP</td><td>10000–10010</td></tr></table><p class="notice">Original discovery values, not a live XML read. Verify public ICE address and firewall before changing ports.</p><p><a href="/manager/?page=player">Playback URL reference</a></p></div>
{% elif page=='engine-control' %}<div class="panel"><h2>PiStream Control</h2><p class="notice"><strong>Policy:</strong> {{policy_status}} · <strong>Inventory:</strong> {{engine_status}}. Stop disconnects the active ingress and viewers may lose playback. Publishers may reconnect. Only the Owner can stop streams authorized by the root policy (individual names or all streams in the configured application). No container restart or application deletion.</p><div class="actions"><a class="button secondary" href="/manager/?page=engine-control">Refresh inventory</a><a class="button secondary" href="/manager/?page=rtsp">Camera sources</a></div><table class="engine-table"><tr><th>Stream</th><th>Status</th><th>Operation</th></tr>{% for item in engine_rows %}<tr><td>{{item.name}}</td><td>Present</td><td>{% if current_role=='owner' and item.can_stop %}<details class="stop-disclosure"><summary>Stop stream…</summary><form action="/manager/engine-stop" method="post"><input type="hidden" name="csrf" value="{{csrf}}"><input type="hidden" name="stream" value="{{item.name}}"><label>Type stream name to confirm<input name="confirm_name" required autocomplete="off"></label><label>Owner password<input type="password" name="password" required autocomplete="current-password"></label><label class="check"><input type="checkbox" name="confirm" value="yes" required>I understand this interrupts live streaming</label><button class="danger">{{'Stop camera' if item.camera else 'Terminate stream'}}</button></form></details>{% else %}<span class="muted">Read only / not approved</span>{% endif %}</td></tr>{% else %}<tr><td colspan="3">No streams available</td></tr>{% endfor %}</table></div>
{% elif page=='rtsp' %}<div class="panel"><h2>Approved RTSP cameras</h2><p class="notice">{{camera_status}}. <a href="/manager/?page=engine-control">Open PiStream Control</a>. Requires RTSP Pull provider, private routed camera network and egress ACL. Only root-approved private IPv4 sources. Credentials never shown. Start is non-persistent. For approved stop operations, use PiStream Control.</p><table><tr><th>Camera</th><th>Inventory</th><th>Action</th></tr>{% for c in cameras %}<tr><td>{{c.name}}</td><td>{{'Present' if c.active else 'Not observed'}}</td><td><form action="/manager/camera-start" method="post"><input type="hidden" name="csrf" value="{{csrf}}"><input type="hidden" name="camera" value="{{c.name}}"><label><input type="checkbox" name="confirm" value="yes" required>Confirm pull</label><button {{'disabled' if c.active else ''}}>Start pull</button></form></td></tr>{% else %}<tr><td colspan="3">No enabled cameras</td></tr>{% endfor %}</table></div>
{% elif page=='library' %}<div class="panel"><h2>Recording library</h2><p class="notice">{{'Enabled' if library_ready else 'Disabled by root policy'}}. Only finalized MP4 files explicitly published by root. Up to 200 displayed, maximum download 2 GiB. No automatic deletion or recording-path traversal.</p><table><tr><th>File</th><th>MiB</th><th>Modified UTC</th><th>Playback / Download</th></tr>{% for f in library_files %}<tr><td>{{f.name}}</td><td>{{f.size}}</td><td>{{f.time}}</td><td><div class="actions"><a class="button" href="/manager/recording-play?name={{f.name|urlencode}}">Play recording</a><a class="button secondary" href="/manager/recording-download?name={{f.name|urlencode}}">Download MP4</a></div></td></tr>{% else %}<tr><td colspan="4">No published files</td></tr>{% endfor %}</table></div>
{% elif page=='srt' %}<div class="panel"><h2>SRT ingest planning</h2><p class="notice">SRT configuration is not managed automatically. The following values are proposed staging parameters, not current configuration.</p><table><tr><td>UDP port</td><td>9999 (verify availability)</td></tr><tr><td>Latency</td><td>Measure RTT and loss before tuning</td></tr><tr><td>Encryption</td><td>Configure a private passphrase on supported endpoints</td></tr></table><p>Confirm PiStream provider schema for engine version 0.20.0 and sender interoperability before enabling.</p></div>
{% elif page=='origin' %}<div class="panel"><h2>Origin / Edge topology</h2><table><tr><td>Current server type (snapshot)</td><td>{{snapshot.get('server_type','Unknown')}}</td></tr><tr><td>Edge nodes</td><td>Not discovered</td></tr></table><p class="notice">This release does not provision edge nodes. Establish private origin-to-edge connectivity and validate OVT configuration before scaling.</p><p><a href="/manager/?page=capacity">Estimate egress bandwidth</a></p></div>
{% elif page=='engine' or page=='xml' %}<div class="panel"><h2>Verified configuration snapshot</h2><pre>{{public_snapshot|tojson(indent=2)}}</pre><p>Read-only snapshot. No raw secrets or Docker socket exposed.</p><p>Check freshness against the server file before applying a draft.</p><p>Use the root maintenance guide to verify the actual configuration file checksum.</p>{% if current_role in ("owner","admin") %}<p><a class="button secondary" href="/manager/?page=expert">Expert configuration workspace</a></p>{% endif %}</div>
{% elif page in ('hosts','apps','streams') %}<div class="panel"><h2>PiStream REST inventory</h2>{% if inventory is string %}<div class="notice">{{inventory}} — API must be enabled and isolated by an administrator. No simulated data.</div>{% else %}<table><tr><th>Name</th><th>Action</th></tr>{% for name in names %}<tr><td>{{name}}</td><td>{% if page=='hosts' %}<a class="button secondary" href="/manager/?page=apps&host={{name|urlencode}}">Applications</a>{% elif page=='apps' %}<a class="button secondary" href="/manager/?page=streams&host={{host|urlencode}}&app={{name|urlencode}}">Streams</a>{% else %}<a class="button secondary" href="/manager/?page=detail&host={{host|urlencode}}&app={{application|urlencode}}&stream={{name|urlencode}}">Inspect stream</a>{% endif %}</td></tr>{% else %}<tr><td colspan="2">No inventory returned</td></tr>{% endfor %}</table>{% endif %}<p><a href="/manager/?page=hosts">Browse from virtual hosts</a></p></div>
{% elif page=='detail' %}<div class="panel"><h2>Stream inspector</h2>{% if detail or stats %}<p>{{host}} / {{application}} / {{stream}}</p><div class="grid">{% for k,v in stats.items() if k!='connections' %}<div class="tile"><small>{{k}}</small><strong>{{v}}</strong></div>{% endfor %}</div><h2>Connections by protocol</h2><table>{% for k,v in stats.get('connections',{}).items() %}<tr><td>{{k}}</td><td>{{v}}</td></tr>{% else %}<tr><td>No protocol statistics returned</td></tr>{% endfor %}</table><h2>Playback URL candidates</h2><pre>{{origin.replace('https://','wss://')}}:3334/{{application}}/{{stream}}
{{origin}}:3334/{{application}}/{{stream}}/llhls.m3u8</pre><small>Verify virtual-host domain and actual output stream name before use. Connection counts are sessions, not unique viewers.</small><p><a href="/manager/?page=player&host={{host|urlencode}}&app={{application|urlencode}}&stream={{stream|urlencode}}">Open live playback</a> · <a href="/manager/?page=multiview&host={{host|urlencode}}&app={{application|urlencode}}">Multi-view monitor</a></p>{% else %}<p class="notice">Select an existing stream from inventory. Data unavailable if API is offline or stream ended.</p>{% endif %}<p><a href="/manager/?page=hosts">Browse streams</a></p></div>
{% elif page in ('profiles','abr') %}<div class="panel"><h2>Media Profile Studio</h2><p class="notice">Generate a standalone OutputProfile XML candidate for staging. The current passthrough profile is not modified. The additional output uses a suffix to avoid replacing the existing stream.</p><form action="/manager/media-profile" method="post"><input type="hidden" name="csrf" value="{{csrf}}"><label>Encoding ladder<select name="preset"><option value="mobile">Mobile · 360p / 480p</option><option value="balanced" selected>Balanced · 480p / 720p</option><option value="hd">HD · 480p / 720p / 1080p</option></select></label><label>Frame rate<select name="fps"><option>25</option><option selected>30</option></select></label><button>Download OutputProfile XML</button></form></div><div class="panel"><h2>Software encoding ladder</h2><table><tr><th>Resolution</th><th>Video bitrate</th></tr><tr><td>360p</td><td>600 kbps</td></tr><tr><td>480p</td><td>1 Mbps</td></tr><tr><td>720p</td><td>2.5 Mbps</td></tr><tr><td>1080p</td><td>4.5 Mbps</td></tr></table><p>Separate AAC and Opus audio tracks for LLHLS and WebRTC playlists. Test source aspect ratio, keyframe alignment and CPU capacity in staging before applying.</p></div>
{% elif page=='recording' %}<div class="panel"><h2>Recording operations</h2><p class="notice">{{record_status}}. Enable only after FILE publisher, separate persistent recording filesystem and container mount are verified. Start requires at least 10 GiB free; use a hard storage quota to protect the host.</p>{% if record_enabled %}<p>{{rh}} / {{ra}}</p><form method="post" action="/manager/record-action"><input type="hidden" name="csrf" value="{{csrf}}"><input type="hidden" name="host" value="{{rh}}"><input type="hidden" name="app" value="{{ra}}"><input type="hidden" name="action" value="start"><label>Verified stream<select name="stream" required>{% for n in record_streams %}<option>{{n}}</option>{% endfor %}</select></label><button {{'disabled' if not record_streams else ''}}>Start recording</button></form><h2>GoStream recording tasks</h2><table><tr><th>ID</th><th>Stream</th><th>State</th><th>Action</th></tr>{% for row in record_rows %}<tr><td>{{row.id}}</td><td>{{row.stream}}</td><td>{{row.state}}</td><td><form method="post" action="/manager/record-action"><input type="hidden" name="csrf" value="{{csrf}}"><input type="hidden" name="host" value="{{rh}}"><input type="hidden" name="app" value="{{ra}}"><input type="hidden" name="action" value="stop"><input type="hidden" name="id" value="{{row.id}}"><label><input type="checkbox" name="confirm" value="yes" required>Confirm stop</label><button>Stop</button></form></td></tr>{% else %}<tr><td colspan="4">No GoStream tasks returned</td></tr>{% endfor %}</table>{% endif %}<table><tr><td>Host disk available GiB</td><td>{{metrics.get('Disk free GiB')}}</td></tr><tr><td>Codec target</td><td>H.264 / AAC</td></tr><tr><td>Storage retention</td><td>Not configured</td></tr></table><p><a href="/manager/?page=profiles">Prepare compatible encoding profile</a></p></div><div class="panel"><h2>Recording storage estimator</h2><label>Combined bitrate (Mbps)<input id="record-rate" type="number" min="0.1" step="0.1" value="4.128"></label><label>Recording hours per day<input id="record-hours" type="number" min="0" max="24" value="8"></label><label>Days<input id="record-days" type="number" min="1" value="30"></label><label>Concurrent recordings<input id="record-count" type="number" min="1" value="1"></label><p>Estimated media size: <strong id="record-estimate">—</strong> GB (decimal; excludes overhead)</p></div><script src="/manager/ui.js" defer></script>
{% elif page=='targets' %}<div class="panel"><h2>Approved restreaming destinations</h2><p class="notice">{{push_status}}. Requires verified Push publisher, approved receiver and egress firewall. URLs and keys are root-managed and not exposed here. Start/stop affects outbound distribution.</p><table><tr><th>Target</th><th>Protocol</th><th>Stream</th><th>Control</th></tr>{% for t in target_rows %}<tr><td>{{t.name}}</td><td>{{t.protocol}}</td><td>{{t.stream}}</td><td><form method="post" action="/manager/push-action"><input type="hidden" name="csrf" value="{{csrf}}"><input type="hidden" name="target" value="{{t.name}}"><label><input type="checkbox" name="confirm" value="yes" required>Confirm</label><button name="action" value="start">Start push</button> <button name="action" value="stop">Stop push</button></form></td></tr>{% else %}<tr><td colspan="4">No enabled targets</td></tr>{% endfor %}</table><h2>Push task status</h2><table><tr><th>ID</th><th>State</th></tr>{% for row in push_tasks %}<tr><td>{{row.id}}</td><td>{{row.state}}</td></tr>{% else %}<tr><td colspan="2">No GoStream tasks returned</td></tr>{% endfor %}</table></div>
{% elif page=='llhls' %}<div class="panel"><h2>LLHLS Configuration</h2><div class="notice">Download a validated draft; root operator applies during maintenance. No browser-triggered restart.</div><form action="/manager/draft" method="post"><input type="hidden" name="csrf" value="{{csrf}}">{% for k,v in fields.items() %}<label>{{k}}<input required name="{{k}}" type="number" step="{{'0.1' if k=='chunk' else '1'}}" value="{{v}}"></label>{% endfor %}<button>Download configuration draft</button></form></div>
{% elif page=='ssl' %}<div class="panel"><h2>Live HTTPS certificate</h2><pre>{{cert|tojson(indent=2)}}</pre><p>Certificate renewal remains managed by Certbot. Port 80 remains free for standalone renewal.</p></div>
{% elif page=='capacity' %}<div class="panel"><h2>Bandwidth calculator</h2><label>Available bandwidth (Mbps)<input id="bw" type="number" min="1" value="1000"></label><label>Average bitrate per viewer (Mbps)<input id="br" type="number" min="0.1" step="0.1" value="2.5"></label><label>Usable fraction (%)<input id="fraction" type="number" min="1" max="100" value="70"></label><p>Estimated viewers: <strong id="estimate">—</strong></p><small>Bandwidth-only estimate; not a validated PiStream capacity.</small></div><script src="/manager/ui.js" defer></script>
{% elif page=='network' or page=='protocols' %}<div class="panel"><h2>Deployment baseline</h2><table><tr><th>Protocol</th><th>Port</th></tr>{% for a,b in [('RTMP','1935 TCP'),('WebRTC / LLHLS','3333 / 3334 TCP'),('ICE','10000–10010 UDP'),('Manager HTTPS','443 TCP'),('Private backend','18080 TCP')] %}<tr><td>{{a}}</td><td>{{b}}</td></tr>{% endfor %}</table><small>Original discovery baseline, not a live socket scan. Configuration changes require maintenance.</small></div>
{% elif page=='history' %}<div class="panel"><h2>Historical host telemetry</h2><p>One-second samples collected approximately every minute. Hourly buckets for 1 day, UTC daily buckets for longer periods. Not continuous utilization or viewer statistics.</p><p>{% for d in [1,7,30,90] %}<a class="button" href="/manager/?page=history&days={{d}}">{{d}} days</a> {% endfor %}</p><p><a href="/manager/report.csv?days={{days}}">Export CSV</a></p><div style="overflow:auto"><table><tr><th>UTC bucket (epoch)</th><th>Samples</th><th>Avg CPU %</th><th>Peak sampled CPU %</th><th>Steal %</th><th>RAM %</th><th>Disk %</th><th>RX Mbps</th><th>TX Mbps</th></tr>{% for row in history %}<tr>{% for key in ['ts','samples','cpu','peak_cpu','steal','ram','disk','rx','tx'] %}<td>{{row[key] if row[key] is not none else '—'}}</td>{% endfor %}</tr>{% else %}<tr><td colspan="9">Awaiting collector data or database unavailable</td></tr>{% endfor %}</table></div></div>
{% elif page=='ai' %}<div class="panel"><h2>Local AI Performance Advisor</h2><p class="notice">Advisory only. Sends aggregated numeric host telemetry for the last 24 hours to a root-configured private IPv4 endpoint. No logs, credentials, stream URLs or shell execution.</p><p>Configuration: {{'Present — verify connectivity' if ai_ready else 'Not configured'}}</p><form method="post" action="/manager/ai/analyze"><input type="hidden" name="csrf" value="{{csrf}}"><button {{'disabled' if not ai_ready else ''}}>Analyze performance in Thai</button></form><p>AI output may be inaccurate. Validate recommendations independently.</p></div>
{% elif page=='users' %}<div class="panel"><h2>User management</h2><p class="notice">The original admin account is the protected owner. Additional accounts do not inherit owner MFA. Role changes, disable and password reset revoke existing sessions.</p><form method="post" action="/manager/users"><input type="hidden" name="csrf" value="{{csrf}}"><input type="hidden" name="action" value="create"><label>Username<input name="username" required pattern="[a-z][a-z0-9_.-]{2,31}" maxlength="32"></label><label>Initial password<input name="password" type="password" required minlength="16" maxlength="128" autocomplete="new-password"></label><label>Role<select name="role"><option>viewer</option><option>operator</option><option>admin</option></select></label><button>Create account</button></form></div><div class="panel"><h2>Accounts</h2>{% for u in users %}<div class="panel"><strong>{{u.username}} · {{u.role}} · {{'Enabled' if u.enabled else 'Disabled'}}</strong>{% if u.role!='owner' %}<form method="post" action="/manager/users"><input type="hidden" name="csrf" value="{{csrf}}"><input type="hidden" name="username" value="{{u.username}}"><button name="action" value="{{'disable' if u.enabled else 'enable'}}">{{'Disable' if u.enabled else 'Enable'}}</button><label>Role<select name="role">{% for role in ['viewer','operator','admin'] %}<option {{'selected' if u.role==role else ''}}>{{role}}</option>{% endfor %}</select></label><button name="action" value="role">Change role</button></form><form method="post" action="/manager/users"><input type="hidden" name="csrf" value="{{csrf}}"><input type="hidden" name="username" value="{{u.username}}"><label>New password<input name="password" type="password" required minlength="16" maxlength="128" autocomplete="new-password"></label><button name="action" value="reset">Reset password</button></form>{% endif %}</div>{% endfor %}</div>
{% elif page=='account' %}<div class="panel"><h2>My account</h2><p>{{current_user}} · {{current_role}}</p>{% if current_role!='owner' %}<form action="/manager/password" method="post"><input type="hidden" name="csrf" value="{{csrf}}"><label>Current password<input type="password" name="old" required autocomplete="current-password"></label><label>New password<input type="password" name="new" minlength="16" maxlength="128" required autocomplete="new-password"></label><label>Confirm new password<input type="password" name="confirm" required autocomplete="new-password"></label><button>Change password and sign out</button></form>{% else %}<p>Owner password remains root-managed.</p>{% endif %}<form action="/manager/revoke-sessions" method="post"><input type="hidden" name="csrf" value="{{csrf}}"><button>Sign out all my sessions</button></form></div><div class="panel"><h2>Authenticator security</h2>{% if current_role=='owner' and mfa %}<p>Owner TOTP is configured in the root-managed file. Existing MFA is preserved; migration requires root maintenance.</p>{% else %}<p>{{'Enabled' if personal_mfa else 'Not enrolled'}}</p><form method="post" action="/manager/mfa"><input type="hidden" name="csrf" value="{{csrf}}"><input type="hidden" name="action" value="{{'disable' if personal_mfa else 'begin'}}"><label>Current password<input type="password" name="password" required autocomplete="current-password"></label>{% if personal_mfa %}<label>Authenticator or recovery code<input name="otp" required maxlength="32"></label>{% endif %}<button>{{'Disable MFA' if personal_mfa else 'Enroll MFA'}}</button></form>{% endif %}</div><div class="panel"><h2>Active sessions</h2><table><tr><th>Session reference</th><th>Expires UTC</th><th>Action</th></tr>{% for item in personal_sessions %}<tr><td>{{item.label}}{{' (current)' if item.current else ''}}</td><td>{{item.expires}}</td><td><form action="/manager/session-revoke" method="post"><input type="hidden" name="csrf" value="{{csrf}}"><input type="hidden" name="id" value="{{item.id}}"><button>Revoke</button></form></td></tr>{% endfor %}</table></div>
{% elif page=='branding' %}<div class="panel"><h2>Platform branding</h2><p class="notice">Change the displayed platform name and subtitle. No engine configuration is modified.</p><form method="post" action="/manager/branding"><input type="hidden" name="csrf" value="{{csrf}}"><label>Platform name<input required maxlength="60" name="name" value="{{brand.name}}"></label><label>Subtitle<input required maxlength="100" name="subtitle" value="{{brand.subtitle}}"></label><button>Save branding</button></form></div><div class="panel"><h2>Logo and favicon</h2><p>Minimal non-interlaced RGB/RGBA PNG, 8 KiB maximum, logo up to 512×512 and favicon up to 128×128. Images are public on the login page.</p>{% for kind in ['logo','favicon'] %}<form action="/manager/brand-upload" method="post" enctype="multipart/form-data"><input type="hidden" name="csrf" value="{{csrf}}"><input type="hidden" name="kind" value="{{kind}}"><label>{{kind}}<input type="file" name="image" accept="image/png"></label><button name="action" value="upload">Upload</button> <button name="action" value="remove">Remove</button></form>{% endfor %}</div>
{% elif page=='audit' %}<div class="panel"><h2>Audit trail</h2><p>Latest 200 recorded events, UTC. Retention up to 90 days / 10,000 events. Local operational log, not tamper-proof compliance storage.</p><p><a href="/manager/audit.csv">Export latest events CSV</a></p><table><tr><th>UTC Time</th><th>Event</th><th>Actor</th></tr>{% for row in events %}<tr><td>{{row.time}}</td><td>{{row.event}}</td><td>{{row.actor}}</td></tr>{% else %}<tr><td colspan="2">No audit events recorded</td></tr>{% endfor %}</table></div>
{% elif page=='readiness' %}<div class="panel"><h2>Production readiness</h2><p class="notice">Live read-only checks. PASS is a limited observation, not production certification. Manual checks are never marked passed automatically.</p><table><tr><th>Check</th><th>Status</th><th>Observation</th></tr>{% for item in readiness %}<tr><td>{{item.name}}</td><td><strong>{{item.status}}</strong></td><td>{{item.detail}}</td></tr>{% endfor %}</table><p><a href="/manager/?page=readiness">Refresh checks</a></p></div>
{% elif page=='security' %}<div class="panel"><h2>Management security</h2><table><tr><td>Authentication</td><td>Secure session over TLS</td></tr><tr><td>Public access</td><td>Configured by nginx</td></tr><tr><td>CSRF</td><td>Origin and token validation</td></tr><tr><td>Root operations</td><td>CLI only</td></tr><tr><td>Current account MFA</td><td>{{'Enabled' if personal_mfa or (current_role=='owner' and mfa) else 'Not enrolled'}}</td></tr><tr><td>Multi-user RBAC</td><td>Owner / Admin / Operator / Viewer</td></tr></table></div>
{% elif page=='backups' %}<div class="panel"><h2>Configuration backup workflow</h2><p>Root-only engine configuration rollback via control.py. Management database backup: run sudo python3 maintenance.py backup from the repository. Backups remain outside the web service.</p><pre>sudo ls -lht /var/backups/omnix-gostream/</pre><p>See README for recovery procedure.</p></div>
{% elif page in ('player','multiview') %}<div class="panel"><h2>{{'Multi-view monitor' if page=='multiview' else 'Live playback'}}</h2><p class="notice">Verified input inventory; playback URLs are candidates and require the actual output stream, media domain, CORS and ICE configuration. {% if not player_ready %}Local player assets not installed. Native HLS fallback only.{% else %}Self-hosted PiStream playback assets available.{% endif %} Click Start on each channel. No automatic playback.</p><form method="get" action="/manager/"><input type="hidden" name="page" value="{{page}}"><label>Virtual host<input name="host" required value="{{host}}"></label><label>Application<input name="app" required value="{{application}}"></label>{% if page=='multiview' %}<label>Channels<select name="channels">{% for n in [1,4,9,16] %}<option {{'selected' if n==channels else ''}}>{{n}}</option>{% endfor %}</select></label>{% else %}<label>Stream (optional)<input name="stream" value="{{stream}}"></label>{% endif %}<button>Load stream inventory</button></form><p><a href="/manager/?page=hosts">Browse virtual hosts</a></p></div><div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,{{'300px' if channels<9 else '210px'}}),1fr));gap:10px">{% for p in playback %}<div class="panel media-tile" data-llhls="{{p.llhls}}" data-webrtc="{{p.webrtc}}" style="min-width:0;padding:12px"><h2>{{p.name}}</h2><div id="media-{{loop.index}}" class="media-surface" style="background:#142c40;aspect-ratio:16/9;width:100%"></div><label>Protocol<select class="media-protocol"><option value="webrtc">WebRTC</option><option value="hls">LLHLS</option></select></label><button type="button" class="media-start">Start</button> <button type="button" class="media-stop">Stop playback</button><p class="media-status" role="status">Idle</p><pre>{{p.llhls}}
{{p.webrtc}}</pre></div>{% else %}<div class="panel">No verified streams returned.</div>{% endfor %}</div>{% if player_ready %}<script src="/manager/player/hls.js" defer></script><script src="/manager/player/ovenplayer.js" defer></script>{% endif %}<script src="/manager/player/control.js" defer></script>
{% else %}<div class="panel"><h2>{{title}}</h2><div class="notice">This module is reserved for a later release. No simulated controls or unsupported server changes are exposed.</div></div>{% endif %}
<footer>{{brand.name}} · v{{version}} · Powered by PiStream</footer></main></div></body></html>"""
JS = r"""(()=>{
const by=id=>document.getElementById(id);
if(by('usage-auto-refresh')){setInterval(()=>{if(document.visibilityState==='visible')location.reload();},30000);}
if(by('estimate')){
 const calc=()=>{const b=Number(by('bw').value),r=Number(by('br').value),f=Number(by('fraction').value);by('estimate').textContent=b>0&&r>0&&f>0&&f<=100?Math.floor(b/r*f/100).toLocaleString():'Invalid input';};
 ['bw','br','fraction'].forEach(id=>by(id).addEventListener('input',calc));calc();
}
if(by('record-estimate')){
 const calc=()=>{const r=Number(by('record-rate').value),h=Number(by('record-hours').value),d=Number(by('record-days').value),n=Number(by('record-count').value);by('record-estimate').textContent=r>0&&h>=0&&h<=24&&d>=1&&n>=1&&Number.isInteger(d)&&Number.isInteger(n)?(r*h*d*n*0.45).toFixed(2):'Invalid input';};
 ['record-rate','record-hours','record-days','record-count'].forEach(id=>by(id).addEventListener('input',calc));calc();
}
if(!by('cores'))return;
let last=null;
async function sample(){
 try{
  const response=await fetch('/manager/metrics',{cache:'no-store'});
  if(!response.ok)throw Error('HTTP '+response.status);
  const data=await response.json(),now=performance.now();
  if(last){
   const elapsed=(now-last.now)/1000;
   by('cores').replaceChildren();
   for(const c of data['CPU counters']||[]){
    const p=(last.data['CPU counters']||[]).find(x=>x.core===c.core);
    if(!p||c.total<=p.total)continue;
    const pct=Math.max(0,Math.min(100,100*(1-(c.idle-p.idle)/(c.total-p.total))));
    const el=document.createElement('div');el.className='core';
    const label=document.createElement('span');label.textContent=c.core;
    const value=document.createElement('b');value.textContent=pct.toFixed(1)+'%';
    const meter=document.createElement('div');meter.className='meter';
    const fill=document.createElement('i');fill.style.width=pct+'%';meter.append(fill);el.append(label,value,meter);by('cores').append(el);
   }
   by('network').replaceChildren();
   for(const n of data['Network counters']||[]){
    if(n.interface==='lo')continue;
    const p=(last.data['Network counters']||[]).find(x=>x.interface===n.interface);if(!p)continue;
    const row=document.createElement('p');
    row.textContent=n.interface+' · RX '+(Math.max(0,n.rx-p.rx)*8/elapsed/1e6).toFixed(2)+' Mbps · TX '+(Math.max(0,n.tx-p.tx)*8/elapsed/1e6).toFixed(2)+' Mbps · RX dropped '+n.rx_dropped;
    by('network').append(row);
   }
   by('sample-status').textContent='Live sample · '+new Date().toLocaleTimeString();
  }
  last={data,now};
 }catch(e){by('sample-status').textContent='Sample unavailable — '+e.message;}
 setTimeout(sample,15000);
}
sample();
})();"""

# Configure the shared signing key for Gunicorn workers; tests may inject a key.
if (ETC/'session.key').is_file():
    configure_secret()
