import os, json, secrets, time, shutil, re, base64, http.client
from pathlib import Path
from flask import Flask, request, abort, render_template_string, Response
from werkzeug.security import check_password_hash

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 16384
BASE = Path('/var/lib/omnix-gostream')
ETC = Path('/etc/omnix-gostream')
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
    a = request.authorization
    if not a or a.type != 'basic' or a.username != 'admin' or not check_password_hash((ETC/'password.hash').read_text().strip(), a.password or ''):
        return Response('Authentication required',401,{'WWW-Authenticate':'Basic realm="GoStream", charset="UTF-8"'})
    if request.method != 'GET':
        if request.headers.get('Origin') != (ETC/'origin').read_text().strip():
            abort(403)
        if not secrets.compare_digest(request.form.get('csrf',''), (ETC/'csrf').read_text().strip()):
            abort(403)

@app.after_request
def headers(response):
    response.headers['Cache-Control']='no-store'
    response.headers['X-Content-Type-Options']='nosniff'
    response.headers['X-Frame-Options']='DENY'
    response.headers['Referrer-Policy']='no-referrer'
    response.headers['Content-Security-Policy']="default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    return response

def metrics():
    mem = dict((k, int(v.strip().split()[0])) for k,v in (line.split(':',1) for line in Path('/proc/meminfo').read_text().splitlines()))
    disk = shutil.disk_usage('/')
    return {'CPU logical':os.cpu_count(), 'Load 1 min':round(os.getloadavg()[0],2),'RAM available GiB':round(mem['MemAvailable']/1048576,2),'Disk free GiB':round(disk.free/2**30,2),'Uptime hours':round(float(Path('/proc/uptime').read_text().split()[0])/3600,1)}

def api_vhosts():
    tokenfile=ETC/'api.token'
    if not tokenfile.exists(): return 'API not configured'
    conn=http.client.HTTPConnection('127.0.0.1',8081,timeout=3)
    try:
        token=base64.b64encode(tokenfile.read_bytes().strip()).decode('ascii')
        conn.request('GET','/v1/vhosts',headers={'Authorization':'Basic '+token})
        r=conn.getresponse()
        if r.status != 200: return 'API HTTP '+str(r.status)
        data=r.read(1048577)
        if len(data)>1048576: return 'API response too large'
        result=json.loads(data)
        return result.get('response',[]) if isinstance(result,dict) else 'Unexpected response'
    except (OSError, ValueError, http.client.HTTPException):
        return 'API unavailable'
    finally: conn.close()

PAGE = """<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Omnix GoStream</title><style>
*{box-sizing:border-box}body{margin:0;background:#f2f7fc;color:#24435e;font:15px system-ui,sans-serif}header{background:white;padding:24px 5%;border-bottom:1px solid #d6e4f0}header strong{font-size:24px;color:#28689f}main{max-width:1100px;margin:auto;padding:24px}nav{display:flex;gap:16px;flex-wrap:wrap}a{color:#23689d}.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(165px,1fr));gap:14px}section,.tile{background:white;border:1px solid #d9e6f2;border-radius:12px;padding:20px;margin:14px 0}.tile b{display:block;font-size:24px;color:#397cad;margin-top:8px}label{display:block;margin:14px 0}input{padding:10px;border:1px solid #aac5dc;border-radius:6px;width:140px}button{background:#327db7;color:white;border:0;border-radius:7px;padding:12px 20px}pre{white-space:pre-wrap;overflow-wrap:anywhere}small{color:#56728c}</style>
<header><strong>Omnix GoStream</strong><br><small>Streaming Engine Manager · RC1</small></header><main><nav><a href="/manager/">Dashboard</a><a href="#config">Configuration</a><a href="#api">API status</a></nav><h1>Server overview</h1><div class="tiles">{% for k,v in metrics.items() %}<div class="tile">{{k}}<b>{{v}}</b></div>{% endfor %}</div><section><h2>Engine discovery</h2><pre>{{snapshot|tojson(indent=2)}}</pre></section><section id="config"><h2>LLHLS configuration draft</h2><p>Draft only. Applying requires a root operator and a maintenance window.</p><form action="/manager/draft" method="post"><input type="hidden" name="csrf" value="{{csrf}}">{% for k,v in fields.items() %}<label>{{k}} <input required name="{{k}}" type="number" step="{{'0.1' if k=='chunk' else '1'}}" value="{{v}}"></label>{% endfor %}<button>Download validated draft</button></form></section><section id="api"><h2>OME virtual hosts</h2><pre>{{vhosts|tojson(indent=2)}}</pre></section><small>Refresh the page to update host metrics. No automatic engine changes.</small></main></html>"""

@app.get('/manager/')
def index():
    try: snapshot=read_json(BASE/'snapshot.json')
    except (OSError,ValueError): snapshot={'status':'Snapshot unavailable'}
    return render_template_string(PAGE, metrics=metrics(), snapshot=snapshot, fields=snapshot.get('llhls',{'segment':3,'chunk':0.5,'count':3}),csrf=(ETC/'csrf').read_text().strip(),vhosts=api_vhosts())

@app.post('/manager/draft')
def draft():
    try:
        data=validate(request.form)
        snapshot=read_json(BASE/'snapshot.json')
        data['sha256']=snapshot['sha256']
    except (ValueError,KeyError,OSError): abort(400)
    return Response(json.dumps(data,indent=2),mimetype='application/json',headers={'Content-Disposition':'attachment; filename="gostream-draft.json"'})
