#!/usr/bin/env python3
"""Read-only OME production API verification. Never sends POST or DELETE."""
import base64
import http.client
import json
import os
import re
import subprocess
from pathlib import Path
from urllib.parse import quote
from xml.etree import ElementTree as ET

CONFIG=Path('/opt/ovenmediaengine/conf/Server.xml')
TOKEN=Path('/etc/omnix-gostream/api.token')

def get(path,token=None):
    conn=http.client.HTTPConnection('127.0.0.1',8081,timeout=4)
    try:
        headers={} if token is None else {'Authorization':'Basic '+base64.b64encode(token).decode('ascii')}
        conn.request('GET',path,headers=headers)
        resp=conn.getresponse()
        raw=resp.read(1048577)
        if len(raw)>1048576: raise ValueError('API response too large')
        if resp.status!=200: return resp.status,None
        body=json.loads(raw)
        if not isinstance(body,dict) or body.get('statusCode')!=200 or 'response' not in body:
            raise ValueError('Unexpected API envelope')
        return resp.status,body['response']
    finally: conn.close()

def names(value):
    if not isinstance(value,list): raise ValueError('Expected inventory list')
    return [s for s in value if isinstance(s,str) and re.fullmatch(r'[A-Za-z0-9_.-]{1,128}',s) and s not in ('.','..')]

def main():
    if os.geteuid()!=0: raise SystemExit('Run as root')
    raw=CONFIG.read_bytes()
    if len(raw)>1048576 or re.search(br'<!\s*(DOCTYPE|ENTITY)',raw,re.I): raise ValueError('Unsafe XML')
    root=ET.fromstring(raw)
    if root.tag!='Server' or root.get('version')!='8': raise ValueError('Unsupported XML schema')
    port=root.findtext('Bind/Managers/API/Port')
    xmltoken=root.findtext('Managers/API/AccessToken')
    if port!='8081' or not xmltoken: raise ValueError('API not configured on TCP 8081')
    token=TOKEN.read_bytes().strip()
    if not token or token!=xmltoken.encode(): raise ValueError('Manager token and Engine token mismatch')
    rule=subprocess.check_output(['/usr/sbin/nft','list','table','inet','omnix_api_guard'],text=True,timeout=5)
    if 'iifname != "lo" tcp dport 8081 drop' not in rule: raise ValueError('Private API firewall rule missing')
    if subprocess.run(['systemctl','is-active','--quiet','omnix-gostream-api-guard.service']).returncode: raise ValueError('API guard not active')
    if subprocess.run(['systemctl','is-enabled','--quiet','omnix-gostream-api-guard.service']).returncode: raise ValueError('API guard not enabled')
    if get('/v1/vhosts')[0] not in (401,403): raise ValueError('Unauthenticated API not denied')
    if get('/v1/vhosts',b'invalid-test-token')[0] not in (401,403): raise ValueError('Invalid API token not denied')
    code,hosts=get('/v1/vhosts',token)
    if code!=200: raise ValueError('Authenticated API failed')
    print('PASS API token, private firewall and authentication')
    for host in names(hosts)[:50]:
        hp='/v1/vhosts/'+quote(host,safe='')
        code,apps=get(hp+'/apps',token)
        if code!=200: raise ValueError('Application inventory failed')
        for app in names(apps)[:50]:
            ap=hp+'/apps/'+quote(app,safe='')
            code,streams=get(ap+'/streams',token)
            if code!=200: raise ValueError('Stream inventory failed')
            print(json.dumps({'host':host,'application':app,'streams':names(streams)[:100]},ensure_ascii=True))
    print('PASS Read-only inventory. Test TCP 8081 from a separate external host and test Stream DELETE with a disposable stream.')

if __name__=='__main__':
    try: main()
    except (OSError,ValueError,http.client.HTTPException,subprocess.SubprocessError) as e:
        # Never print arbitrary upstream response bodies or token-bearing URLs.
        print('FAIL:',type(e).__name__,str(e) if isinstance(e,ValueError) else 'Check API configuration/service locally')
        raise SystemExit(1)
