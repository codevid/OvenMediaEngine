#!/usr/bin/env python3
"""Root-only snapshot and maintenance tool. Never invoked by the web service."""
import argparse, hashlib, json, os, re, subprocess, tempfile, time
from pathlib import Path
from xml.etree import ElementTree as ET

CONFIG=Path('/opt/ovenmediaengine/conf/Server.xml')
STATE=Path('/var/lib/omnix-gostream')
BACKUP=Path('/var/backups/omnix-gostream')
CONTAINER='ovenmediaengine'
INNER='/opt/ovenmediaengine/bin/origin_conf/Server.xml'

def docker(*args):
    return subprocess.check_output(['/usr/bin/docker',*args],timeout=60,text=True).strip()

def digest(data): return hashlib.sha256(data).hexdigest()

def parse(data):
    if len(data)>1048576 or re.search(r'<!\s*(DOCTYPE|ENTITY)',data.decode('utf-8'),re.I):
        raise ValueError('Unsafe XML')
    root=ET.fromstring(data, parser=ET.XMLParser(target=ET.TreeBuilder(insert_comments=True, insert_pis=True)))
    if any('include' in node.attrib for node in root.iter()): raise ValueError('External includes unsupported')
    if root.tag!='Server' or root.get('version')!='8': raise ValueError('Expected schema 8')
    apps=root.findall('./VirtualHosts/VirtualHost/Applications/Application')
    if len(apps)!=1: raise ValueError('RC1 supports exactly one static application')
    ll=apps[0].find('./Publishers/LLHLS')
    if ll is None: raise ValueError('LLHLS missing')
    return root,ll

def snapshot():
    data=CONFIG.read_bytes()
    root,ll=parse(data)
    info=json.loads(docker('inspect',CONTAINER))[0]
    out={'sha256':digest(data),'running':info['State']['Running'],'network':info['HostConfig']['NetworkMode'],'image':info['Config']['Image'],'restart_count':info['RestartCount'],'server_type':root.findtext('Type'),'llhls':{k:ll.findtext(t) for k,t in [('segment','SegmentDuration'),('chunk','ChunkDuration'),('count','SegmentCount')]}}
    fd,tmp=tempfile.mkstemp(dir=STATE)
    try:
        with os.fdopen(fd,'w') as f: json.dump(out,f); f.flush(); os.fsync(f.fileno())
        os.chmod(tmp,0o644)
        os.replace(tmp,STATE/'snapshot.json')
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def validated(d):
    values={}
    for key,lo,hi in [('segment',1,10),('chunk',0.1,1),('count',3,10)]:
        v=float(d[key])
        if not lo<=v<=hi or (key!='chunk' and not v.is_integer()): raise ValueError('Invalid '+key)
        values[key]=str(v if key=='chunk' else int(v))
    if float(values['chunk'])>=float(values['segment']): raise ValueError('Invalid chunk')
    return values

def write_same_inode(data):
    if CONFIG.is_symlink(): raise ValueError('Unexpected symlink')
    with CONFIG.open('r+b') as f:
        f.seek(0); f.write(data); f.truncate(); f.flush(); os.fsync(f.fileno())

def apply(path):
    import fcntl
    with open('/run/lock/omnix-gostream.lock','w') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        d=json.loads(Path(path).read_text())
        old=CONFIG.read_bytes()
        if d['sha256']!=digest(old): raise ValueError('Stale draft; refresh dashboard')
        if docker('exec',CONTAINER,'sha256sum',INNER).split()[0]!=digest(old): raise ValueError('Mount mismatch')
        root,ll=parse(old)
        vals=validated(d)
        for k,t in [('segment','SegmentDuration'),('chunk','ChunkDuration'),('count','SegmentCount')]:
            node=ll.find(t)
            if node is None or len(node): raise ValueError('Missing or complex '+t)
            node.text=vals[k]
        new=ET.tostring(root,encoding='utf-8',xml_declaration=True)
        parse(new)
        BACKUP.mkdir(mode=0o700,parents=True,exist_ok=True)
        backup=BACKUP/('Server-'+str(time.time_ns())+'.xml')
        with backup.open('xb') as f: os.chmod(backup,0o600); f.write(old); f.flush(); os.fsync(f.fileno())
        print('Backup:',backup,flush=True)
        try:
            docker('stop',CONTAINER)
            write_same_inode(new)
            docker('start',CONTAINER)
            time.sleep(5)
            if docker('inspect','-f','{{.State.Running}}',CONTAINER)!='true' or docker('exec',CONTAINER,'sha256sum',INNER).split()[0]!=digest(new):
                raise RuntimeError('Startup or mount verification failed')
        except BaseException:
            docker('stop',CONTAINER)
            write_same_inode(old)
            docker('start',CONTAINER)
            raise
        snapshot()
        print('Applied. Verify RTMP, WebRTC and LLHLS playback manually.')

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('command',choices=['snapshot','apply'])
    p.add_argument('--draft')
    p.add_argument('--maintenance',action='store_true')
    a=p.parse_args()
    if os.geteuid()!=0: p.error('root required')
    if a.command=='snapshot': snapshot()
    elif a.maintenance and a.draft: apply(a.draft)
    else: p.error('apply requires --draft and --maintenance; disconnects viewers')
