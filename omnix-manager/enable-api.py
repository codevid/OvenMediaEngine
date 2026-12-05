#!/usr/bin/env python3
"""Prepare a private OME API configuration; never run from the web process."""
import os, sys, subprocess, secrets, grp, time, shutil, re, hashlib
from pathlib import Path
from xml.etree import ElementTree as ET
import http.client, base64, json

CONFIG=Path('/opt/ovenmediaengine/conf/Server.xml')
TOKEN=Path('/etc/omnix-gostream/api.token')
BACKUP=Path('/var/backups/omnix-gostream')
GUARD=Path('/etc/systemd/system/omnix-gostream-api-guard.service')
DROPIN=Path('/etc/systemd/system/docker.service.d/90-omnix-api-guard.conf')
RULE=Path('/etc/omnix-gostream/api-guard.nft')
DOCKER='/usr/bin/docker'
NFT='/usr/sbin/nft'
SYSTEMCTL='/usr/bin/systemctl'

def run(*args):
    return subprocess.check_output(args,text=True,timeout=90).strip()
def write(path,data,mode=0o600):
    with path.open('xb') as f:
        os.fchmod(f.fileno(),mode)
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
GUARD_RULE = b'''table inet omnix_api_guard {
    chain input {
        type filter hook input priority -150;
        policy accept;
        iifname != "lo" tcp dport 8081 drop;
    }
}
'''

def write_guard_rule():
    # Check syntax before creating a persistent file, so a failed check can be retried.
    subprocess.run([NFT,'-c','-f','-'],input=GUARD_RULE,check=True,timeout=15)
    write(RULE,GUARD_RULE)

def overwrite(data):
    with CONFIG.open('r+b') as f:
        f.seek(0)
        f.write(data)
        f.truncate()
        f.flush()
        os.fsync(f.fileno())
def probe(token):
    c=http.client.HTTPConnection('127.0.0.1',8081,timeout=3)
    try:
        c.request('GET','/v1/vhosts',headers={'Authorization':'Basic '+base64.b64encode(token).decode()})
        r=c.getresponse()
        return r.status==200
    finally:
        c.close()
def adopt_existing():
    """Bind the manager to an existing API without changing XML or restarting OME."""
    import tempfile
    if not Path(NFT).exists(): raise SystemExit('Install nftables first')
    if CONFIG.is_symlink() or not CONFIG.is_file(): raise SystemExit('Unexpected config path')
    if run(DOCKER,'inspect','-f','{{.HostConfig.NetworkMode}}','ovenmediaengine')!='host' or run(DOCKER,'inspect','-f','{{.State.Running}}','ovenmediaengine')!='true':
        raise SystemExit('Expected a running host-network OME container')
    raw=CONFIG.read_bytes()
    if len(raw)>1048576 or re.search(br'<!\s*(DOCTYPE|ENTITY)',raw,re.I): raise SystemExit('Unsafe XML')
    root=ET.fromstring(raw)
    if root.tag!='Server' or root.get('version')!='8' or root.findtext('Bind/Managers/API/Port')!='8081' or root.find('Bind/Managers/API/TLSPort') is not None:
        raise SystemExit('Expected explicit TCP 8081 API without a separate TLS port; review manually')
    token=(root.findtext('Managers/API/AccessToken') or '').encode()
    if len(token)<32 or token.strip()!=token: raise SystemExit('Existing token too short or has whitespace; rotate in maintenance')
    if run(DOCKER,'exec','ovenmediaengine','sha256sum','/opt/ovenmediaengine/bin/origin_conf/Server.xml').split()[0]!=hashlib.sha256(raw).hexdigest():
        raise SystemExit('Config mount checksum mismatch')
    files=(RULE,GUARD,DROPIN)
    if any(p.is_symlink() for p in (*files,TOKEN)): raise SystemExit('Unexpected symlink')
    exists=[p.exists() for p in files]
    if not any(exists):
        write_guard_rule()
        write(GUARD,('[Unit]\nDescription=Omnix private OME API guard\nBefore=docker.service\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart='+NFT+' -f '+str(RULE)+'\n[Install]\nWantedBy=multi-user.target\n').encode(),0o644)
        DROPIN.parent.mkdir(mode=0o755,parents=True,exist_ok=True)
        write(DROPIN,b'[Unit]\nRequires=omnix-gostream-api-guard.service\nAfter=omnix-gostream-api-guard.service\n',0o644)
        run(SYSTEMCTL,'daemon-reload')
        run(SYSTEMCTL,'enable','--now','omnix-gostream-api-guard.service')
    elif not all(exists): raise SystemExit('Partial guard configuration; review manually')
    rules=run(NFT,'list','table','inet','omnix_api_guard')
    if 'iifname != "lo" tcp dport 8081 drop' not in rules: raise SystemExit('Private API guard missing')
    run(SYSTEMCTL,'is-active','omnix-gostream-api-guard.service')
    run(SYSTEMCTL,'is-enabled','omnix-gostream-api-guard.service')
    if 'Requires=omnix-gostream-api-guard.service' not in DROPIN.read_text() or 'After=omnix-gostream-api-guard.service' not in DROPIN.read_text():
        raise SystemExit('Docker guard dependency missing')
    if not probe(token): raise SystemExit('Existing API rejected configured token')
    if CONFIG.read_bytes()!=raw: raise SystemExit('XML changed externally')
    fd,name=tempfile.mkstemp(prefix='.api-token-',dir=TOKEN.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),0o640)
            os.fchown(f.fileno(),0,grp.getgrnam('gostream').gr_gid)
            f.write(token)
            f.flush();os.fsync(f.fileno())
        os.replace(name,TOKEN)
    finally:
        if os.path.exists(name): os.unlink(name)
    print('Existing private API linked. XML and OME container unchanged. Run verify-engine.py.')

def main():
    if os.geteuid()==0 and sys.argv[1:]==['--adopt-existing']:
        adopt_existing()
        return
    if os.geteuid()!=0 or sys.argv[1:]!=['--maintenance']:
        raise SystemExit('Run as root with --maintenance; this disconnects all viewers.')
    if not Path(NFT).exists(): raise SystemExit('Install nftables package first.')
    if CONFIG.is_symlink(): raise SystemExit('Unexpected config symlink')
    if any(p.exists() or p.is_symlink() for p in (TOKEN,GUARD,DROPIN,RULE)):
        raise SystemExit('Existing API or guard files; inspect manually, do not overwrite.')
    if run('/usr/bin/ss','-H','-ltn','sport = :8081'):
        raise SystemExit('Port 8081 already in use')
    if run(DOCKER,'inspect','-f','{{.HostConfig.NetworkMode}}','ovenmediaengine')!='host':
        raise SystemExit('Unexpected Docker network')
    if run(DOCKER,'inspect','-f','{{.State.Running}}','ovenmediaengine')!='true':
        raise SystemExit('OME not running')
    old=CONFIG.read_bytes()
    if len(old)>1048576 or re.search(r'<!\s*(DOCTYPE|ENTITY)',old.decode('utf-8'),re.I):
        raise SystemExit('Unsafe XML')
    root=ET.fromstring(old,parser=ET.XMLParser(target=ET.TreeBuilder(insert_comments=True,insert_pis=True)))
    bind=root.find('Bind')
    if root.tag!='Server' or root.get('version')!='8' or bind is None or bind.find('Managers') is not None or root.find('Managers') is not None or any('include' in n.attrib for n in root.iter()):
        raise SystemExit('Unsupported or already configured XML')
    if run(DOCKER,'exec','ovenmediaengine','sha256sum','/opt/ovenmediaengine/bin/origin_conf/Server.xml').split()[0]!=hashlib.sha256(old).hexdigest():
        raise SystemExit('Mount checksum mismatch')
    token=secrets.token_urlsafe(48).encode()
    managers=ET.SubElement(bind,'Managers')
    api=ET.SubElement(managers,'API')
    ET.SubElement(api,'Port').text='8081'
    ET.SubElement(api,'WorkerCount').text='1'
    managers=ET.SubElement(root,'Managers')
    host=ET.SubElement(managers,'Host')
    names=ET.SubElement(host,'Names')
    ET.SubElement(names,'Name').text='*'
    api=ET.SubElement(managers,'API')
    ET.SubElement(api,'AccessToken').text=token.decode()
    new=ET.tostring(root,encoding='utf-8',xml_declaration=True)
    BACKUP.mkdir(mode=0o700,parents=True,exist_ok=True)
    backup=BACKUP/('pre-api-'+str(time.time_ns())+'.xml')
    write(backup,old)
    print('Backup:',backup,flush=True)
    # Dedicated inet table covers IPv4 and IPv6, independent of existing UFW.
    # Guard is installed before API configuration changes. A Docker dependency
    # enforces ordering at reboot. Do not flush or replace unrelated firewall rules.
    write_guard_rule()
    write(GUARD,('[Unit]\nDescription=Omnix private OME API guard\nBefore=docker.service\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart='+NFT+' -f '+str(RULE)+'\n[Install]\nWantedBy=multi-user.target\n').encode(),0o644)
    DROPIN.parent.mkdir(mode=0o755,parents=True,exist_ok=True)
    write(DROPIN,b'[Unit]\nRequires=omnix-gostream-api-guard.service\nAfter=omnix-gostream-api-guard.service\n',0o644)
    run(SYSTEMCTL,'daemon-reload')
    run(SYSTEMCTL,'enable','--now','omnix-gostream-api-guard.service')
    rules=run(NFT,'list','table','inet','omnix_api_guard')
    if 'tcp dport 8081 drop' not in rules or 'iifname != "lo"' not in rules:
        raise SystemExit('Firewall verification failed; OME unchanged')
    if CONFIG.read_bytes()!=old: raise SystemExit('Configuration changed externally; abort')
    try:
        run(DOCKER,'stop','ovenmediaengine')
        overwrite(new)
        run(DOCKER,'start','ovenmediaengine')
        ok=False
        for _ in range(20):
            try:
                if probe(token):
                    ok=True
                    break
            except (OSError,http.client.HTTPException): pass
            time.sleep(1)
        if not ok: raise RuntimeError('API health check failed')
        write(TOKEN,token,0o640)
        os.chown(TOKEN,0,grp.getgrnam('gostream').gr_gid)
    except BaseException:
        # Guard stays active during rollback and future recovery.
        if TOKEN.exists(): TOKEN.unlink()
        run(DOCKER,'stop','ovenmediaengine')
        overwrite(old)
        run(DOCKER,'start','ovenmediaengine')
        raise
    print('Private API enabled. Test TCP 8081 from an external network; it must be unreachable. Verify original playback.')
if __name__=='__main__':
    main()
