#!/usr/bin/env python3
"""Root-only management maintenance. Never restarts or modifies OME."""
import argparse
import hashlib
import json
import os
import sqlite3
import stat
import subprocess
import tempfile
from pathlib import Path
from datetime import datetime, timezone
from contextlib import closing

AUTH=Path('/var/lib/omnix-gostream/auth/sessions.sqlite3')
METRICS=Path('/var/lib/omnix-gostream/analytics/metrics.sqlite3')
ROOT=Path('/var/backups/omnix-gostream-management')
FILES={'auth.sqlite3':AUTH,'metrics.sqlite3':METRICS}

def sha256(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda:f.read(1024*1024),b''): h.update(block)
    return h.hexdigest()

def check_db(path,required):
    with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True)) as c:
        if c.execute('PRAGMA integrity_check').fetchall()!=[('ok',)]:
            raise ValueError('Database integrity check failed')
        names={r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not set(required)<=names: raise ValueError('Required database tables missing')

def copy_db(src,dst,required):
    with closing(sqlite3.connect(src.resolve().as_uri()+'?mode=ro',uri=True,timeout=10)) as source:
        with closing(sqlite3.connect(str(dst),timeout=10)) as target:
            source.backup(target)
    dst.chmod(0o600)
    check_db(dst,required)

def safe_dir(path):
    st=path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode&0o077:
        raise ValueError('Backup directory must be root-owned, mode 0700')

def backup():
    ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
    safe_dir(ROOT)
    dest=Path(tempfile.mkdtemp(prefix=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-'),dir=ROOT))
    manifest={'version':1,'created_utc':datetime.now(timezone.utc).isoformat(),'files':{}}
    for name,src in FILES.items():
        if name=='metrics.sqlite3' and not src.exists(): continue
        path=dest/name
        copy_db(src,path,('sessions','accounts') if name=='auth.sqlite3' else ('samples',))
        manifest['files'][name]={'sha256':sha256(path),'bytes':path.stat().st_size}
    tmp=dest/'manifest.tmp'
    tmp.write_text(json.dumps(manifest,indent=2))
    tmp.chmod(0o600)
    os.replace(tmp,dest/'manifest.json')
    print('Backup complete:',dest)
    return dest

def verify(directory):
    safe_dir(ROOT)
    directory=Path(directory).absolute()
    if directory.parent!=ROOT: raise ValueError('Select a direct child of backup root')
    safe_dir(directory)
    def regular(path):
        st=path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o077 or st.st_nlink!=1:
            raise ValueError('Unsafe backup file')
        return st
    regular(directory/'manifest.json')
    manifest=json.loads((directory/'manifest.json').read_text())
    files=manifest['files']
    if manifest['version']!=1 or 'auth.sqlite3' not in files or not set(files)<=set(FILES):
        raise ValueError('Unsupported backup manifest')
    for name,info in files.items():
        path=directory/name
        st=regular(path)
        if st.st_size!=info['bytes'] or sha256(path)!=info['sha256']:
            raise ValueError('Backup checksum mismatch')
        check_db(path,('sessions','accounts') if name=='auth.sqlite3' else ('samples',))
    print('Verified:',directory)
    return manifest

def restore_auth(directory):
    """Restore only the auth DB; require a stopped manager and explicit CLI approval."""
    import pwd
    manifest=verify(directory)
    source=Path(directory).absolute()/'auth.sqlite3'
    state=subprocess.run(['systemctl','show','-p','ActiveState','--value','omnix-gostream.service'],capture_output=True,text=True,check=True,timeout=10)
    if state.stdout.strip()!='inactive':
        raise ValueError('Stop omnix-gostream.service before restore')
    if not AUTH.is_file() or AUTH.is_symlink():
        raise ValueError('Existing authentication database required')
    # Never remove SQLite journal files automatically. Refuse a potentially
    # open or unclean database rather than discard recoverable transactions.
    for suffix in ('-wal','-shm','-journal'):
        if Path(str(AUTH)+suffix).exists():
            raise ValueError('SQLite sidecar exists; investigate before restore')
    prior=backup()
    account=pwd.getpwnam('gostream')
    fd,tmp=tempfile.mkstemp(prefix='.restore-',dir=AUTH.parent)
    os.close(fd)
    tmp=Path(tmp)
    try:
        copy_db(source,tmp,('sessions','accounts'))
        with closing(sqlite3.connect(str(tmp))) as c:
            with c:
                tables={r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if (Path('/etc/omnix-gostream/totp.secret').exists() and 'user_mfa' in tables and c.execute("SELECT 1 FROM user_mfa WHERE username='admin'").fetchone()):
                    raise ValueError('Conflicting root-managed and database Owner MFA')
                # Old sessions and previously consumed recovery codes must not
                # become valid again after a point-in-time restore.
                for table in ('sessions','session_accounts','mfa_pending','recovery_codes','attempts'):
                    if table in tables: c.execute('DELETE FROM '+table)
        check_db(tmp,('sessions','accounts'))
        os.chown(tmp,account.pw_uid,account.pw_gid)
        tmp.chmod(0o600)
        with tmp.open('rb') as f: os.fsync(f.fileno())
        os.replace(tmp,AUTH)
        fd=os.open(AUTH.parent,os.O_RDONLY|os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)
    finally:
        tmp.unlink(missing_ok=True)
    print('Authentication DB restored. Manager remains stopped.')
    print('Pre-restore safety backup:',prior)
    print('All sessions and recovery codes revoked. TOTP keys are from the selected backup.')
    print('Verify access using the restored authenticator. Re-enroll MFA to generate new recovery codes.')

def preflight():
    checks=[('Ubuntu 22.04 or 24.04', any(x in Path('/etc/os-release').read_text().splitlines() for x in ('VERSION_ID="22.04"','VERSION_ID="24.04"')) and 'ID=ubuntu' in Path('/etc/os-release').read_text().splitlines())]
    for name,cmd in [('Manager active',['systemctl','is-active','--quiet','omnix-gostream']),('NGINX configuration',['nginx','-t']),('QR dependencies',['/usr/bin/python3','-c','import qrcode; from PIL import Image']),('Engine running',['docker','inspect','-f','{{.State.Running}}','ovenmediaengine'])]:
        try:
            r=subprocess.run(cmd,capture_output=True,text=True,timeout=10)
            ok=r.returncode==0 and (name!='Engine running' or r.stdout.strip()=='true')
        except (OSError,subprocess.TimeoutExpired): ok=False
        checks.append((name,ok))
    try: check_db(AUTH,('sessions','accounts'));ok=True
    except (OSError,ValueError,sqlite3.Error): ok=False
    checks.append(('Authentication DB integrity',ok))
    for name,ok in checks: print(('PASS' if ok else 'FAIL'),name)
    return all(ok for _,ok in checks)

def main():
    os.umask(0o077)
    if os.geteuid()!=0: raise SystemExit('Run as root')
    p=argparse.ArgumentParser()
    sub=p.add_subparsers(dest='action',required=True)
    sub.add_parser('backup')
    sub.add_parser('preflight')
    v=sub.add_parser('verify');v.add_argument('directory')
    restore=sub.add_parser('restore-auth');restore.add_argument('directory');restore.add_argument('--confirm-invalidate-sessions-and-recovery-codes',action='store_true',required=True)
    args=p.parse_args()
    if args.action=='backup': backup()
    elif args.action=='verify': verify(args.directory)
    elif args.action=='restore-auth': restore_auth(args.directory)
    elif not preflight(): raise SystemExit(1)

if __name__=='__main__': main()
