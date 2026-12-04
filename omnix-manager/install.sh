#!/usr/bin/env bash
set -euo pipefail
umask 027
cd "$(dirname "$0")"
[[ $EUID == 0 ]] || { echo "Run as root"; exit 1; }
DOMAIN=${1:?Usage: sudo bash install.sh domain [admin-ip-or-cidr]}
ALLOW=${2:-public}
python3 - "$DOMAIN" "$ALLOW" <<'PY'
import sys,re,ipaddress
assert re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9.-]{1,251}[a-zA-Z0-9]',sys.argv[1]) and '..' not in sys.argv[1]
if sys.argv[2] != "public":
    n=ipaddress.ip_network(sys.argv[2],strict=False)
    assert n.prefixlen>0
PY
RECOVER=${GOSTREAM_RECOVER_PARTIAL:-0}
if [[ "$RECOVER" == 1 ]]; then
    [[ -d /etc/omnix-gostream && ! -L /etc/omnix-gostream ]] || { echo "No partial installation directory"; exit 1; }
    for f in /etc/omnix-gostream/password.hash /etc/omnix-gostream/csrf /etc/omnix-gostream/origin /etc/systemd/system/omnix-gostream.service /etc/systemd/system/omnix-gostream-snapshot.service /etc/systemd/system/omnix-gostream-snapshot.timer /etc/nginx/conf.d/omnix-gostream.conf; do
        [[ ! -e "$f" && ! -L "$f" ]] || { echo "Recovery refused: existing $f"; exit 1; }
    done
    if systemctl is-active --quiet nginx; then echo "Stop and review existing nginx first"; exit 1; fi
    [[ -z "$(find /etc/nginx/sites-enabled /etc/nginx/conf.d -mindepth 1 -maxdepth 1 ! -name default -print 2>/dev/null)" ]] || { echo "Other nginx sites detected"; exit 1; }
else
    [[ ! -e /etc/omnix-gostream ]] || { echo "Existing or partial installation; see README recovery"; exit 1; }
    [[ ! -e /etc/nginx ]] && ! command -v nginx >/dev/null || { echo "Existing nginx detected; manual integration required"; exit 1; }
fi
[[ -r /etc/letsencrypt/live/$DOMAIN/fullchain.pem && -r /etc/letsencrypt/live/$DOMAIN/privkey.pem ]]
[[ "$(docker inspect -f '{{.HostConfig.NetworkMode}}' ovenmediaengine)" == host ]]
[[ "$(docker inspect -f '{{.State.Running}}' ovenmediaengine)" == true ]]
for port in 80 443 18080; do
  [[ -z "$(ss -H -ltn "sport = :$port")" ]] || { echo "TCP $port busy"; exit 1; }
done
apt-get update
apt-get install -y python3-flask gunicorn nginx
systemctl stop nginx
rm -f /etc/nginx/sites-enabled/default
getent passwd gostream >/dev/null || useradd --system --user-group --home-dir /nonexistent --shell /usr/sbin/nologin gostream
install -d -m 0755 /opt/omnix-gostream /var/lib/omnix-gostream
install -d -o root -g gostream -m 0750 /etc/omnix-gostream
install -m 0644 app.py /opt/omnix-gostream/app.py
install -m 0700 control.py /opt/omnix-gostream/control.py
[[ -t 0 && -t 1 ]] || { echo "Interactive terminal required"; exit 1; }
python3 - "$DOMAIN" <<'PY'
import getpass,secrets,sys,os,grp
from pathlib import Path
from werkzeug.security import generate_password_hash
while True:
    p=getpass.getpass('Admin password (min 16 characters): ')
    if len(p)<16:
        print('Password too short; try again.',file=sys.stderr)
        continue
    if p!=getpass.getpass('Confirm password: '):
        print('Passwords differ; try again.',file=sys.stderr)
        continue
    break
for name,value in [('password.hash',generate_password_hash(p,method='pbkdf2:sha256:600000')),('csrf',secrets.token_urlsafe(32)),('origin','https://'+sys.argv[1])]:
    path=Path('/etc/omnix-gostream')/name
    path.write_text(value)
    os.chown(path,0,grp.getgrnam('gostream').gr_gid)
    os.chmod(path,0o640)
PY
/usr/bin/python3 /opt/omnix-gostream/control.py snapshot
cat >/etc/systemd/system/omnix-gostream.service <<'UNIT'
[Unit]
Description=Omnix GoStream Manager
After=network.target
[Service]
User=gostream
Group=gostream
WorkingDirectory=/opt/omnix-gostream
ExecStart=/usr/bin/gunicorn --bind 127.0.0.1:18080 --workers 2 --timeout 15 app:app
Restart=on-failure
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
CapabilityBoundingSet=
CPUQuota=200%
MemoryMax=2G
[Install]
WantedBy=multi-user.target
UNIT
cat >/etc/systemd/system/omnix-gostream-snapshot.service <<'UNIT'
[Unit]
Description=GoStream read-only discovery snapshot
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /opt/omnix-gostream/control.py snapshot
UMask=0077
UNIT
cat >/etc/systemd/system/omnix-gostream-snapshot.timer <<'UNIT'
[Unit]
Description=Refresh GoStream discovery
[Timer]
OnBootSec=15s
OnUnitActiveSec=30s
[Install]
WantedBy=timers.target
UNIT
ACCESS=""
if [[ "$ALLOW" != public ]]; then
    ACCESS=$(printf "allow 127.0.0.1;\n    allow %s;\n    deny all;" "$ALLOW")
fi
cat >/etc/nginx/conf.d/omnix-gostream.conf <<EOF
limit_req_zone \$binary_remote_addr zone=gostream_limit:10m rate=12r/m;
limit_req_zone \$server_name zone=gostream_global:1m rate=2r/s;
limit_conn_zone \$binary_remote_addr zone=gostream_conn:10m;
server {
    listen 443 ssl;
    server_name $DOMAIN;
    ssl_certificate /etc/letsencrypt/live/$DOMAIN/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/$DOMAIN/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    client_max_body_size 16k;
    $ACCESS
    add_header Strict-Transport-Security "max-age=86400" always;
    location = / { return 302 /manager/; }
    location /manager/ {
        limit_req zone=gostream_limit burst=5 nodelay;
        limit_req zone=gostream_global burst=10 nodelay;
        limit_req_status 429;
        limit_conn gostream_conn 5;
        limit_conn_status 429;
        proxy_pass http://127.0.0.1:18080;
        proxy_set_header Host $DOMAIN;
        proxy_set_header Authorization \$http_authorization;
        proxy_set_header Origin \$http_origin;
    }
    location / { return 404; }
}
EOF
nginx -t
install -d -m 0755 /etc/letsencrypt/renewal-hooks/deploy
cat >/etc/letsencrypt/renewal-hooks/deploy/omnix-gostream-nginx <<'HOOK'
#!/bin/sh
systemctl reload nginx
HOOK
chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/omnix-gostream-nginx
systemctl daemon-reload
systemctl enable --now omnix-gostream.service omnix-gostream-snapshot.timer nginx
echo "Open https://$DOMAIN/manager/ (access mode: $ALLOW; username admin). OME unchanged."
