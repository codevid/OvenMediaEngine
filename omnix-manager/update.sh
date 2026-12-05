#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
[[ $EUID == 0 ]] || { echo "Run as root"; exit 1; }
DEST=/opt/omnix-gostream
[[ -f "$DEST/app.py" && -f /etc/omnix-gostream/password.hash ]]
systemctl is-active --quiet omnix-gostream
nginx -t
/usr/bin/python3 -m py_compile app.py control.py collect.py maintenance.py
/usr/bin/python3 -m unittest -v test_security
/usr/bin/python3 maintenance.py preflight
/usr/bin/python3 maintenance.py backup
BACKUP=$(mktemp -d /root/gostream-pre-rc19.XXXXXXXX)
cp -a "$DEST/app.py" "$BACKUP/app.py"
echo "Rollback copy: $BACKUP/app.py"
install -d -o gostream -g gostream -m 0700 /var/lib/omnix-gostream/auth
if [[ ! -e /etc/omnix-gostream/session.key ]]; then
    /usr/bin/python3 - <<'PY'
import os,secrets,grp
with open('/etc/omnix-gostream/session.key','xb') as f:
    os.fchmod(f.fileno(),0o640)
    os.fchown(f.fileno(),0,grp.getgrnam('gostream').gr_gid)
    f.write(secrets.token_bytes(32))
PY
fi
DROP=/etc/systemd/system/omnix-gostream.service.d
install -d -m 0755 "$DROP"
if [[ -e "$DROP/60-rc6-auth.conf" ]]; then
    cp -a "$DROP/60-rc6-auth.conf" "$BACKUP/dropin"
fi
rollback() {
    echo "Update failed; restoring previous manager"
    systemctl disable --now omnix-gostream-analytics.timer 2>/dev/null || true
    install -m 0644 "$BACKUP/app.py" "$DEST/app.py"
    if [[ -e "$BACKUP/dropin" ]]; then
        cp -a "$BACKUP/dropin" "$DROP/60-rc6-auth.conf"
    else
        rm -f "$DROP/60-rc6-auth.conf"
    fi
    systemctl daemon-reload
    systemctl restart omnix-gostream || true
}
trap rollback ERR
cat >"$DROP/60-rc6-auth.conf" <<'UNIT'
[Service]
ReadWritePaths=/var/lib/omnix-gostream/auth
UNIT
systemctl daemon-reload
install -m 0644 app.py "$DEST/app.py.new"
mv -f "$DEST/app.py.new" "$DEST/app.py"
systemctl restart omnix-gostream
ok=0
for i in $(seq 1 15); do
    code=$(curl -s --max-time 2 -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/manager/ || true)
    if [[ "$code" == 303 ]]; then ok=1; break; fi
    sleep 1
done
[[ "$ok" == 1 ]]
[[ "$(curl -s --max-time 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/manager/login)" == 200 ]]
install -d -o gostream -g gostream -m 0700 /var/lib/omnix-gostream/analytics
install -m 0644 collect.py "$DEST/collect.py"
cat >/etc/systemd/system/omnix-gostream-analytics.service <<'UNIT'
[Unit]
Description=GoStream host telemetry collector
[Service]
Type=oneshot
User=gostream
Group=gostream
UMask=0077
ExecStart=/usr/bin/python3 /opt/omnix-gostream/collect.py
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/omnix-gostream/analytics
CapabilityBoundingSet=
TimeoutStartSec=15
UNIT
cat >/etc/systemd/system/omnix-gostream-analytics.timer <<'UNIT'
[Unit]
Description=Collect GoStream host telemetry every minute
[Timer]
OnBootSec=20s
OnUnitActiveSec=60s
[Install]
WantedBy=timers.target
UNIT
# AI request timeout may need more than the existing 15-second worker limit.
# Keep the existing Gunicorn timeout unchanged; use a fast private inference server.
systemctl daemon-reload
systemctl start omnix-gostream-analytics.service
systemctl enable --now omnix-gostream-analytics.timer
trap - ERR
echo "RC19 manager installed. Verify authenticated dashboard, reports and streaming playback. OME untouched."
