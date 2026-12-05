#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
[[ $EUID == 0 ]] || { echo "Run as root"; exit 1; }
exec 9>/run/lock/omnix-gostream-upgrade.lock
flock -n 9 || { echo "Another upgrade is running"; exit 1; }
DEST=/opt/omnix-gostream
[[ -f "$DEST/app.py" && -s /etc/omnix-gostream/password.hash && -s /etc/omnix-gostream/session.key ]]
systemctl is-active --quiet omnix-gostream
systemctl is-active --quiet omnix-gostream-analytics.timer
[[ -f /etc/systemd/system/omnix-gostream.service.d/60-rc6-auth.conf ]]
nginx -t
/usr/bin/python3 -m py_compile app.py control.py collect.py enable-api.py maintenance.py verify-engine.py
/usr/bin/python3 -m unittest -v test_security
/usr/bin/python3 maintenance.py preflight
/usr/bin/python3 verify-engine.py
runuser -u gostream -- test -r /etc/omnix-gostream/api.token
runuser -u gostream -- test -r /etc/omnix-gostream/operations.json
/usr/bin/python3 - <<'PY'
import app
cfg,status=app.load_operations_policy()
if status!='Enabled':
    raise SystemExit('Production upgrade refused: '+status)
print('PASS Operations policy')
PY
/usr/bin/python3 maintenance.py backup
BACKUP=$(mktemp -d /root/gostream-pre-v1.XXXXXXXX)
cp -a "$DEST/app.py" "$BACKUP/app.py"
echo "Rollback copy: $BACKUP/app.py"
rollback() {
    rc=$?
    trap - ERR
    echo "Upgrade failed; restoring previous manager"
    install -m 0644 "$BACKUP/app.py" "$DEST/app.py.rollback"
    mv -f "$DEST/app.py.rollback" "$DEST/app.py"
    systemctl restart omnix-gostream || true
    exit "$rc"
}
trap rollback ERR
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
systemctl is-active --quiet omnix-gostream
systemctl is-active --quiet omnix-gostream-analytics.timer
trap - ERR
echo "Omnix GoStream Manager v1.0.0 installed. Verify actual login, UI and streaming acceptance. OME and NGINX untouched."
