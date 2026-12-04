#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
[[ $EUID == 0 ]] || { echo "Run as root"; exit 1; }
DEST=/opt/omnix-gostream
[[ -f "$DEST/app.py" && -f /etc/omnix-gostream/password.hash ]]
systemctl is-active --quiet omnix-gostream
nginx -t
/usr/bin/python3 -m py_compile app.py control.py
/usr/bin/python3 -m unittest -v test_security
BACKUP=$(mktemp -d /root/gostream-rc1-backup.XXXXXXXX)
cp -a "$DEST/app.py" "$BACKUP/app.py"
echo "Rollback copy: $BACKUP/app.py"
rollback() {
    echo "Update failed; restoring previous manager"
    install -m 0644 "$BACKUP/app.py" "$DEST/app.py"
    systemctl restart omnix-gostream || true
}
trap rollback ERR
install -m 0644 app.py "$DEST/app.py.new"
mv -f "$DEST/app.py.new" "$DEST/app.py"
systemctl restart omnix-gostream
ok=0
for i in $(seq 1 15); do
    code=$(curl -s --max-time 2 -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/manager/ || true)
    if [[ "$code" == 401 ]]; then ok=1; break; fi
    sleep 1
done
[[ "$ok" == 1 ]]
trap - ERR
echo "RC2 manager installed. Verify authenticated dashboard and streaming playback. OME untouched."
