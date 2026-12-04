# Omnix GoStream Manager RC1

Pilot for Ubuntu 22.04 / Docker host networking / OME 0.20.0 / XML schema 8 / one static application. Independent manager; no OME replacement or automatic API enablement. Not a complete Wowza replacement or production security certification.

## Install
Review all files before executing as root. Requires fresh nginx installation, TCP 80/443/18080 free, existing Let's Encrypt certificate matching domain and a working ovenmediaengine container. Have a VM snapshot and console access. The installer installs nginx (package may briefly start the default HTTP site), then removes its default site and configures HTTPS only. Do not run during certificate renewal.

```bash
sudo apt-get update
sudo apt-get install -y git
git clone --depth 1 --single-branch --branch omnix-gostream-manager-rc1 https://github.com/codevid/OvenMediaEngine.git
cd OvenMediaEngine/omnix-manager
sudo apt-get install -y python3-flask
python3 -m unittest -v test_security
bash -n install.sh
python3 -m py_compile app.py control.py
sudo bash install.sh YOUR_DOMAIN
```

Open https://YOUR_DOMAIN/manager/ from any IP address, login admin with the password entered at installation. Use a long unique password. Do not enable the API publicly; optional read-only discovery client uses 127.0.0.1:8081 and /etc/omnix-gostream/api.token (root:gostream 0640). API activation is outside RC1.

## Verify
```bash
sudo systemctl status omnix-gostream omnix-gostream-snapshot.timer nginx --no-pager
sudo nginx -t
sudo ss -ltnp
sudo docker ps
sudo journalctl -u omnix-gostream -n 50 --no-pager
sudo certbot renew --dry-run
```
Confirm existing RTMP and WebRTC/LLHLS playback separately. Check unauthenticated external requests return 401 and valid credentials work; rate-limited requests return 429. No automated load test.

## Maintenance
Download a validated JSON draft from the UI, transfer securely to the server, inspect its values, then in an approved maintenance window:
```bash
sudo python3 /opt/omnix-gostream/control.py apply --draft /root/gostream-draft.json --maintenance
```
This stops OME, backs up original XML under /var/backups/omnix-gostream, writes the same inode, restarts and checks running state/hash. All viewers will disconnect. Startup/hash checks are not a media health test. Verify playback manually. XML is reserialized; inspect differences first in staging. Recovery on unexpected power loss or rollback failure may require manual restore. Do not use on multiple static applications or included configs. Values are locally bounded, not full OME semantic validation.

Manual recovery using a specifically selected known-good backup:
```bash
sudo docker stop ovenmediaengine
sudo sh -c 'cat "$1" > /opt/ovenmediaengine/conf/Server.xml' sh /var/backups/omnix-gostream/SELECTED.xml
sudo docker start ovenmediaengine
sudo python3 /opt/omnix-gostream/control.py snapshot
```

## Disable manager
```bash
sudo systemctl disable --now omnix-gostream.service omnix-gostream-snapshot.timer
sudo rm -f /etc/nginx/conf.d/omnix-gostream.conf /etc/letsencrypt/renewal-hooks/deploy/omnix-gostream-nginx
sudo nginx -t
sudo systemctl reload nginx
```
If nginx has no other sites, stop and disable it instead. Retain backups and credentials until no longer required. This does not revert deliberately applied OME settings.

## Security review and limits
Static manual review: fixed localhost API destination, no arbitrary command from HTTP, no Docker socket, non-root web process, optional nginx IP allowlist, public HTTPS by default, per-IP and global throttling, Basic auth over HTTPS, PBKDF2 password hash, Origin and CSRF validation, HTML escaping, XML DTD/entity rejection, bounded draft values, stale-draft check, root-only maintenance, backups. No actual server execution, dependency CVE scan, penetration test, media integration or load test performed. Regression suite supplied but not executed in the publishing environment. HTTP Basic does not provide MFA or application logout; close browser session; private/VPN access is still recommended for sensitive deployments. Root installer is not transactional; partial installs require manual cleanup. Public mode increases exposure to password attacks and denial of service; use a unique random password, keep packages patched, monitor logs, and add MFA before production use. Root snapshot service reads only selected config values and container metadata. Upgrade and test OS dependencies separately.

## Public access for existing installations
Back up /etc/nginx/conf.d/omnix-gostream.conf, then remove the three allow/deny directives from that file only. Run nginx -t before systemctl reload nginx. To match the new installer, set the rate zone to 12r/m, add a global server-name zone at 2r/s and a connection zone keyed by binary remote address, and use the limits in install.sh. Do not rerun the installer on an installed instance. Optional IP restriction is still supported with a second installer argument. Only TCP 443 needs public access for the manager; the backend and OME management API remain private.

## Recover a password-stage partial installation
If installation stopped at Password invalid before creating credentials, systemd units or nginx site configuration, update the checkout and run from an interactive SSH terminal:

```bash
git pull --ff-only origin omnix-gostream-manager-rc1
bash -n install.sh
sudo env GOSTREAM_RECOVER_PARTIAL=1 bash install.sh YOUR_DOMAIN
``
The recovery mode refuses existing credential files, GoStream units, nginx site configuration, other enabled nginx sites and active nginx. Do not delete existing credentials or sites to bypass these checks. Invalid passwords now prompt again instead of aborting. Recovery does not restart OME. Other partial installation stages still require manual review. No live Ubuntu integration test has been run.

## RC2 upgrade for an existing RC1 installation
From the existing clone, fetch and switch to omnix-gostream-manager-rc2, then run sudo bash update.sh from omnix-manager. The updater only replaces app.py, tests syntax and regression suite before installation, backs up the installed app and restarts only the manager service. HTTP 401 is a limited liveness check, not authenticated integration testing. Verify dashboard, SSL, CPU/network sampling and existing streaming manually. No password, nginx, Docker or OME XML change. REST inventory requires separately secured API activation. Recording, restreaming, encoding editor, AI and settings remain reserved modules; no complete production claim. Public Basic authentication still lacks MFA. No live server test or dependency scan has been performed. For clean RC2 installations use install.sh as above but clone the RC2 branch.

## RC3 upgrade and optional private API activation
Fetch and switch to omnix-gostream-manager-rc3, run bash -n update.sh, python3 -m py_compile app.py control.py enable-api.py, python3 -m unittest -v test_security, then sudo bash update.sh. This upgrades only the manager, not OME. The API remains disabled until explicitly activated.

API activation is optional and disconnects all viewers. Schedule a maintenance window, take a VM snapshot, verify existing playback and review firewall policy with the IDC. Install nftables tools if missing (do not enable the generic nftables service or flush rules). Run sudo python3 enable-api.py --maintenance from the RC3 checkout. The script expects host networking, schema 8, the original single-file bind mount and no preexisting API. It installs a dedicated inet input chain dropping TCP 8081 on non-loopback interfaces, adds a Docker systemd dependency for boot ordering, backs up XML, generates a token, restarts the engine and checks API authentication. The guard is retained on failure. Do not flush nftables or disable the guard while the API is configured. Existing firewall managers that flush the ruleset can remove this protection; an IDC firewall deny for TCP 8081 is strongly recommended as independent protection. If the guard setup fails, inspect its files and service before retrying; do not bypass the checks.

Verify sudo nft list table inet omnix_api_guard; systemctl status omnix-gostream-api-guard.service; docker ps. Test TCP 8081 from a separate external host (must not connect), and verify all original media playback. The API might listen on all interfaces; the firewall is its isolation mechanism. Do not publish API credentials. The manager supports stream details and selected connection/traffic counters; missing values are unavailable, not zero. Playback URLs are candidates, not tested streams. No embedded player, RTSP/SRT configuration or stream mutation in this release. No live integration test or firewall execution in publishing environment. Existing Basic authentication still lacks MFA.

## RC4 Media Processing Studio
Upgrade from RC3 using the RC4 branch and the existing update.sh. Media Profile Studio exports a standalone OutputProfile XML candidate, not a full Server.xml. Presets: mobile (360/480p), balanced (480/720p), HD (480/720/1080p), H.264 software encoding, 25/30 fps, separate AAC and Opus playlists. Existing output remains unchanged; additional output has a suffix. Inspect XML against the exact OME 0.20.0 schema, test in staging, then merge into OutputProfiles of the intended application only during an approved maintenance window. Do not replace Server.xml with the fragment. CPU load, input aspect ratio, keyframe alignment, codec and playback compatibility must be tested. The installed engine is not modified by RC4. The original documentation URLs for the specific tag could not be retrieved in the publishing environment; general official ABR docs were consulted. No runtime schema validation or live tests performed.

Recording page estimates decimal GB from bitrate, hours, days and concurrent recordings; no actual recording yet. A persistent media mount, FILE publisher and disk quota are required. Restreaming page is a readiness view, not a working push controller. Arbitrary URLs are not sent to OME. Push publisher and allowlisted egress destinations require separate setup. Regression tests cover preset validation and rendition references, but have not been executed in the publishing environment. No MFA or production penetration test yet.

## RC8 guarded recording operations
Upgrade existing RC7 with update.sh. The RC7 login fixes are retained. Recording is default-deny and does not modify OME or storage. The root-managed /etc/omnix-gostream/operations.json must explicitly enable recording for one real vhost/application, e.g. {"enabled":true,"host":"default","application":"app","recording":true}. Use root:gostream mode 0640. Do not enable until the private OME API, FILE publisher, verified output stream names, a dedicated quota-limited filesystem mounted at /var/lib/omnix-gostream/recordings and matching writable Docker bind mount, and server-defined recording/metadata paths have been validated in staging. The original deployment lacks verified persistent recording storage. The preflight checks mount status and 10 GiB free and checks task count before start; these are not continuous limits or race-free quotas. Recording can fill storage after start. Use filesystem quotas and monitoring independently. Only GoStream-prefixed IDs are shown/stoppable; this is a naming convention, not proof of ownership. No user-supplied filesystem paths or remote URLs are forwarded. HTTP 200 means API accepted, not media verified. No automatic engine restart. No live test against OME 0.20.0 or full integration/security audit performed. Do not enable production recording until tested. RTSP pull, push, stream termination, embedded player, application mutation and recording library remain unimplemented. Official reference: https://ovenmedia.com/docs/ome/rest-api/v1/virtualhost/application/recording .
