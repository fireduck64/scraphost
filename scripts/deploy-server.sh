#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

TARGET_HOST="${SCRAPHOST_SSH_TARGET:-root@scraphost.1209k.com}"
PUBLIC_HOST="${SCRAPHOST_PUBLIC_HOST:-scraphost.org}"
REMOTE_APP_DIR="${SCRAPHOST_REMOTE_DIR:-/opt/scraphost}"
REMOTE_DATA_DIR="${SCRAPHOST_REMOTE_DATA_DIR:-/var/lib/scraphost}"
WINBUILD_DIR="${SCRAPHOST_WINBUILD_DIR:-${HOME}/Dropbox/scraphost}"

echo "[1/5] Running unit and integration tests..."
bazel test //...

echo "[2/5] Building self-contained server, admin & client deploy JARs..."
bazel build :ScrapHostServer_deploy.jar :ScrapHostAdmin_deploy.jar :ScrapHostClient_deploy.jar
CUR_VER="$(head -n1 scraphost-ver.txt | tr -d '[:space:]')"

echo "[3/5] Preparing remote directories & uploading JARs atomically to ${TARGET_HOST}:${REMOTE_APP_DIR}..."
ssh "${TARGET_HOST}" "command -v sqlite3 >/dev/null 2>&1 || (apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq sqlite3)
mkdir -p '${REMOTE_APP_DIR}' '${REMOTE_DATA_DIR}/downloads' '${REMOTE_DATA_DIR}/certs' '${REMOTE_DATA_DIR}/web'
if [ ! -s '${REMOTE_DATA_DIR}/ip2asn-combined.tsv' ]; then
  echo 'Fetching public-domain IPtoASN table for ISP detection...'
  curl -fsSL 'https://iptoasn.com/data/ip2asn-combined.tsv.gz' | gunzip > '${REMOTE_DATA_DIR}/.ip2asn-combined.tsv.tmp' && \
  mv -f '${REMOTE_DATA_DIR}/.ip2asn-combined.tsv.tmp' '${REMOTE_DATA_DIR}/ip2asn-combined.tsv' || rm -f '${REMOTE_DATA_DIR}/.ip2asn-combined.tsv.tmp'
fi"

rsync -aq bazel-bin/ScrapHostServer_deploy.jar "${TARGET_HOST}:${REMOTE_APP_DIR}/.ScrapHostServer_deploy.jar.tmp"
rsync -aq bazel-bin/ScrapHostAdmin_deploy.jar "${TARGET_HOST}:${REMOTE_APP_DIR}/.ScrapHostAdmin_deploy.jar.tmp"

ssh "${TARGET_HOST}" "mv -f '${REMOTE_APP_DIR}/.ScrapHostServer_deploy.jar.tmp' '${REMOTE_APP_DIR}/ScrapHostServer_deploy.jar' && \
                      mv -f '${REMOTE_APP_DIR}/.ScrapHostAdmin_deploy.jar.tmp' '${REMOTE_APP_DIR}/ScrapHostAdmin_deploy.jar'"

echo "[3b/5] Publishing current v${CUR_VER} downloads to ${TARGET_HOST}:${REMOTE_DATA_DIR}/downloads/..."
STAGE_DL="$(mktemp -d)"
cp bazel-bin/ScrapHostClient_deploy.jar "${STAGE_DL}/ScrapHostClient-${CUR_VER}.jar"
if [[ -f "${WINBUILD_DIR}/ScrapHost-${CUR_VER}.msi" ]]; then
  cp "${WINBUILD_DIR}/ScrapHost-${CUR_VER}.msi" "${STAGE_DL}/"
fi
if [[ -f "${WINBUILD_DIR}/ScrapHost-latest.msi" ]]; then
  cp "${WINBUILD_DIR}/ScrapHost-latest.msi" "${STAGE_DL}/"
fi
rsync -avP --delete --delay-updates "${STAGE_DL}/" "${TARGET_HOST}:${REMOTE_DATA_DIR}/downloads/"
rm -rf "${STAGE_DL}"

if [[ -d "web" ]]; then
  echo "[3c/5] Syncing web/ Markdown docs & static assets to ${TARGET_HOST}:${REMOTE_DATA_DIR}/web/..."
  rsync -avP --delete --delay-updates web/ "${TARGET_HOST}:${REMOTE_DATA_DIR}/web/"
fi

echo "[4/5] Installing/updating systemd unit and restarting scraphost.service..."
ssh "${TARGET_HOST}" "id -u scraphost >/dev/null 2>&1 || useradd --system --home-dir '${REMOTE_DATA_DIR}' --shell /usr/sbin/nologin scraphost
touch /etc/default/scraphost
chmod 600 /etc/default/scraphost
cat > /etc/systemd/system/scraphost.service <<UNIT
[Unit]
Description=ScrapHost Central Monolith
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=scraphost
Group=scraphost
EnvironmentFile=-/etc/default/scraphost
ExecStart=/usr/bin/java -Xmx512m -jar ${REMOTE_APP_DIR}/ScrapHostServer_deploy.jar --data-dir ${REMOTE_DATA_DIR}
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
UNIT
chown -R scraphost:scraphost '${REMOTE_DATA_DIR}'
systemctl daemon-reload
systemctl enable scraphost.service
systemctl restart scraphost.service"

echo "[5/5] Waiting for service startup & Let's Encrypt certificate on https://${PUBLIC_HOST}..."
for attempt in $(seq 1 15); do
  if curl -fsS "https://${PUBLIC_HOST}/api/v1/whoami" >/dev/null 2>&1; then
    curl -fsS "https://${PUBLIC_HOST}/api/v1/whoami"
    echo ""
    echo "Deploy complete and verified with valid TLS!"
    exit 0
  fi
  sleep 2
done

echo "Checking service logs (TLS cert may still be issuing):"
ssh "${TARGET_HOST}" "journalctl -u scraphost.service -n 30 --no-pager"
curl -kfsS "https://${PUBLIC_HOST}/api/v1/whoami"
echo ""
