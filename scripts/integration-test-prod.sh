#!/usr/bin/env bash
set -euo pipefail

# Repeatable end-to-end production integration test:
# 1. Deploys ScrapHostClient_deploy.jar to regular user nerd@scraphost-client
# 2. Claims (on first run) or reuses `client-vm-test.selfhost.wtf` against live https://scraphost.org
# 3. Verifies live IPv6 port-443 challenge + Route 53 AAAA publication (and confirms broken NAT IPv4 A is omitted)
# 4. Verifies real Let's Encrypt DNS-01 certificate issuance via scoped Route 53 TXT delegation
# 5. Verifies external public HTTPS reachability, strict TLS validation, auto-index, and HTTP Range streaming
#    from an outside host (scraphost.1209k.com).

cd "$(dirname "$0")/.."

CLIENT_SSH="${SCRAPHOST_CLIENT_SSH:-nerd@scraphost-client}"
EXTERNAL_VERIFIER_SSH="${SCRAPHOST_SSH_TARGET:-root@scraphost.1209k.com}"
TEST_SUBDOMAIN="${SCRAPHOST_TEST_SUBDOMAIN:-client-vm-test}"
TEST_DOMAIN="${SCRAPHOST_TEST_DOMAIN:-selfhost.wtf}"
TEST_FQDN="${TEST_SUBDOMAIN}.${TEST_DOMAIN}"
REMOTE_WS="/home/nerd/ScrapHostProdTest"

cleanup() {
  ssh "${CLIENT_SSH}" "if [ -f ~/scraphost/prod-test.pid ]; then kill \$(cat ~/scraphost/prod-test.pid) 2>/dev/null || true; rm -f ~/scraphost/prod-test.pid; fi" || true
}
trap cleanup EXIT

echo "[1/6] Running local unit tests & building ScrapHostClient_deploy.jar..."
bazel test //...
bazel build :ScrapHostClient_deploy.jar

echo "[2/6] Uploading ScrapHostClient_deploy.jar to ${CLIENT_SSH}..."
cleanup
ssh "${CLIENT_SSH}" "mkdir -p ~/scraphost '${REMOTE_WS}'"
rsync -aq bazel-bin/ScrapHostClient_deploy.jar "${CLIENT_SSH}:~/scraphost/.ScrapHostClient_deploy.jar.tmp"
ssh "${CLIENT_SSH}" "mv -f ~/scraphost/.ScrapHostClient_deploy.jar.tmp ~/scraphost/ScrapHostClient_deploy.jar"

CLAIM_ARGS=""
if ! ssh "${CLIENT_SSH}" "test -f '${REMOTE_WS}/sites/${TEST_FQDN}/site.json'"; then
  echo "[3/6] First run: will claim ${TEST_FQDN} in production..."
  CLAIM_ARGS="--claim ${TEST_FQDN}"
else
  echo "[3/6] Existing portable site folder found for ${TEST_FQDN}; reusing credentials..."
fi

echo "[4/6] Starting ScrapHostClient as unprivileged user on ${CLIENT_SSH}..."
ssh "${CLIENT_SSH}" "nohup java -jar ~/scraphost/ScrapHostClient_deploy.jar --headless --workspace '${REMOTE_WS}' ${CLAIM_ARGS} --run-seconds 180 > ~/scraphost/prod-test.log 2>&1 < /dev/null & echo \$! > ~/scraphost/prod-test.pid"

echo "[5/6] Waiting for Route 53 AAAA + real Let's Encrypt DNS-01 certificate for ${TEST_FQDN}..."
CERT_READY=0
for i in $(seq 1 45); do
  if ssh "${CLIENT_SSH}" "test -s '${REMOTE_WS}/sites/${TEST_FQDN}/certs/fullchain.pem'"; then
    CERT_READY=1
    break
  fi
  sleep 3
done

ssh "${CLIENT_SSH}" "cat ~/scraphost/prod-test.log"

if [[ "${CERT_READY}" -ne 1 ]]; then
  echo "ERROR: Timed out waiting for Let's Encrypt certificate on ${TEST_FQDN}!" >&2
  exit 1
fi

# Drop a deterministic test payload directly into content/ (local user workflow)
ssh "${CLIENT_SSH}" "printf '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ' > '${REMOTE_WS}/sites/${TEST_FQDN}/content/range-test.mp4'"

echo "[6/6] Verifying public DNS & strict-TLS HTTPS from external host (${EXTERNAL_VERIFIER_SSH})..."
ssh "${EXTERNAL_VERIFIER_SSH}" "resolvectl flush-caches || true"

AAAA_REC="$(dig +short AAAA "${TEST_FQDN}" @ns-1217.awsdns-24.org | head -n1)"
A_REC="$(dig +short A "${TEST_FQDN}" @ns-1217.awsdns-24.org | head -n1)"
echo "Authoritative Route 53 DNS: AAAA=${AAAA_REC:-none} A=${A_REC:-none}"

if [[ -z "${AAAA_REC}" ]]; then
  echo "ERROR: Expected AAAA record for ${TEST_FQDN}, got none!" >&2
  exit 1
fi
if [[ -n "${A_REC}" ]]; then
  echo "ERROR: Expected NO A record for NATed client VM, got ${A_REC}!" >&2
  exit 1
fi

# Wait briefly if external resolver hasn't seen the brand-new subdomain yet, then curl with STRICT TLS (no -k!)
INDEX_HTML="$(ssh "${EXTERNAL_VERIFIER_SSH}" "curl -6 -fsS --retry 5 --retry-delay 2 'https://${TEST_FQDN}/'")"
if [[ "${INDEX_HTML}" != *"range-test.mp4"* ]]; then
  echo "ERROR: Auto-index at https://${TEST_FQDN}/ did not list range-test.mp4!" >&2
  exit 1
fi

RANGE_SLICE="$(ssh "${EXTERNAL_VERIFIER_SSH}" "curl -6 -fsS -r 10-15 'https://${TEST_FQDN}/range-test.mp4'")"
if [[ "${RANGE_SLICE}" != "ABCDEF" ]]; then
  echo "ERROR: Expected HTTP Range bytes 10-15 == 'ABCDEF', got '${RANGE_SLICE}'!" >&2
  exit 1
fi

echo ""
echo "SUCCESS! End-to-end production test passed for https://${TEST_FQDN}/"
echo "  - Unprivileged user bound [::]:443"
echo "  - IPv6 port probe passed; misleading NAT IPv4 443 skipped"
echo "  - Let's Encrypt DNS-01 cert issued & verified with strict TLS"
echo "  - Auto-index and HTTP 206 Range streaming verified over public IPv6"
