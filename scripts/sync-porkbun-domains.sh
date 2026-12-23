#!/usr/bin/env bash
set -euo pipefail

# Discovers all ACTIVE domains in Porkbun, creates/verifies Route 53 Hosted Zones,
# updates Porkbun NS records to Route 53's 4 nameservers, points apex A/AAAA
# records at scraphost.1209k.com, configures AWS creds on scraphost.1209k.com,
# and syncs all zones into the production SQLite `domains` table.
#
# Reads credentials from keys.txt (gitignored) unless already set in environment.
# Pass `--dry-run` to preview Porkbun & Route 53 state without mutating anything.

cd "$(dirname "$0")/.."

KEYS_FILE="${SCRAPHOST_KEYS_FILE:-keys.txt}"
TARGET_HOST="${SCRAPHOST_SSH_TARGET:-root@scraphost.1209k.com}"
MANAGEMENT_HOST="${SCRAPHOST_MANAGEMENT_HOST:-scraphost.1209k.com}"
PUBLIC_HOST="${SCRAPHOST_PUBLIC_HOST:-scraphost.org}"
PRIMARY_DOMAIN="${SCRAPHOST_PRIMARY_DOMAIN:-scraphost.org}"

DRY_RUN_FLAG=""
if [[ "${1:-}" == "--dry-run" ]]; then
  DRY_RUN_FLAG="--dry-run"
fi

if [[ -z "${AWS_ACCESS_KEY_ID:-}" || -z "${PORKBUN_API_KEY:-}" ]]; then
  if [[ ! -r "${KEYS_FILE}" ]]; then
    echo "Error: ${KEYS_FILE} not found and env vars not set." >&2
    exit 1
  fi
  AWS_ACCESS_KEY_ID="$(awk '/^AKIA[A-Z0-9]+$/ {print $1; exit}' "${KEYS_FILE}")"
  AWS_SECRET_ACCESS_KEY="$(awk '/^AKIA[A-Z0-9]+$/ {getline; print $1; exit}' "${KEYS_FILE}")"
  PORKBUN_API_KEY="$(awk '/^pk1_[A-Za-z0-9_]+$/ {print $1; exit}' "${KEYS_FILE}")"
  PORKBUN_SECRET_KEY="$(awk '/^sk1_[A-Za-z0-9_]+$/ {print $1; exit}' "${KEYS_FILE}")"
fi

if [[ -z "${AWS_ACCESS_KEY_ID}" || -z "${AWS_SECRET_ACCESS_KEY}" || -z "${PORKBUN_API_KEY}" || -z "${PORKBUN_SECRET_KEY}" ]]; then
  echo "Error: Could not parse all 4 keys (AWS AKIA/secret + Porkbun pk1/sk1) from ${KEYS_FILE}." >&2
  exit 1
fi

export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY PORKBUN_API_KEY PORKBUN_SECRET_KEY

APEX_V4="$(dig +short A "${MANAGEMENT_HOST}" | head -n1)"
APEX_V6="$(dig +short AAAA "${MANAGEMENT_HOST}" | head -n1)"

echo "[1/3] Building ScrapHostAdmin..."
bazel build :ScrapHostAdmin_deploy.jar

echo "[2/3] Syncing Porkbun domains -> AWS Route 53 (apex A=${APEX_V4}, AAAA=${APEX_V6})..."
ARGS=(sync-porkbun-remote --primary "${PRIMARY_DOMAIN}")
if [[ -n "${APEX_V4}" ]]; then
  ARGS+=(--apex-ipv4 "${APEX_V4}")
fi
if [[ -n "${APEX_V6}" ]]; then
  ARGS+=(--apex-ipv6 "${APEX_V6}")
fi
if [[ -n "${DRY_RUN_FLAG}" ]]; then
  ARGS+=(--dry-run)
fi

SYNC_OUTPUT="$(java -jar bazel-bin/ScrapHostAdmin_deploy.jar "${ARGS[@]}" | tee /dev/stderr)"

if [[ -n "${DRY_RUN_FLAG}" ]]; then
  echo "Dry-run complete (skipped remote server update)."
  exit 0
fi

echo "[3/3] Updating /etc/default/scraphost & registering active Porkbun domains on ${TARGET_HOST}..."
rsync -aq bazel-bin/ScrapHostAdmin_deploy.jar "${TARGET_HOST}:/opt/scraphost/.ScrapHostAdmin_deploy.jar.tmp"
ssh "${TARGET_HOST}" "mv -f /opt/scraphost/.ScrapHostAdmin_deploy.jar.tmp /opt/scraphost/ScrapHostAdmin_deploy.jar"

# Idempotently update AWS keys in /etc/default/scraphost via stdin without exposing keys on process args
ssh "${TARGET_HOST}" "touch /etc/default/scraphost && chmod 600 /etc/default/scraphost && \
  grep -v -E '^(AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY)=' /etc/default/scraphost > /etc/default/.scraphost.tmp || true"

{
  printf 'AWS_ACCESS_KEY_ID=%s\n' "${AWS_ACCESS_KEY_ID}"
  printf 'AWS_SECRET_ACCESS_KEY=%s\n' "${AWS_SECRET_ACCESS_KEY}"
} | ssh "${TARGET_HOST}" "cat >> /etc/default/.scraphost.tmp && chmod 600 /etc/default/.scraphost.tmp && mv -f /etc/default/.scraphost.tmp /etc/default/scraphost"

while read -r tag dom zone role; do
  [[ "${tag}" == "SYNCED_ZONE" ]] || continue
  PFLAG=""
  [[ "${role}" == "PRIMARY" ]] && PFLAG="--primary"
  ssh -n "${TARGET_HOST}" "runuser -u scraphost -- java -jar /opt/scraphost/ScrapHostAdmin_deploy.jar --db /var/lib/scraphost/scraphost.db add-domain '${dom}' '${zone}' ${PFLAG}"
done <<< "${SYNC_OUTPUT}"

ssh "${TARGET_HOST}" "resolvectl flush-caches || true; systemctl restart scraphost.service"

sleep 2
echo "Live domain pool on https://${PUBLIC_HOST}/api/v1/domains:"
curl -fsS "https://${PUBLIC_HOST}/api/v1/domains"
echo ""
