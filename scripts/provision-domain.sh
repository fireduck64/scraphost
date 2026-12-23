#!/usr/bin/env bash
set -euo pipefail

# Idempotently creates (or finds) an AWS Route 53 Hosted Zone for <domain>,
# points apex A / AAAA records at scraphost.1209k.com, updates registrar NS
# records via AWS route53domains (or Porkbun API if PORKBUN_API_KEY is set),
# and registers the domain in the ScrapHost monolith database.

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <domain> [--primary] [description]" >&2
  exit 1
fi

DOMAIN="$1"
shift
PRIMARY_FLAG=""
DESCRIPTION=""
while [[ $# -gt 0 ]]; do
  if [[ "$1" == "--primary" ]]; then
    PRIMARY_FLAG="--primary"
    shift
  else
    DESCRIPTION="$1"
    shift
  fi
done

MONOLITH_HOST="${SCRAPHOST_SSH_TARGET:-scraphost.1209k.com}"

echo "[1/4] Checking Route 53 Hosted Zone for ${DOMAIN}..."
EXISTING_ZONE_ID="$(aws route53 list-hosted-zones-by-name --dns-name "${DOMAIN}." \
  --query "HostedZones[?Name=='${DOMAIN}.']|[0].Id" --output text)"

if [[ "${EXISTING_ZONE_ID}" == "None" || -z "${EXISTING_ZONE_ID}" ]]; then
  CALLER_REF="scraphost-${DOMAIN}-$(date +%s)"
  EXISTING_ZONE_ID="$(aws route53 create-hosted-zone --name "${DOMAIN}" --caller-reference "${CALLER_REF}" \
    --query "HostedZone.Id" --output text)"
  echo "Created Hosted Zone: ${EXISTING_ZONE_ID}"
else
  echo "Found existing Hosted Zone: ${EXISTING_ZONE_ID}"
fi

ZONE_ID="${EXISTING_ZONE_ID#/hostedzone/}"

mapfile -t NS_SERVERS < <(aws route53 get-hosted-zone --id "${ZONE_ID}" \
  --query "DelegationSet.NameServers[]" --output text | tr '\t' '\n')

echo "Route 53 NameServers for ${DOMAIN}: ${NS_SERVERS[*]}"

echo "[2/4] Updating Registrar NS delegation..."
if [[ -n "${PORKBUN_API_KEY:-}" && -n "${PORKBUN_SECRET_KEY:-}" ]]; then
  NS_JSON="$(printf '"%s",' "${NS_SERVERS[@]}")"
  NS_JSON="[${NS_JSON%,}]"
  curl -fsS -X POST "https://api.porkbun.com/api/json/v3/domain/updateNs/${DOMAIN}" \
    -H "Content-Type: application/json" \
    -d "{\"apikey\":\"${PORKBUN_API_KEY}\",\"secretapikey\":\"${PORKBUN_SECRET_KEY}\",\"ns\":${NS_JSON}}"
  echo ""
else
  NS_ARGS=()
  for ns in "${NS_SERVERS[@]}"; do
    NS_ARGS+=("Name=${ns}")
  done
  aws route53domains update-domain-nameservers --region us-east-1 \
    --domain-name "${DOMAIN}" --nameservers "${NS_ARGS[@]}" >/dev/null
  echo "Updated NS via AWS route53domains."
fi

echo "[3/4] Pointing apex ${DOMAIN} A/AAAA records at ${MONOLITH_HOST}..."
V4_IP="$(dig +short A "${MONOLITH_HOST}" | head -n1)"
V6_IP="$(dig +short AAAA "${MONOLITH_HOST}" | head -n1)"

CHANGES=""
if [[ -n "${V4_IP}" ]]; then
  CHANGES+="{\"Action\":\"UPSERT\",\"ResourceRecordSet\":{\"Name\":\"${DOMAIN}.\",\"Type\":\"A\",\"TTL\":300,\"ResourceRecords\":[{\"Value\":\"${V4_IP}\"}]}},"
fi
if [[ -n "${V6_IP}" ]]; then
  CHANGES+="{\"Action\":\"UPSERT\",\"ResourceRecordSet\":{\"Name\":\"${DOMAIN}.\",\"Type\":\"AAAA\",\"TTL\":300,\"ResourceRecords\":[{\"Value\":\"${V6_IP}\"}]}},"
fi
CHANGES="${CHANGES%,}"

if [[ -n "${CHANGES}" ]]; then
  aws route53 change-resource-record-sets --hosted-zone-id "${ZONE_ID}" \
    --change-batch "{\"Changes\":[${CHANGES}]}" >/dev/null
  echo "Apex records set (A=${V4_IP:-none}, AAAA=${V6_IP:-none})."
fi

echo "[4/4] Registering ${DOMAIN} (${ZONE_ID}) in ${MONOLITH_HOST} SQLite DB..."
ssh "${MONOLITH_HOST}" "runuser -u scraphost -- java -jar /opt/scraphost/ScrapHostAdmin_deploy.jar --db /var/lib/scraphost/scraphost.db add-domain '${DOMAIN}' '${ZONE_ID}' ${PRIMARY_FLAG} '${DESCRIPTION}'"
echo "Done provisioning ${DOMAIN}!"
