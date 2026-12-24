#!/usr/bin/env bash
set -euo pipefail

TARGET_HOST="${SCRAPHOST_SSH_TARGET:-root@scraphost.1209k.com}"
DB_PATH="${SCRAPHOST_REMOTE_DB:-/var/lib/scraphost/scraphost.db}"

ssh "${TARGET_HOST}" "sqlite3 -readonly -box '${DB_PATH}'" <<'SQL'
SELECT
  (SELECT COUNT(*) FROM registrations WHERE status = 'ACTIVE') AS active_sites,
  (SELECT COUNT(*) FROM registrations WHERE status = 'TOMBSTONED') AS tombstoned_sites,
  (SELECT COUNT(*) FROM help_guides) AS cached_guides,
  (SELECT COUNT(*) FROM help_call_history) AS total_help_calls,
  COALESCE((SELECT count FROM daily_usage_counters WHERE usage_date = strftime('%Y-%m-%d', 'now') AND metric = 'GEMINI_CALLS'), 0) AS gemini_calls_today;

.print ""
.print "=== Registered Subdomains ==="
SELECT
  subdomain || '.' || base_domain AS site,
  status,
  COALESCE(current_ipv6, '-') AS ipv6,
  COALESCE(current_ipv4, '-') AS ipv4,
  COALESCE(last_client_version, '-') AS ver,
  COALESCE(last_client_os, '-') AS os,
  substr(created_at, 1, 19) AS created_utc,
  substr(last_seen_at, 1, 19) AS last_seen_utc
FROM registrations
ORDER BY last_seen_at DESC;

.print ""
.print "=== Last 15 Help Calls (help_call_history) ==="
SELECT
  call_id AS id,
  substr(created_at, 1, 19) AS time_utc,
  cache_result AS cache,
  client_os AS os,
  router_type AS router,
  isp_asn AS asn,
  substr(isp_name, 1, 24) AS isp,
  ipv4_status AS v4,
  ipv6_status AS v6,
  port_failure_mode AS failure,
  COALESCE(client_version, '-') AS ver
FROM help_call_history
ORDER BY call_id DESC
LIMIT 15;
SQL
