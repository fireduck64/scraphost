#!/usr/bin/env bash
set -euo pipefail

# Allows unprivileged desktop/regular users on Linux to bind TCP port 443
# (applies to both IPv6 and IPv4 sockets in the Linux kernel).

CONF="/etc/sysctl.d/90-scraphost-port443.conf"
TMP="${CONF}.tmp"

printf 'net.ipv4.ip_unprivileged_port_start = 443\n' > "${TMP}"
mv -f "${TMP}" "${CONF}"
sysctl -p "${CONF}"
