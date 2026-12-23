#!/usr/bin/env bash
set -euo pipefail

# Builds ScrapHostClient_deploy.jar + scraphost.ico and stages everything
# atomically into ~/Dropbox/scraphost/ ready to run pack-scraphost.bat on Windows.

cd "$(dirname "$0")/.."

VERSION="${1:-$(head -n1 scraphost-ver.txt | tr -d '[:space:]')}"
WINBUILD_DIR="${SCRAPHOST_WINBUILD_DIR:-${HOME}/Dropbox/scraphost}"

echo "[1/3] Running Bazel tests & building ScrapHostClient_deploy.jar..."
bazel test //...
bazel build :ScrapHostClient_deploy.jar

mkdir -p "${WINBUILD_DIR}"

echo "[2/3] Generating scraphost.ico..."
java -cp bazel-bin/ScrapHostClient_deploy.jar scraphost.client.AppIcon "${WINBUILD_DIR}/scraphost.ico"

echo "[3/3] Staging JAR, scraphost-ver.txt (${VERSION}), and pack-scraphost.bat to ${WINBUILD_DIR}..."
cp bazel-bin/ScrapHostClient_deploy.jar "${WINBUILD_DIR}/.ScrapHostClient_deploy.jar.tmp"
mv -f "${WINBUILD_DIR}/.ScrapHostClient_deploy.jar.tmp" "${WINBUILD_DIR}/ScrapHostClient_deploy.jar"

printf '%s\r\n' "${VERSION}" > "${WINBUILD_DIR}/.scraphost-ver.txt.tmp"
mv -f "${WINBUILD_DIR}/.scraphost-ver.txt.tmp" "${WINBUILD_DIR}/scraphost-ver.txt"

# Write pack-scraphost.bat with Windows CRLF line endings
sed 's/\r$//; s/$/\r/' scripts/pack-scraphost.bat > "${WINBUILD_DIR}/.pack-scraphost.bat.tmp"
mv -f "${WINBUILD_DIR}/.pack-scraphost.bat.tmp" "${WINBUILD_DIR}/pack-scraphost.bat"

echo "Ready in ${WINBUILD_DIR}:"
ls -lh "${WINBUILD_DIR}/ScrapHostClient_deploy.jar" "${WINBUILD_DIR}/scraphost.ico" "${WINBUILD_DIR}/scraphost-ver.txt" "${WINBUILD_DIR}/pack-scraphost.bat"
