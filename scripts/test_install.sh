#!/usr/bin/env bash
set -euo pipefail

# Lightweight end-to-end test for install.sh using locally cross-built Linux binaries.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

RAW_ARCH="$(uname -m)"
case "${RAW_ARCH}" in
	x86_64|amd64) ARCH="amd64" ;;
	aarch64|arm64) ARCH="arm64" ;;
	*) echo "unsupported test arch: ${RAW_ARCH}" >&2; exit 1 ;;
esac

TEST_VERSION="v0.0.0-test"
WORK_DIR="$(mktemp -d)"
SERVER_PID=""
cleanup() {
	if [ -n "${SERVER_PID}" ]; then
		kill "${SERVER_PID}" 2>/dev/null || true
	fi
	rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

# 1. Build Linux binaries via make cross-build and package a release-style tarball + checksums.txt.
make cross-build VERSION="${TEST_VERSION}"
BIN_PATH="${ROOT_DIR}/dist/gotunnel_linux_${ARCH}"
[ -x "${BIN_PATH}" ] || { echo "missing built binary ${BIN_PATH}" >&2; exit 1; }

RELEASE_DIR="${WORK_DIR}/releases/${TEST_VERSION}"
STAGE_DIR="${WORK_DIR}/stage"
mkdir -p "${RELEASE_DIR}" "${STAGE_DIR}"
cp "${BIN_PATH}" "${STAGE_DIR}/gotunnel"
chmod 0755 "${STAGE_DIR}/gotunnel"

ARCHIVE="gotunnel_${TEST_VERSION}_linux_${ARCH}.tar.gz"
tar -C "${STAGE_DIR}" -czf "${RELEASE_DIR}/${ARCHIVE}" gotunnel
(cd "${RELEASE_DIR}" && sha256sum "${ARCHIVE}" > checksums.txt)

# 2. Serve the local release directory over ephemeral localhost HTTP port.
PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
python3 -m http.server "${PORT}" --bind 127.0.0.1 --directory "${WORK_DIR}/releases" >/dev/null 2>&1 &
SERVER_PID=$!
sleep 0.3

# 3. Run install.sh into a temporary INSTALL_DIR and verify installed binary.
INSTALL_DIR="${WORK_DIR}/bin"
VERSION="${TEST_VERSION}" \
INSTALL_DIR="${INSTALL_DIR}" \
DOWNLOAD_BASE_URL="http://127.0.0.1:${PORT}" \
bash "${ROOT_DIR}/install.sh"

[ -x "${INSTALL_DIR}/gotunnel" ] || { echo "gotunnel not installed at ${INSTALL_DIR}/gotunnel" >&2; exit 1; }
VER_OUT="$("${INSTALL_DIR}/gotunnel" version)"
echo "${VER_OUT}" | grep -q "${TEST_VERSION}" || { echo "unexpected version output: ${VER_OUT}" >&2; exit 1; }
echo "PASS: valid checksum install verified (${TEST_VERSION}, linux/${ARCH})"

# 4. Corrupt checksums.txt and confirm install.sh rejects the download before extraction.
echo "0000000000000000000000000000000000000000000000000000000000000000  ${ARCHIVE}" > "${RELEASE_DIR}/checksums.txt"
BAD_INSTALL_DIR="${WORK_DIR}/bin_bad"
if VERSION="${TEST_VERSION}" INSTALL_DIR="${BAD_INSTALL_DIR}" DOWNLOAD_BASE_URL="http://127.0.0.1:${PORT}" \
	bash "${ROOT_DIR}/install.sh" >/dev/null 2>&1; then
	echo "FAIL: install.sh succeeded despite bad checksum" >&2
	exit 1
fi
[ ! -e "${BAD_INSTALL_DIR}/gotunnel" ] || { echo "FAIL: binary installed despite bad checksum" >&2; exit 1; }
echo "PASS: corrupted checksum rejected cleanly"

# 5. Offline installation via --file with valid sibling checksums.txt.
(cd "${RELEASE_DIR}" && sha256sum "${ARCHIVE}" > checksums.txt)
OFFLINE_DIR_1="${WORK_DIR}/bin_offline_1"
INSTALL_DIR="${OFFLINE_DIR_1}" bash "${ROOT_DIR}/install.sh" --file "${RELEASE_DIR}/${ARCHIVE}"
[ -x "${OFFLINE_DIR_1}/gotunnel" ] || { echo "FAIL: offline --file install failed" >&2; exit 1; }
echo "PASS: offline --file install with sibling checksums.txt verified"

# 6. Offline installation via LOCAL_FILE without checksums.txt.
NO_SUM_DIR="${WORK_DIR}/no_sum"
mkdir -p "${NO_SUM_DIR}"
cp "${RELEASE_DIR}/${ARCHIVE}" "${NO_SUM_DIR}/${ARCHIVE}"
OFFLINE_DIR_2="${WORK_DIR}/bin_offline_2"
INSTALL_DIR="${OFFLINE_DIR_2}" LOCAL_FILE="${NO_SUM_DIR}/${ARCHIVE}" bash "${ROOT_DIR}/install.sh"
[ -x "${OFFLINE_DIR_2}/gotunnel" ] || { echo "FAIL: offline LOCAL_FILE install without checksums.txt failed" >&2; exit 1; }
echo "PASS: offline LOCAL_FILE install without checksums.txt verified"
