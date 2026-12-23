#!/usr/bin/env bash
set -euo pipefail

REPO="${REPO:-sahmadiut/gotunnel}"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
VERSION="${VERSION:-}"
DOWNLOAD_BASE_URL="${DOWNLOAD_BASE_URL:-https://github.com/${REPO}/releases/download}"

err() {
	printf 'error: %s\n' "$*" >&2
	exit 1
}

# 1. Verify Linux OS.
OS="$(uname -s)"
if [ "${OS}" != "Linux" ]; then
	err "unsupported OS '${OS}': GoTunnel installer supports Linux only"
fi

# 2. Detect supported Linux architecture.
RAW_ARCH="$(uname -m)"
case "${RAW_ARCH}" in
	x86_64|amd64)
		ARCH="amd64"
		;;
	aarch64|arm64)
		ARCH="arm64"
		;;
	*)
		err "unsupported architecture '${RAW_ARCH}': supported architectures are amd64 (x86_64) and arm64 (aarch64)"
		;;
esac

# 3. Pick downloader (prefer curl, fallback to wget).
fetch_to_stdout() {
	local url="$1"
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL "${url}"
	elif command -v wget >/dev/null 2>&1; then
		wget -qO- "${url}"
	else
		err "neither curl nor wget is installed"
	fi
}

fetch_to_file() {
	local url="$1"
	local dest="$2"
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL -o "${dest}" "${url}"
	elif command -v wget >/dev/null 2>&1; then
		wget -qO "${dest}" "${url}"
	else
		err "neither curl nor wget is installed"
	fi
}

command -v tar >/dev/null 2>&1 || err "tar is required"
command -v sha256sum >/dev/null 2>&1 || err "sha256sum is required"

# 4. Resolve latest release tag if VERSION is not explicitly set.
if [ -z "${VERSION}" ]; then
	API_URL="https://api.github.com/repos/${REPO}/releases/latest"
	VERSION="$(fetch_to_stdout "${API_URL}" | grep -m1 '"tag_name"' | sed -E 's/.*"tag_name"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/')"
	if [ -z "${VERSION}" ]; then
		err "failed to resolve latest release version from ${API_URL}"
	fi
fi

ARCHIVE="gotunnel_${VERSION}_linux_${ARCH}.tar.gz"
ARCHIVE_URL="${DOWNLOAD_BASE_URL}/${VERSION}/${ARCHIVE}"
CHECKSUMS_URL="${DOWNLOAD_BASE_URL}/${VERSION}/checksums.txt"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

printf 'Downloading GoTunnel %s (linux/%s)...\n' "${VERSION}" "${ARCH}"
fetch_to_file "${ARCHIVE_URL}" "${TMP_DIR}/${ARCHIVE}"
fetch_to_file "${CHECKSUMS_URL}" "${TMP_DIR}/checksums.txt"

# 5. Verify SHA256 checksum before extraction.
EXPECTED_LINE="$(grep -E "[[:space:]](\./)?${ARCHIVE}$" "${TMP_DIR}/checksums.txt" || true)"
if [ -z "${EXPECTED_LINE}" ]; then
	err "checksum entry for ${ARCHIVE} not found in checksums.txt"
fi
EXPECTED_HASH="$(printf '%s\n' "${EXPECTED_LINE}" | awk '{print $1}')"
printf '%s  %s\n' "${EXPECTED_HASH}" "${ARCHIVE}" | (cd "${TMP_DIR}" && sha256sum -c - >/dev/null) \
	|| err "SHA256 checksum verification failed for ${ARCHIVE}"

# 6. Extract binary only.
tar -C "${TMP_DIR}" -xzf "${TMP_DIR}/${ARCHIVE}" gotunnel 2>/dev/null \
	|| tar -C "${TMP_DIR}" -xzf "${TMP_DIR}/${ARCHIVE}" ./gotunnel
[ -f "${TMP_DIR}/gotunnel" ] || err "gotunnel binary not found in ${ARCHIVE}"
chmod 0755 "${TMP_DIR}/gotunnel"

# 7. Install binary to INSTALL_DIR (auto-use sudo if non-root and dir is not writable).
SUDO=""
if [ "$(id -u)" -ne 0 ]; then
	TARGET_CHECK="${INSTALL_DIR}"
	if [ ! -d "${TARGET_CHECK}" ]; then
		TARGET_CHECK="$(dirname "${INSTALL_DIR}")"
	fi
	if [ ! -w "${TARGET_CHECK}" ]; then
		if command -v sudo >/dev/null 2>&1; then
			SUDO="sudo"
		else
			err "no write permission to ${INSTALL_DIR} and sudo is not available; set INSTALL_DIR=\$HOME/.local/bin or run as root"
		fi
	fi
fi

${SUDO} mkdir -p "${INSTALL_DIR}"
${SUDO} install -m 0755 "${TMP_DIR}/gotunnel" "${INSTALL_DIR}/gotunnel"

# 8. Verify installed binary.
"${INSTALL_DIR}/gotunnel" version
printf 'GoTunnel %s installed successfully to %s/gotunnel\n' "${VERSION}" "${INSTALL_DIR}"
