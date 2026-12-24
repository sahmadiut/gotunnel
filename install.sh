#!/usr/bin/env bash
set -euo pipefail

REPO="${REPO:-sahmadiut/gotunnel}"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
VERSION="${VERSION:-}"
LOCAL_FILE="${LOCAL_FILE:-}"
RUN_TUNE=0
DOWNLOAD_BASE_URL="${DOWNLOAD_BASE_URL:-https://github.com/${REPO}/releases/download}"

err() {
	printf 'error: %s\n' "$*" >&2
	exit 1
}

# Parse optional CLI arguments (--file <path>).
while [ "$#" -gt 0 ]; do
	case "$1" in
		--file|-f)
			[ "$#" -ge 2 ] || err "$1 requires a path to a release .tar.gz archive"
			LOCAL_FILE="$2"
			shift 2
			;;
		--file=*)
			LOCAL_FILE="${1#*=}"
			shift
			;;
		--tune)
			RUN_TUNE=1
			shift
			;;
		--help|-h)
			printf 'Usage: install.sh [--file /path/to/gotunnel_<version>_linux_<arch>.tar.gz] [--tune]\n'
			exit 0
			;;
		*)
			err "unknown argument '$1'"
			;;
	esac
done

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

command -v tar >/dev/null 2>&1 || err "tar is required"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

if [ -n "${LOCAL_FILE}" ]; then
	# Offline installation from a local release tarball.
	[ -f "${LOCAL_FILE}" ] || err "local archive not found: ${LOCAL_FILE}"
	ARCHIVE="$(basename "${LOCAL_FILE}")"
	LOCAL_DIR="$(cd "$(dirname "${LOCAL_FILE}")" && pwd)"
	ARCHIVE_PATH="${TMP_DIR}/${ARCHIVE}"
	cp "${LOCAL_FILE}" "${ARCHIVE_PATH}"

	SIBLING_CHECKSUMS="${LOCAL_DIR}/checksums.txt"
	if [ -f "${SIBLING_CHECKSUMS}" ]; then
		command -v sha256sum >/dev/null 2>&1 || err "sha256sum is required to verify ${SIBLING_CHECKSUMS}"
		EXPECTED_LINE="$(grep -E "[[:space:]](\./)?${ARCHIVE}$" "${SIBLING_CHECKSUMS}" || true)"
		if [ -n "${EXPECTED_LINE}" ]; then
			EXPECTED_HASH="$(printf '%s\n' "${EXPECTED_LINE}" | awk '{print $1}')"
			printf '%s  %s\n' "${EXPECTED_HASH}" "${ARCHIVE}" | (cd "${TMP_DIR}" && sha256sum -c - >/dev/null) \
				|| err "SHA256 checksum verification failed for ${ARCHIVE}"
			printf 'Verified SHA256 checksum for %s using %s\n' "${ARCHIVE}" "${SIBLING_CHECKSUMS}"
		fi
	fi
	printf 'Installing GoTunnel offline from %s...\n' "${LOCAL_FILE}"
else
	# Online installation from GitHub Releases.
	command -v sha256sum >/dev/null 2>&1 || err "sha256sum is required"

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

	# Resolve latest release tag if VERSION is not explicitly set.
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
	ARCHIVE_PATH="${TMP_DIR}/${ARCHIVE}"

	printf 'Downloading GoTunnel %s (linux/%s)...\n' "${VERSION}" "${ARCH}"
	fetch_to_file "${ARCHIVE_URL}" "${ARCHIVE_PATH}"
	fetch_to_file "${CHECKSUMS_URL}" "${TMP_DIR}/checksums.txt"

	# Verify SHA256 checksum before extraction.
	EXPECTED_LINE="$(grep -E "[[:space:]](\./)?${ARCHIVE}$" "${TMP_DIR}/checksums.txt" || true)"
	if [ -z "${EXPECTED_LINE}" ]; then
		err "checksum entry for ${ARCHIVE} not found in checksums.txt"
	fi
	EXPECTED_HASH="$(printf '%s\n' "${EXPECTED_LINE}" | awk '{print $1}')"
	printf '%s  %s\n' "${EXPECTED_HASH}" "${ARCHIVE}" | (cd "${TMP_DIR}" && sha256sum -c - >/dev/null) \
		|| err "SHA256 checksum verification failed for ${ARCHIVE}"
fi

# Extract binary only.
tar -C "${TMP_DIR}" -xzf "${ARCHIVE_PATH}" gotunnel 2>/dev/null \
	|| tar -C "${TMP_DIR}" -xzf "${ARCHIVE_PATH}" ./gotunnel
[ -f "${TMP_DIR}/gotunnel" ] || err "gotunnel binary not found in ${ARCHIVE}"
chmod 0755 "${TMP_DIR}/gotunnel"

# Install binary to INSTALL_DIR (auto-use sudo if non-root and dir is not writable).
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

# Verify installed binary.
"${INSTALL_DIR}/gotunnel" version
if [ -n "${VERSION}" ]; then
	printf 'GoTunnel %s installed successfully to %s/gotunnel\n' "${VERSION}" "${INSTALL_DIR}"
else
	printf 'GoTunnel installed successfully to %s/gotunnel\n' "${INSTALL_DIR}"
fi

if [ "${RUN_TUNE}" -eq 1 ]; then
	printf 'Applying Linux TCP tuning (BBR + FQ + high-BDP sysctls)...\n'
	if [ "$(id -u)" -ne 0 ]; then
		if command -v sudo >/dev/null 2>&1; then
			sudo "${INSTALL_DIR}/gotunnel" tune
		else
			err "--tune requires root privileges and sudo is not available"
		fi
	else
		"${INSTALL_DIR}/gotunnel" tune
	fi
fi
