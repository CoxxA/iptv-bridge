#!/usr/bin/env sh
# Cross-platform installer for iptv-bridge (Linux & macOS)
# Usage: curl -fsSL https://raw.githubusercontent.com/CoxxA/iptv-bridge/main/scripts/install.sh | sudo sh

set -eu

REPO="CoxxA/iptv-bridge"
BIN_DIR="${BIN_DIR:-/usr/local/bin}"
VERSION="${VERSION:-latest}"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"

case "$OS" in
  linux|darwin) ;;
  *) echo "Unsupported OS: $OS" >&2; exit 1 ;;
esac

case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  armv7l|armv7) ARCH="armv7" ;;
  *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

if [ "$VERSION" = "latest" ]; then
  VERSION="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n1)"
fi

if [ -z "$VERSION" ]; then
  echo "Failed to resolve latest release tag from GitHub." >&2
  exit 1
fi

VER_NUM="${VERSION#v}"
if [ "$OS" = "darwin" ]; then
  ASSET="iptv-bridge_${VER_NUM}_darwin_all.tar.gz"
else
  ASSET="iptv-bridge_${VER_NUM}_${OS}_${ARCH}.tar.gz"
fi

BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading ${ASSET} (${VERSION})..."
curl -fsSL "${BASE_URL}/${ASSET}" -o "${TMP_DIR}/${ASSET}"
curl -fsSL "${BASE_URL}/checksums.txt" -o "${TMP_DIR}/checksums.txt"

EXPECTED="$(grep "  ${ASSET}\$" "${TMP_DIR}/checksums.txt" | awk '{print $1}')"
if [ -n "$EXPECTED" ]; then
  if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL="$(sha256sum "${TMP_DIR}/${ASSET}" | awk '{print $1}')"
  else
    ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ASSET}" | awk '{print $1}')"
  fi
  if [ "$EXPECTED" != "$ACTUAL" ]; then
    echo "SHA256 verification failed! expected=${EXPECTED} actual=${ACTUAL}" >&2
    exit 1
  fi
  echo "SHA256 verified."
fi

tar -xzf "${TMP_DIR}/${ASSET}" -C "${TMP_DIR}"
mkdir -p "${BIN_DIR}"
install -m 0755 "${TMP_DIR}/iptv-bridge" "${BIN_DIR}/iptv-bridge"

echo "Installed iptv-bridge ${VERSION} to ${BIN_DIR}/iptv-bridge"
"${BIN_DIR}/iptv-bridge" version
