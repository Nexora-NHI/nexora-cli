#!/usr/bin/env bash
set -euo pipefail

REPO="Nexora-NHI/nexora-cli"
BINARY="nexora"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"

OS=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$OS" in
  linux|darwin) ;;
  *)
    echo "Unsupported OS: $OS" >&2
    exit 2
    ;;
esac

ARCH=$(uname -m)
case "$ARCH" in
  x86_64)  ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *)
    echo "Unsupported architecture: $ARCH" >&2
    exit 2
    ;;
esac

# VERSION may be set explicitly for a deterministic install. Without it the
# latest release is used, which is convenient but not reproducible — the
# resolved version is always printed so it can be pinned afterwards.
if [[ -z "${VERSION:-}" ]]; then
  VERSION="$(curl -sSf "https://api.github.com/repos/${REPO}/releases/latest" | grep '"tag_name"' | sed -E 's/.*"v([^"]+)".*/\1/')"
  if [[ -z "$VERSION" ]]; then
    echo "Could not determine latest version" >&2
    exit 2
  fi
  echo "No VERSION set; resolved latest release: v${VERSION} (pin it with VERSION=${VERSION})"
fi
VERSION="${VERSION#v}"

TAG="v${VERSION}"
TARBALL="nexora-cli_${VERSION}_${OS}_${ARCH}.tar.gz"
BASE="https://github.com/${REPO}/releases/download/${TAG}"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

echo "Downloading nexora-cli ${TAG} for ${OS}/${ARCH}..."
curl -sSfL "${BASE}/${TARBALL}" -o "${TMP}/${TARBALL}"
curl -sSfL "${BASE}/checksums.txt" -o "${TMP}/checksums.txt"

cd "$TMP"
# The checksum file and the tarball come from the same release, so this
# detects corruption and incomplete downloads but does not by itself prove
# publisher authenticity. Signature verification below closes that gap when
# cosign is installed.
grep -F "$TARBALL" checksums.txt | sha256sum -c - || {
  echo "Checksum verification failed for ${TARBALL}" >&2
  exit 2
}

if command -v cosign >/dev/null 2>&1; then
  if curl -sSfL "${BASE}/checksums.txt.sig" -o "checksums.txt.sig" 2>/dev/null; then
    cosign verify-blob \
      --bundle "checksums.txt.sig" \
      --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
      --certificate-identity-regexp "https://github.com/${REPO}/.github/workflows/release.yml@refs/tags/" \
      "checksums.txt" || {
      echo "Signature verification failed for checksums.txt" >&2
      exit 2
    }
    echo "Release signature verified"
  else
    echo "WARNING: no signature asset in this release; proceeding with checksum verification only" >&2
  fi
else
  echo "cosign not installed; proceeding with checksum verification only" >&2
fi

tar xzf "$TARBALL"

install -m 0755 "$BINARY" "$INSTALL_DIR/$BINARY"
echo "Installed ${BINARY} ${TAG} to ${INSTALL_DIR}/${BINARY}"
"${INSTALL_DIR}/${BINARY}" version
