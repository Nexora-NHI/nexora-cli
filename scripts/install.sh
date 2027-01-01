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

# VERSION must be set explicitly. Resolving "latest" silently is not
# reproducible and undermines every verification step below: authenticity
# checks are only meaningful against a version the operator chose.
if [[ -z "${VERSION:-}" ]]; then
  echo "VERSION is required. Example: VERSION=0.2.1 ./install.sh" >&2
  echo "See https://github.com/${REPO}/releases for published versions." >&2
  exit 2
fi
VERSION="${VERSION#v}"
if ! echo "$VERSION" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+$'; then
  echo "VERSION must be a release version like 0.2.1, got: $VERSION" >&2
  exit 2
fi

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
# publisher authenticity. Mandatory signature verification below closes
# that gap.
grep -F "$TARBALL" checksums.txt | sha256sum -c - || {
  echo "Checksum verification failed for ${TARBALL}" >&2
  exit 2
}

# Signature verification is mandatory. Keyless verification binds the
# checksum file to the repository's release workflow identity; the checksum
# alone proves consistency, not publisher authenticity. Missing cosign or a
# missing signature asset aborts the install — never a silent downgrade.
if ! command -v cosign >/dev/null 2>&1; then
  echo "cosign is required for release verification but is not installed." >&2
  echo "Install it from https://github.com/sigstore/cosign" >&2
  exit 2
fi
if ! curl -sSfL "${BASE}/checksums.txt.sig" -o "checksums.txt.sig"; then
  echo "Release ${TAG} has no checksums.txt.sig signature asset." >&2
  echo "Refusing to install an unauthenticated artifact." >&2
  exit 2
fi
cosign verify-blob \
  --bundle "checksums.txt.sig" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity-regexp "https://github.com/${REPO}/.github/workflows/release.yml@refs/tags/" \
  "checksums.txt" || {
  echo "Signature verification failed for checksums.txt" >&2
  exit 2
}
echo "Release signature verified"

tar xzf "$TARBALL"

install -m 0755 "$BINARY" "$INSTALL_DIR/$BINARY"
echo "Installed ${BINARY} ${TAG} to ${INSTALL_DIR}/${BINARY}"
"${INSTALL_DIR}/${BINARY}" version
