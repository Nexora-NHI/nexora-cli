#!/usr/bin/env bash
# Release gate: verify the exact artifact published for a tag the same way
# the Marketplace action and install.sh verify it, then exercise the
# exit-code contract on that binary. Run in the release workflow after
# GoReleaser publishes. Usage: TAG=v0.2.1 ./scripts/release-gate.sh
set -euo pipefail

if [[ -z "${TAG:-}" ]]; then
  echo "TAG is required (e.g. TAG=v0.2.1)" >&2
  exit 2
fi

VERSION="${TAG#v}"
TARBALL="nexora-cli_${VERSION}_linux_amd64.tar.gz"
BASE="https://github.com/Nexora-NHI/nexora-cli/releases/download/${TAG}"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

echo "== Authenticating published artifact ${TAG} =="
curl -sSfL "${BASE}/${TARBALL}" -o "${TARBALL}"
curl -sSfL "${BASE}/checksums.txt" -o checksums.txt
curl -sSfL "${BASE}/checksums.txt.sig" -o checksums.txt.sig

grep -F "${TARBALL}" checksums.txt | sha256sum -c -

cosign verify-blob \
  --bundle checksums.txt.sig \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity-regexp "https://github.com/Nexora-NHI/nexora-cli/.github/workflows/release.yml@refs/tags/" \
  checksums.txt

tar xzf "${TARBALL}"
NEXORA="$WORK/nexora"
chmod +x "$NEXORA"
"$NEXORA" version

echo "== Checking binary/action compatibility =="
"$NEXORA" scan workflows --help | grep -q -- "--fail-on" || {
  echo "FAIL: published binary does not support --fail-on" >&2
  exit 1
}

echo "== Exercising exit-code contract =="
mkdir -p scan/vulnerable/.github/workflows scan/clean/.github/workflows scan/broken/.github/workflows

printf '%s\n' \
  'name: deploy' \
  'on: [push]' \
  'permissions: write-all' \
  'jobs:' \
  '  deploy:' \
  '    runs-on: ubuntu-latest' \
  '    steps:' \
  '      - uses: actions/checkout@v4' \
  > scan/vulnerable/.github/workflows/deploy.yml

printf '%s\n' \
  'name: ci' \
  'on: [push]' \
  'permissions:' \
  '  contents: read' \
  'jobs:' \
  '  test:' \
  '    runs-on: ubuntu-latest' \
  '    steps:' \
  '      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd' \
  '      - run: echo ok' \
  > scan/clean/.github/workflows/ci.yml

printf 'name: broken\n  bad-indent: [unclosed\n' > scan/broken/.github/workflows/x.yml

check() {
  local expected="$1" dir="$2" code
  set +e
  "$NEXORA" scan workflows --path "$dir" --format json --output /dev/null
  code=$?
  set -e
  if [[ "$code" -ne "$expected" ]]; then
    echo "FAIL: $dir expected exit $expected, got $code" >&2
    exit 1
  fi
  echo "PASS: $dir exited $code as expected"
}

check 1 scan/vulnerable
check 0 scan/clean
check 3 scan/broken

echo "Release gate passed: artifact authentic, exit-code contract holds."
