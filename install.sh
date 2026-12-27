#!/usr/bin/env sh
set -eu

REPO="krishna-bairagi/shroudkey"
BIN="shroudkey"
VERSION="${SHROUDKEY_VERSION:-latest}"
INSTALL_DIR="${INSTALL_DIR:-$HOME/.local/bin}"

if ! command -v bun >/dev/null 2>&1; then
  echo "error: bun is required to run ${BIN} (install via https://bun.sh)" >&2
  exit 1
fi

if [ "$VERSION" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

echo "Downloading ${BIN} (${VERSION}) from ${BASE_URL}..."
curl -fsSL "${BASE_URL}/${BIN}.js" -o "${TMP_DIR}/${BIN}.js"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

EXPECTED="$(awk -v f="${BIN}.js" '$2 == f { print $1 }' "${TMP_DIR}/SHA256SUMS.txt")"
if [ -z "$EXPECTED" ]; then
  echo "error: SHA256SUMS.txt missing checksum for ${BIN}.js" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "${TMP_DIR}/${BIN}.js" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "${TMP_DIR}/${BIN}.js" | awk '{ print $1 }')"
else
  echo "error: sha256sum or shasum is required for checksum verification" >&2
  exit 1
fi

if [ "$ACTUAL" != "$EXPECTED" ]; then
  echo "error: SHA-256 mismatch! expected=${EXPECTED} actual=${ACTUAL}" >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR"
install -m 0755 "${TMP_DIR}/${BIN}.js" "${INSTALL_DIR}/${BIN}"

echo "Installed ${BIN} (SHA-256 verified: ${ACTUAL}) -> ${INSTALL_DIR}/${BIN}"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *) echo "Add ${INSTALL_DIR} to your PATH: export PATH=\"${INSTALL_DIR}:\$PATH\"" ;;
esac
echo "Run '${BIN} demo' to test."
