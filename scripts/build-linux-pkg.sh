#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build native Linux packages (.deb, .rpm, .pkg.tar.zst) for nanomdm-agent using nfpm.
set -euo pipefail

ROOT="$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ROOT"

PACKAGERS="${PACKAGERS:-deb rpm archlinux}"
while [ $# -gt 0 ]; do
  case "$1" in
    --packagers) PACKAGERS="${2:?missing value for --packagers}"; shift 2 ;;
    -h|--help)
      echo "Usage: build-linux-pkg.sh [--packagers \"deb rpm archlinux\"]"
      exit 0
      ;;
    *) echo "build-linux-pkg: unknown option: $1" >&2; exit 2 ;;
  esac
done

AGENT_VERSION="${AGENT_VERSION:-0.1.0}"
NFPM_ARCH="${NFPM_ARCH:-amd64}"
AGENT_BIN_DIR="${AGENT_BIN_DIR:-$ROOT/dist}"
OUT_DIR="${OUT_DIR:-$ROOT/dist/packages}"

command -v nfpm >/dev/null 2>&1 || {
  echo "build-linux-pkg: nfpm not found on PATH" >&2
  exit 1
}

if [ ! -f "$AGENT_BIN_DIR/nanomdm-agent" ]; then
  echo "build-linux-pkg: missing binary $AGENT_BIN_DIR/nanomdm-agent" >&2
  exit 1
fi

mkdir -p "$OUT_DIR"

for packager in $PACKAGERS; do
  tmp_cfg="$(mktemp "${TMPDIR:-/tmp}/nfpm-nanomdm-agent.${packager}.XXXXXX.yaml")"
  sed \
    -e "s|\${AGENT_VERSION}|${AGENT_VERSION}|g" \
    -e "s|\${NFPM_ARCH}|${NFPM_ARCH}|g" \
    -e "s|\${AGENT_BIN_DIR}|${AGENT_BIN_DIR}|g" \
    packaging/linux/nfpm.yaml > "$tmp_cfg"
  nfpm package --config "$tmp_cfg" --packager "$packager" --target "$OUT_DIR"
  rm -f "$tmp_cfg"
done

echo "Built Linux packages (${PACKAGERS}, arch=${NFPM_ARCH}) in $OUT_DIR"
