#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE_REPOSITORY="${IMAGE_REPOSITORY:-veydeck/protocol-simulation-engine}"

if [[ $# -ne 0 ]]; then
  echo "用法：$0（版本由根目录 Cargo.toml 决定）" >&2
  exit 1
fi
TAG="$("$ROOT_DIR/set-version.sh" --print)"

IMAGE="${IMAGE_REPOSITORY}:${TAG}"
echo "Building ${IMAGE}"
docker build -f "${ROOT_DIR}/Dockerfile.engine" -t "${IMAGE}" "${ROOT_DIR}"
