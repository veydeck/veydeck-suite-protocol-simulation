#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FRONTEND_DIR="${ROOT_DIR}/frontend"
IMAGE_REPOSITORY="${IMAGE_REPOSITORY:-veydeck/protocol-simulation}"

if [[ $# -ne 0 ]]; then
  echo "用法：$0（版本由根目录 Cargo.toml 决定）" >&2
  exit 1
fi
TAG="$("$ROOT_DIR/set-version.sh" --print)"

IMAGE="${IMAGE_REPOSITORY}:${TAG}"

echo "Building frontend"
if [ ! -d "${FRONTEND_DIR}/node_modules" ]; then
  pnpm -C "${FRONTEND_DIR}" install --frozen-lockfile
fi
pnpm -C "${FRONTEND_DIR}" build

echo "Building ${IMAGE}"
docker build -f "${ROOT_DIR}/Dockerfile" -t "${IMAGE}" "${ROOT_DIR}"
