#!/usr/bin/env bash
# Build the image in local Docker exactly as the published one is built: the server compiled in a
# container (build.Dockerfile, scripts/build-binary.sh), then the image around it, for linux/amd64,
# with every build argument from upstream.lock.
#
#   bash scripts/build-image.sh       # stalwart-server:<RELEASE>
#
# Needs a full clone (not a worktree, whose history is elsewhere) and 5 GB for Docker (README.md,
# "Building"). An arm64 machine compiles natively and emulates only the image's few RUN steps.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../upstream.lock
. "$ROOT/upstream.lock"

docker build --quiet --build-arg BUILD_IMAGE="$BUILD_IMAGE" --tag stalwart-server-build \
  --file "$ROOT/build.Dockerfile" "$ROOT/scripts"
# What it writes is root's, so hand it over to whoever owns the clone
docker run --rm --volume "$ROOT:/work" --workdir /work --env HYGIENE_DENYLIST stalwart-server-build bash -c '
  status=0; bash scripts/build-binary.sh || status=$?
  for dir in out src .build; do [ ! -e "$dir" ] || chown -R "$(stat -c %u:%g .)" "$dir"; done
  exit "$status"'

docker build \
  --platform linux/amd64 \
  --build-arg RUNTIME_IMAGE="$RUNTIME_IMAGE" \
  --build-arg SOURCE_URL=https://github.com/kempu/StalwartServer \
  --build-arg SOURCE_REVISION="$(git -C "$ROOT" rev-parse HEAD)" \
  --build-arg RELEASE="$RELEASE" \
  --build-arg SEARCH_INDEX_FORMAT="$SEARCH_INDEX_FORMAT" \
  --tag "stalwart-server:$RELEASE" \
  "$ROOT/out"
echo "built stalwart-server:$RELEASE"
