#!/usr/bin/env bash
# Compile the server. Runs INSIDE a container of the image build.Dockerfile makes, with this
# repository as a full clone mounted in it, and needs 5 GB (README.md, "Building").
#
# It runs scripts/ci-prepare.sh, compiles the patched tree and leaves out/: the server binary and
# the Dockerfile, which together are the build context of the image. scripts/build-image.sh runs it
# in local Docker; the build pipeline SOURCES it in a container step of its own, and reads the
# OUTPUT_* exports as run variables.
#
# It runs code of several hundred crates (build scripts, proc macros): give its container no secret.
#
# Always for x86_64. What cargo downloads is kept in .build/cargo, which the pipeline caches.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET=x86_64-unknown-linux-gnu

# The gate, the pinned upstream tree, the patches; exports OUTPUT_* (see ci-prepare.sh).
. "$ROOT/scripts/ci-prepare.sh"

# Thin LTO and 16 codegen units instead of upstream's fat LTO with one, which needs several times
# the memory and time.
(
  cd "$SRC"
  export CARGO_HOME="$ROOT/.build/cargo" CARGO_NET_GIT_FETCH_WITH_CLI=true \
    CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
    RUSTFLAGS="-C linker=x86_64-linux-gnu-gcc"
  cargo build --locked --jobs "$BUILD_JOBS" --target "$TARGET" \
    --release -p stalwart --no-default-features --features "$CARGO_FEATURES"
)

rm -rf "$ROOT/out"
mkdir "$ROOT/out"
cp "$SRC/target/$TARGET/release/stalwart" "$ROOT/Dockerfile" "$ROOT/out/"
# The binary must be x86-64: bytes 18-19 of an ELF header are e_machine, 3e 00 for x86-64.
machine="$(od -An -tx1 -j18 -N2 "$ROOT/out/stalwart" | tr -d ' \n')"
[ "$machine" = "3e00" ] || { echo "the server binary is not x86-64 (e_machine $machine) — refusing" >&2; exit 1; }
echo "compiled $OUTPUT_IMAGE_TAG for x86-64, $(stat -c %s "$ROOT/out/stalwart") bytes"
