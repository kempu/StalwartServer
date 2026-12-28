# syntax=docker/dockerfile:1
#
# The image scripts/build-binary.sh compiles in: the pinned Rust image (BUILD_IMAGE, upstream.lock)
# with what the build needs besides it. Its context is not used.

ARG BUILD_IMAGE

FROM ${BUILD_IMAGE}
# The linker for x86-64, so an arm64 machine cross-compiles; curl, with which the build service keeps
# the downloaded sources for the next build
RUN export DEBIAN_FRONTEND=noninteractive && \
    apt-get update && \
    apt-get install -yq --no-install-recommends build-essential ca-certificates curl git libclang-19-dev \
      g++-x86-64-linux-gnu binutils-x86-64-linux-gnu && \
    rm -rf /var/lib/apt/lists/* && \
    rustup target add x86_64-unknown-linux-gnu
# Cargo.lock takes OpenTelemetry from upstream's fork, github.com/stalwartlabs/opentelemetry-rust,
# which is no longer public. The commit it pins is still served by the repository that fork was
# made from, so fetch it there. Git checks the content against that commit hash and cargo checks
# the checkout is that commit, so the source is the same; only the address differs. And the mounted
# repository belongs to another user than the container's.
RUN git config --system url."https://github.com/open-telemetry/opentelemetry-rust".insteadOf \
      "https://github.com/stalwartlabs/opentelemetry-rust" && \
    git config --system --add safe.directory '*'
