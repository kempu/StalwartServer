# syntax=docker/dockerfile:1
#
# The image around the server that scripts/build-binary.sh compiled: that script puts this file and
# the binary into out/, which is the build context. Every ARG comes from upstream.lock and none has
# a default, so nothing here can drift.
#
# Compared with upstream's own Dockerfile the base image is pinned by digest, and the server is
# compiled before, in a container of its own (README.md, "Building").

ARG RUNTIME_IMAGE

FROM ${RUNTIME_IMAGE}
ARG SOURCE_URL
ARG SOURCE_REVISION
ARG RELEASE
ARG SEARCH_INDEX_FORMAT
RUN test -n "$SEARCH_INDEX_FORMAT" || { echo "SEARCH_INDEX_FORMAT comes from upstream.lock" >&2; exit 1; }
RUN export DEBIAN_FRONTEND=noninteractive && \
    apt-get update && \
    apt-get install -yq --no-install-recommends ca-certificates curl libcap2-bin && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd -r -g 2000 stalwart && \
    useradd -r -u 2000 -g 2000 -s /usr/sbin/nologin -M stalwart && \
    mkdir -p /etc/stalwart /var/lib/stalwart && \
    chown stalwart:stalwart /etc/stalwart /var/lib/stalwart
COPY --chmod=0755 stalwart /usr/local/bin/stalwart
RUN setcap 'cap_net_bind_service=+ep' /usr/local/bin/stalwart
# Where this binary's source is, inside the image itself as well as on it (AGPL-3.0 §6, §13).
RUN mkdir -p /usr/share/doc/stalwart && \
    printf 'This is %s, built from %s at %s.\nIts complete source: that repository at that revision, which pins the upstream\ncommit and carries every patch applied to it. License: AGPL-3.0-only.\n' \
    "$RELEASE" "$SOURCE_URL" "$SOURCE_REVISION" > /usr/share/doc/stalwart/SOURCE
LABEL org.opencontainers.image.source="${SOURCE_URL}" \
      org.opencontainers.image.revision="${SOURCE_REVISION}" \
      org.opencontainers.image.version="${RELEASE}" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      io.github.kempu.stalwart-server.search-index-format="${SEARCH_INDEX_FORMAT}"
USER stalwart
WORKDIR /var/lib/stalwart
VOLUME ["/etc/stalwart", "/var/lib/stalwart"]
EXPOSE	443 25 110 587 465 143 993 995 4190 8080
ENV STALWART_HEALTHCHECK_URL=https://127.0.0.1:443/healthz/live
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD curl -fsSk -H "X-Forwarded-For: 127.0.0.1" "$STALWART_HEALTHCHECK_URL" || curl -fsS -H "X-Forwarded-For: 127.0.0.1" http://127.0.0.1:8080/healthz/live || exit 1
ENTRYPOINT ["/usr/local/bin/stalwart"]
CMD ["--config", "/etc/stalwart/config.json"]
