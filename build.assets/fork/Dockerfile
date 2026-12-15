# Runtime image for Bastion. Build context: a directory holding the
# teleport, tctl and tsh binaries (e.g. build/ after `make -C build.assets build-binaries`).
#
#   docker build -f build.assets/fork/Dockerfile -t ghcr.io/yanglongph/bastion:<tag> build/
FROM debian:trixie-slim
LABEL org.opencontainers.image.source=https://github.com/YangLongPH/bastion \
      org.opencontainers.image.description="Bastion: an AGPL-3.0 access gateway based on Teleport" \
      org.opencontainers.image.licenses=AGPL-3.0-only
RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates dumb-init && \
    rm -rf /var/lib/apt/lists/*
COPY teleport tctl tsh /usr/local/bin/
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/bin/dumb-init", "teleport", "start", "-c", "/etc/teleport/teleport.yaml"]
