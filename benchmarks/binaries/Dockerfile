# Reproducible build environment for the benchmark binaries and firmware images (ADR-0008).
# Base image pinned by digest; Debian packages pinned to a snapshot.debian.org date.
FROM --platform=linux/amd64 debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

ARG SNAPSHOT=20261115T000000Z
RUN rm -f /etc/apt/sources.list.d/debian.sources \
 && printf 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/%s bookworm main\n' "$SNAPSHOT" > /etc/apt/sources.list \
 && apt-get -o Acquire::Check-Valid-Until=false update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      gcc libc6-dev binutils libssl-dev libsodium-dev libmbedtls-dev \
      gcc-aarch64-linux-gnu libc6-dev-arm64-cross \
      cpio squashfs-tools gzip coreutils findutils \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /build
