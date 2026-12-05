# Headless Chromium for README screenshots of JANUS's own HTML report (ADR-0018).
# Same pinning as benchmarks/binaries: base by digest, Debian packages from one snapshot date.
# Renders a local file only; run with --network none --read-only.
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

ARG SNAPSHOT=20261115T000000Z
RUN rm -f /etc/apt/sources.list.d/debian.sources \
 && printf 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/%s bookworm main\n' "$SNAPSHOT" > /etc/apt/sources.list \
 && apt-get -o Acquire::Check-Valid-Until=false update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      chromium fonts-dejavu-core \
 && rm -rf /var/lib/apt/lists/*

USER 65534:65534
ENV HOME=/tmp
ENTRYPOINT ["chromium", "--headless", "--no-sandbox", "--disable-gpu", "--hide-scrollbars", \
            "--disable-dev-shm-usage", "--no-first-run", "--disable-extensions"]
